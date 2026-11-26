import dns from 'dns';
import net from 'net';
import { db } from './db.ts';

export interface VerificationResult {
  status: 'approved' | 'pending' | 'rejected';
  log: string;
  evidenceSummary: string;
}

function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true;
    if (lower.startsWith('fe80')) return true;
    if (lower.startsWith('::ffff:')) {
      const mappedV4 = lower.replace('::ffff:', '');
      if (net.isIPv4(mappedV4)) return isPrivateOrReservedIp(mappedV4);
    }
    return false;
  }
  return true;
}

export async function validatePublicHttpsUrl(rawUrl: string): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('Please enter a valid URL starting with https://');
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('Only HTTPS URLs are accepted for verification.');
  }

  if (parsed.username || parsed.password) {
    throw new Error('URLs with embedded credentials are not allowed.');
  }

  const host = parsed.hostname.toLowerCase();
  if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error('Local or internal hostnames are not permitted.');
  }

  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      throw new Error('Private or loopback IP addresses are not permitted.');
    }
    return parsed;
  }

  const resolved = await dns.promises.lookup(host, { all: true });
  if (!resolved.length) {
    throw new Error('Domain could not be resolved.');
  }
  for (const record of resolved) {
    if (isPrivateOrReservedIp(record.address)) {
      throw new Error('Domain resolves to a private or reserved network address.');
    }
  }

  return parsed;
}

export async function verifyTaskSubmission(
  task: {
    id: number;
    verification_method: string;
    verification_config: string;
  },
  evidence: Record<string, unknown>
): Promise<VerificationResult> {
  const methodRow = db
    .prepare('SELECT * FROM verification_methods WHERE key = ?')
    .get(task.verification_method) as
    | { key: string; is_enabled: number; auto_approve: number; timeout_ms: number }
    | undefined;

  if (!methodRow || methodRow.is_enabled !== 1) {
    return {
      status: 'pending',
      log: 'Automated method is currently disabled by administrator; queued for manual verification.',
      evidenceSummary: 'Queued for manual check',
    };
  }

  let config: Record<string, unknown> = {};
  try {
    config = JSON.parse(task.verification_config || '{}');
  } catch {
    config = {};
  }

  const timeoutMs = Math.max(2000, Math.min(methodRow.timeout_ms || 6000, 12000));

  switch (task.verification_method) {
    case 'github_api': {
      const username = String(evidence.username || '').trim();
      if (!/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$/.test(username)) {
        return {
          status: 'rejected',
          log: 'Invalid GitHub username format.',
          evidenceSummary: `Invalid GitHub username: ${username || 'empty'}`,
        };
      }

      const mode = String(config.mode || 'profile');
      try {
        const userResp = await fetch(`https://api.github.com/users/${encodeURIComponent(username)}`, {
          headers: {
            Accept: 'application/vnd.github+json',
            'User-Agent': 'ProxifyDesign-Verifier/1.0',
          },
          signal: AbortSignal.timeout(timeoutMs),
        });

        if (userResp.status === 404) {
          return {
            status: 'rejected',
            log: `GitHub account @${username} was not found.`,
            evidenceSummary: `GitHub @${username} (not found)`,
          };
        }

        if (!userResp.ok) {
          return {
            status: 'pending',
            log: `GitHub API returned HTTP ${userResp.status}; queued for operator confirmation.`,
            evidenceSummary: `GitHub @${username} (API rate-limited)`,
          };
        }

        const userData = (await userResp.json()) as {
          login: string;
          public_repos: number;
          type: string;
        };

        if (mode === 'repo_star') {
          const targetRepo = String(config.targetRepo || '').toLowerCase();
          if (!targetRepo || !targetRepo.includes('/')) {
            return {
              status: 'rejected',
              log: 'Task target repository configuration is invalid.',
              evidenceSummary: `GitHub @${userData.login}`,
            };
          }

          let foundStar = false;
          // Check first 3 pages (up to 300 recently starred repos)
          for (let page = 1; page <= 3; page++) {
            const starResp = await fetch(
              `https://api.github.com/users/${encodeURIComponent(userData.login)}/starred?per_page=100&page=${page}`,
              {
                headers: {
                  Accept: 'application/vnd.github+json',
                  'User-Agent': 'ProxifyDesign-Verifier/1.0',
                },
                signal: AbortSignal.timeout(timeoutMs),
              }
            );
            if (!starResp.ok) {
              return {
                status: 'pending',
                log: `GitHub starred check returned HTTP ${starResp.status}; queued for manual verification.`,
                evidenceSummary: `GitHub @${userData.login} (star check pending)`,
              };
            }
            const stars = (await starResp.json()) as Array<{ full_name?: string }>;
            if (stars.some((s) => (s.full_name || '').toLowerCase() === targetRepo)) {
              foundStar = true;
              break;
            }
            if (stars.length < 100) break;
          }

          if (!foundStar) {
            return {
              status: 'rejected',
              log: `Repository ${targetRepo} was not found in @${userData.login}'s recent public stars.`,
              evidenceSummary: `GitHub @${userData.login} (star missing)`,
            };
          }

          return {
            status: methodRow.auto_approve === 1 ? 'approved' : 'pending',
            log: `Verified via api.github.com: @${userData.login} starred ${targetRepo}.`,
            evidenceSummary: `GitHub @${userData.login} starred ${targetRepo}`,
          };
        }

        const minRepos = Number(config.minPublicRepos ?? 1);
        if (userData.public_repos < minRepos) {
          return {
            status: 'rejected',
            log: `GitHub account @${userData.login} has ${userData.public_repos} public repos (minimum ${minRepos} required).`,
            evidenceSummary: `GitHub @${userData.login} (${userData.public_repos} repos)`,
          };
        }

        return {
          status: methodRow.auto_approve === 1 ? 'approved' : 'pending',
          log: `Verified via api.github.com: @${userData.login} active with ${userData.public_repos} public repositories.`,
          evidenceSummary: `GitHub @${userData.login} (${userData.public_repos} repos)`,
        };
      } catch (err) {
        return {
          status: 'pending',
          log: `GitHub API unreachable (${err instanceof Error ? err.message : 'timeout'}); queued for manual check.`,
          evidenceSummary: `GitHub @${username}`,
        };
      }
    }

    case 'http_meta_check': {
      const rawUrl = String(evidence.url || '').trim();
      let safeUrl: URL;
      try {
        safeUrl = await validatePublicHttpsUrl(rawUrl);
      } catch (err) {
        return {
          status: 'rejected',
          log: err instanceof Error ? err.message : 'Invalid HTTPS URL.',
          evidenceSummary: rawUrl || 'Invalid URL',
        };
      }

      const requiredToken = String(config.requiredToken || '').trim();
      if (!requiredToken) {
        return {
          status: 'rejected',
          log: 'Task verification token is not configured.',
          evidenceSummary: safeUrl.href,
        };
      }

      try {
        const resp = await fetch(safeUrl.href, {
          method: 'GET',
          redirect: 'error',
          headers: { 'User-Agent': 'ProxifyDesign-Verifier/1.0' },
          signal: AbortSignal.timeout(timeoutMs),
        });

        if (!resp.ok) {
          return {
            status: 'rejected',
            log: `Target URL responded with HTTP ${resp.status} instead of 200 OK.`,
            evidenceSummary: `${safeUrl.hostname} (HTTP ${resp.status})`,
          };
        }

        const bodyText = (await resp.text()).slice(0, 131072);
        const caseInsensitive = config.caseInsensitive !== false;
        const matched = caseInsensitive
          ? bodyText.toLowerCase().includes(requiredToken.toLowerCase())
          : bodyText.includes(requiredToken);

        if (!matched) {
          return {
            status: 'rejected',
            log: `Required verification signature "${requiredToken}" was not detected on ${safeUrl.hostname}.`,
            evidenceSummary: `${safeUrl.hostname} (token missing)`,
          };
        }

        return {
          status: methodRow.auto_approve === 1 ? 'approved' : 'pending',
          log: `Verified HTTPS 200 OK from ${safeUrl.hostname} with required signature matched.`,
          evidenceSummary: `${safeUrl.href} (verified)`,
        };
      } catch (err) {
        return {
          status: 'rejected',
          log: `HTTPS fetch failed: ${err instanceof Error ? err.message : 'Request failed'}.`,
          evidenceSummary: safeUrl.hostname,
        };
      }
    }

    case 'dns_txt_check': {
      const domain = String(evidence.domain || '')
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, '')
        .replace(/\/.*$/, '');

      if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(domain)) {
        return {
          status: 'rejected',
          log: 'Invalid domain hostname format.',
          evidenceSummary: domain || 'Invalid domain',
        };
      }

      const requiredToken = String(config.requiredToken || '').trim().toLowerCase();
      try {
        const records = await dns.promises.resolveTxt(domain);
        const flatRecords = records.map((chunks) => chunks.join('')).join('\n').toLowerCase();
        if (!flatRecords) {
          return {
            status: 'rejected',
            log: `No TXT records published for ${domain}.`,
            evidenceSummary: `${domain} (no TXT)`,
          };
        }
        if (requiredToken && !flatRecords.includes(requiredToken)) {
          return {
            status: 'rejected',
            log: `DNS TXT records for ${domain} did not include required token "${requiredToken}".`,
            evidenceSummary: `${domain} (token mismatch)`,
          };
        }
        return {
          status: methodRow.auto_approve === 1 ? 'approved' : 'pending',
          log: `Resolved ${records.length} TXT record(s) on ${domain} matching verification token.`,
          evidenceSummary: `${domain} TXT verified`,
        };
      } catch (err) {
        return {
          status: 'rejected',
          log: `DNS TXT lookup failed for ${domain}: ${err instanceof Error ? err.message : 'lookup error'}.`,
          evidenceSummary: `${domain} (lookup failed)`,
        };
      }
    }

    case 'server_rubric': {
      const questions = (config.questions as Array<{ id: string; answer: string }>) || [];
      const submittedAnswers = (evidence.answers as Record<string, string>) || {};

      if (!questions.length) {
        return {
          status: 'rejected',
          log: 'Assessment rubric has no configured questions.',
          evidenceSummary: 'Empty rubric',
        };
      }

      let correct = 0;
      for (const q of questions) {
        if (String(submittedAnswers[q.id] || '').trim() === String(q.answer).trim()) {
          correct += 1;
        }
      }

      if (correct < questions.length) {
        return {
          status: 'rejected',
          log: `Assessment scored ${correct}/${questions.length}. All checks must pass for instant credit.`,
          evidenceSummary: `Rubric score ${correct}/${questions.length}`,
        };
      }

      return {
        status: methodRow.auto_approve === 1 ? 'approved' : 'pending',
        log: `Server-side rubric verified ${correct}/${questions.length} checks accurately.`,
        evidenceSummary: `Rubric score ${correct}/${questions.length}`,
      };
    }

    case 'manual_review':
    default: {
      const notes = String(evidence.notes || '').trim();
      const rawUrl = String(evidence.evidenceUrl || '').trim();
      const minNotesLength = Number(config.minNotesLength ?? 20);
      const requireUrl = Boolean(config.requireUrl);

      if (notes.length < minNotesLength) {
        return {
          status: 'rejected',
          log: `Proof notes must be at least ${minNotesLength} characters.`,
          evidenceSummary: `Notes too short (${notes.length} chars)`,
        };
      }

      if (requireUrl || rawUrl) {
        try {
          await validatePublicHttpsUrl(rawUrl);
        } catch (err) {
          return {
            status: 'rejected',
            log: err instanceof Error ? err.message : 'Invalid HTTPS evidence URL.',
            evidenceSummary: rawUrl || 'Invalid evidence URL',
          };
        }
      }

      return {
        status: 'pending',
        log: 'Submission passed format validation and is queued for operator approval.',
        evidenceSummary: rawUrl ? `HTTPS proof + ${notes.length} char review` : `${notes.length} char review`,
      };
    }
  }
}
