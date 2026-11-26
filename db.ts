import Database from 'better-sqlite3';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { hashPassword } from './auth.ts';

const dbPath = process.env.DATABASE_PATH?.trim() || path.resolve(process.cwd(), 'data', 'proxify.db');
fs.mkdirSync(path.dirname(dbPath), { recursive: true });

export const db = new Database(dbPath);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

export function roundMoney(value: number): number {
  return Math.round((value + Number.EPSILON) * 100) / 100;
}

export function initDatabase() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      full_name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      phone TEXT NOT NULL DEFAULT '',
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
      wallet_balance REAL NOT NULL DEFAULT 0 CHECK (wallet_balance >= 0),
      pending_withdrawal REAL NOT NULL DEFAULT 0 CHECK (pending_withdrawal >= 0),
      total_earned REAL NOT NULL DEFAULT 0 CHECK (total_earned >= 0),
      total_withdrawn REAL NOT NULL DEFAULT 0 CHECK (total_withdrawn >= 0),
      bkash_number TEXT NOT NULL DEFAULT '',
      nagad_number TEXT NOT NULL DEFAULT '',
      is_active INTEGER NOT NULL DEFAULT 1,
      is_demo INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS tasks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      short_description TEXT NOT NULL,
      instructions TEXT NOT NULL,
      reward_amount REAL NOT NULL CHECK (reward_amount > 0),
      max_completions INTEGER NOT NULL DEFAULT 100 CHECK (max_completions >= 1),
      current_completions INTEGER NOT NULL DEFAULT 0 CHECK (current_completions >= 0),
      per_user_limit INTEGER NOT NULL DEFAULT 1 CHECK (per_user_limit >= 1),
      verification_method TEXT NOT NULL,
      verification_config TEXT NOT NULL DEFAULT '{}',
      estimated_minutes INTEGER NOT NULL DEFAULT 5,
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'archived')),
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS task_submissions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      evidence_payload TEXT NOT NULL,
      evidence_summary TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
      verification_log TEXT NOT NULL DEFAULT '',
      reward_amount REAL NOT NULL,
      reward_credited INTEGER NOT NULL DEFAULT 0,
      reviewed_by INTEGER REFERENCES users(id),
      reviewed_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE INDEX IF NOT EXISTS idx_submissions_task_user ON task_submissions(task_id, user_id);
    CREATE INDEX IF NOT EXISTS idx_submissions_user ON task_submissions(user_id);

    CREATE TABLE IF NOT EXISTS withdrawals (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      method TEXT NOT NULL CHECK (method IN ('bkash', 'nagad')),
      account_number TEXT NOT NULL,
      amount REAL NOT NULL CHECK (amount > 0),
      commission_amount REAL NOT NULL DEFAULT 0,
      net_amount REAL NOT NULL CHECK (net_amount > 0),
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
      gateway_mode TEXT NOT NULL DEFAULT 'manual_verified',
      trx_id TEXT NOT NULL DEFAULT '',
      admin_note TEXT NOT NULL DEFAULT '',
      processed_by INTEGER REFERENCES users(id),
      processed_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE INDEX IF NOT EXISTS idx_withdrawals_user ON withdrawals(user_id);

    CREATE TABLE IF NOT EXISTS transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      type TEXT NOT NULL CHECK (type IN ('task_reward', 'withdrawal_hold', 'withdrawal_completed', 'withdrawal_refund', 'admin_adjustment')),
      amount REAL NOT NULL,
      balance_after REAL NOT NULL,
      description TEXT NOT NULL,
      reference_type TEXT NOT NULL DEFAULT '',
      reference_id INTEGER,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE INDEX IF NOT EXISTS idx_transactions_user ON transactions(user_id);

    CREATE TABLE IF NOT EXISTS verification_methods (
      key TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT NOT NULL,
      provider TEXT NOT NULL,
      is_enabled INTEGER NOT NULL DEFAULT 1,
      auto_approve INTEGER NOT NULL DEFAULT 1,
      timeout_ms INTEGER NOT NULL DEFAULT 6000,
      config_json TEXT NOT NULL DEFAULT '{}',
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS site_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);

  seedInitialData();
}

function seedInitialData() {
  const settingsDefaults: Record<string, string> = {
    site_name: 'PROXIFY.DESIGN',
    tagline: 'Verified Digital Micro-Tasks & Instant Ledger Payouts',
    currency_symbol: '৳',
    currency_code: 'BDT',
    min_withdrawal: '200',
    withdrawal_commission_pct: '2.5',
    bkash_enabled: '1',
    bkash_label: 'bKash Personal / Agent',
    bkash_min: '200',
    bkash_max: '25000',
    nagad_enabled: '1',
    nagad_label: 'Nagad Personal',
    nagad_min: '200',
    nagad_max: '25000',
    registration_enabled: '1',
    maintenance_mode: '0',
    support_email: 'payouts@proxify.design',
  };

  const insertSetting = db.prepare(`
    INSERT OR IGNORE INTO site_settings (key, value) VALUES (?, ?)
  `);
  for (const [k, v] of Object.entries(settingsDefaults)) {
    insertSetting.run(k, v);
  }

  const verificationDefaults = [
    {
      key: 'github_api',
      name: 'GitHub Public Profile & Repo API',
      description: 'Queries GitHub REST API (api.github.com) to confirm account existence, minimum public repositories, or starred target repository.',
      provider: 'GitHub REST v3',
      is_enabled: 1,
      auto_approve: 1,
      timeout_ms: 6000,
      config_json: JSON.stringify({ allowlistedHost: 'api.github.com', requirePublicRepos: 1 }),
    },
    {
      key: 'http_meta_check',
      name: 'Live HTTPS Meta Tag Verifier',
      description: 'Performs an SSRF-protected HTTPS request to a user-submitted webpage and validates the presence of a required meta verification token.',
      provider: 'Native HTTPS Client',
      is_enabled: 1,
      auto_approve: 1,
      timeout_ms: 5000,
      config_json: JSON.stringify({ maxBytes: 131072, requireHttps: true }),
    },
    {
      key: 'dns_txt_check',
      name: 'DNS TXT Record Lookup',
      description: 'Resolves authoritative DNS TXT records for a submitted domain to confirm ownership token placement.',
      provider: 'Node DNS Resolver',
      is_enabled: 1,
      auto_approve: 1,
      timeout_ms: 5000,
      config_json: JSON.stringify({ recordType: 'TXT' }),
    },
    {
      key: 'server_rubric',
      name: 'Server-Side Rubric Assessment',
      description: 'Grades structured design, QA, or compliance answers against an encrypted server-side answer rubric.',
      provider: 'Internal Verifier',
      is_enabled: 1,
      auto_approve: 1,
      timeout_ms: 2000,
      config_json: JSON.stringify({ minPassingScore: 100 }),
    },
    {
      key: 'manual_review',
      name: 'Operator Manual Evidence Review',
      description: 'Queues structured task evidence and HTTPS proof links as pending for Admin inspection before crediting rewards.',
      provider: 'Admin Desk',
      is_enabled: 1,
      auto_approve: 0,
      timeout_ms: 2000,
      config_json: JSON.stringify({ requireEvidenceUrl: true }),
    },
  ];

  const insertMethod = db.prepare(`
    INSERT OR IGNORE INTO verification_methods
      (key, name, description, provider, is_enabled, auto_approve, timeout_ms, config_json)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);
  for (const m of verificationDefaults) {
    insertMethod.run(
      m.key,
      m.name,
      m.description,
      m.provider,
      m.is_enabled,
      m.auto_approve,
      m.timeout_ms,
      m.config_json
    );
  }

  const taskCount = (db.prepare('SELECT COUNT(*) as c FROM tasks').get() as { c: number }).c;
  if (taskCount > 0) return;

  // Seed demo members (random unreachable hash for seeded display accounts; demo login uses server-side demo route)
  const randomBootHash = () => hashPassword(crypto.randomBytes(24).toString('hex'));

  const insertUser = db.prepare(`
    INSERT INTO users
      (full_name, email, phone, password_hash, role, wallet_balance, pending_withdrawal, total_earned, total_withdrawn, bkash_number, nagad_number, is_active, is_demo)
    VALUES (?, ?, ?, ?, 'user', ?, ?, ?, ?, ?, ?, 1, ?)
  `);

  const demoUserId = Number(
    insertUser.run(
      'Ariful Islam',
      'ariful.islam@proxify.design',
      '01712345678',
      randomBootHash(),
      680.0,
      250.0,
      1430.0,
      500.0,
      '01712345678',
      '01812345678',
      1
    ).lastInsertRowid
  );

  const member2Id = Number(
    insertUser.run(
      'Nusrat Jahan',
      'nusrat.jahan@proxify.design',
      '01922334455',
      randomBootHash(),
      420.0,
      0.0,
      920.0,
      500.0,
      '01922334455',
      '',
      0
    ).lastInsertRowid
  );

  const member3Id = Number(
    insertUser.run(
      'Tanvir Ahmed',
      'tanvir.ahmed@proxify.design',
      '01655667788',
      randomBootHash(),
      150.0,
      0.0,
      150.0,
      0.0,
      '',
      '01655667788',
      0
    ).lastInsertRowid
  );

  const insertTask = db.prepare(`
    INSERT INTO tasks
      (title, category, short_description, instructions, reward_amount, max_completions, current_completions, per_user_limit, verification_method, verification_config, estimated_minutes, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active')
  `);

  const t1 = Number(
    insertTask.run(
      'GitHub Designer Profile Verification',
      'Developer & GitHub',
      'Connect and verify an active public GitHub account with at least 1 public repository.',
      '1. Ensure your GitHub profile is public and has at least 1 public repository.\n2. Enter your exact GitHub username below (e.g., octocat).\n3. Our verification engine queries api.github.com in real time to verify account age and repository count before crediting your wallet.',
      120.0,
      500,
      142,
      1,
      'github_api',
      JSON.stringify({ mode: 'profile', minPublicRepos: 1 }),
      2
    ).lastInsertRowid
  );

  const t2 = Number(
    insertTask.run(
      'Star & Verify Tailwind CSS Repository',
      'Open Source Engagement',
      'Star the official tailwindlabs/tailwindcss repository on GitHub and verify via API.',
      '1. Visit https://github.com/tailwindlabs/tailwindcss and star the repository from your GitHub account.\n2. Submit your GitHub username below.\n3. The backend queries GitHub public starred repositories to confirm the star before releasing the reward.',
      160.0,
      300,
      88,
      1,
      'github_api',
      JSON.stringify({ mode: 'repo_star', targetRepo: 'tailwindlabs/tailwindcss' }),
      3
    ).lastInsertRowid
  );

  const t3 = Number(
    insertTask.run(
      'Fintech Accessibility & Contrast Audit',
      'UI/UX QA',
      'Complete a 3-question WCAG contrast and numeric alignment evaluation for dark interfaces.',
      '1. Review the three UI engineering checks below carefully.\n2. Answer each technical check accurately based on WCAG AA and fintech ledger standards.\n3. Passing all checks triggers automatic instant credit.',
      180.0,
      250,
      64,
      1,
      'server_rubric',
      JSON.stringify({
        questions: [
          {
            id: 'q1',
            prompt: 'What is the minimum WCAG AA contrast ratio required for normal body text?',
            options: ['2.5:1', '3.0:1', '4.5:1', '7.0:1'],
            answer: '4.5:1',
          },
          {
            id: 'q2',
            prompt: 'Which CSS property ensures vertical alignment of currency columns in financial tables?',
            options: ['font-variant-numeric: tabular-nums', 'text-transform: uppercase', 'letter-spacing: 0.2em', 'word-break: break-all'],
            answer: 'font-variant-numeric: tabular-nums',
          },
          {
            id: 'q3',
            prompt: 'Which HTTP status code indicates an unauthorized request lacking valid authentication?',
            options: ['200 OK', '302 Found', '401 Unauthorized', '404 Not Found'],
            answer: '401 Unauthorized',
          },
        ],
      }),
      4
    ).lastInsertRowid
  );

  const t4 = Number(
    insertTask.run(
      'Live HTTPS Verification Tag Inspection',
      'Web Verification',
      'Verify a live public HTTPS URL containing an expected verification token or keyword.',
      '1. Deploy or locate a public HTTPS webpage containing the verification token "example" (for instant testing you may verify https://example.com which contains the token "Example Domain").\n2. Submit the full https:// URL below.\n3. Our SSRF-hardened verifier fetches the page over HTTPS and checks the content signature.',
      140.0,
      200,
      39,
      1,
      'http_meta_check',
      JSON.stringify({ requiredToken: 'example', caseInsensitive: true }),
      3
    ).lastInsertRowid
  );

  const t5 = Number(
    insertTask.run(
      'Domain DNS TXT Record Ownership Check',
      'Infrastructure',
      'Validate an active DNS TXT record on a public domain via real DNS resolution.',
      '1. Add a TXT record or test with a domain that publishes an SPF/verification TXT record (e.g., proxify or google.com containing v=spf1).\n2. Enter the domain hostname without https://.\n3. Our server resolves DNS TXT records directly and validates the token.',
      150.0,
      150,
      21,
      1,
      'dns_txt_check',
      JSON.stringify({ requiredToken: 'v=spf1' }),
      4
    ).lastInsertRowid
  );

  const t6 = Number(
    insertTask.run(
      'Brand Design Critique & Portfolio Submission',
      'Design Review',
      'Submit a structured UX critique and HTTPS portfolio link for operator review.',
      '1. Inspect a live fintech checkout flow and write a concise 40+ character UX improvement note.\n2. Provide an HTTPS link to your Figma/Dribbble/portfolio evidence.\n3. Submissions enter Pending status and are credited upon Admin approval.',
      250.0,
      100,
      14,
      1,
      'manual_review',
      JSON.stringify({ minNotesLength: 40, requireUrl: true }),
      8
    ).lastInsertRowid
  );

  // Seed sample historical submission & transactions for demo user
  const insertSub = db.prepare(`
    INSERT INTO task_submissions
      (task_id, user_id, evidence_payload, evidence_summary, status, verification_log, reward_amount, reward_credited, reviewed_at, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  insertSub.run(
    t1,
    demoUserId,
    JSON.stringify({ username: 'octocat' }),
    'GitHub @octocat (8 public repos)',
    'approved',
    'Verified via api.github.com: account active with 8 public repositories.',
    120.0,
    1,
    '2026-11-22 14:15:00',
    '2026-11-22 14:14:58'
  );

  insertSub.run(
    t6,
    member2Id,
    JSON.stringify({ evidenceUrl: 'https://dribbble.com', notes: 'Improved mobile bKash checkout hierarchy and contrast on dark surface.' }),
    'HTTPS proof + 71 char UX critique',
    'pending',
    'Queued for operator manual review.',
    250.0,
    0,
    null,
    '2026-11-25 18:30:00'
  );

  const insertTx = db.prepare(`
    INSERT INTO transactions
      (user_id, type, amount, balance_after, description, reference_type, reference_id, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);

  insertTx.run(demoUserId, 'task_reward', 120.0, 1430.0, 'Task verified: GitHub Designer Profile Verification', 'task', t1, '2026-11-22 14:15:00');
  insertTx.run(demoUserId, 'withdrawal_hold', -500.0, 930.0, 'Withdrawal requested via bKash (01712345678)', 'withdrawal', 1, '2026-11-23 10:00:00');
  insertTx.run(demoUserId, 'withdrawal_completed', 0.0, 930.0, 'bKash payout settled · TrxID BK94820174A', 'withdrawal', 1, '2026-11-23 16:45:00');
  insertTx.run(demoUserId, 'withdrawal_hold', -250.0, 680.0, 'Withdrawal requested via Nagad (01812345678)', 'withdrawal', 2, '2026-11-25 11:20:00');

  const insertWithdrawal = db.prepare(`
    INSERT INTO withdrawals
      (user_id, method, account_number, amount, commission_amount, net_amount, status, gateway_mode, trx_id, admin_note, processed_at, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  insertWithdrawal.run(
    demoUserId,
    'bkash',
    '01712345678',
    500.0,
    12.5,
    487.5,
    'approved',
    'manual_verified',
    'BK94820174A',
    'Disbursed via bKash merchant agent desk.',
    '2026-11-23 16:45:00',
    '2026-11-23 10:00:00'
  );

  insertWithdrawal.run(
    demoUserId,
    'nagad',
    '01812345678',
    250.0,
    6.25,
    243.75,
    'pending',
    'manual_verified',
    '',
    '',
    null,
    '2026-11-25 11:20:00'
  );

  insertWithdrawal.run(
    member2Id,
    'bkash',
    '01922334455',
    500.0,
    12.5,
    487.5,
    'approved',
    'manual_verified',
    'BK77201948X',
    'Verified payout completed.',
    '2026-11-24 12:10:00',
    '2026-11-24 09:05:00'
  );

  // Keep reference to t2..t5 so TS doesn't complain
  void [t2, t3, t4, t5, member3Id];
}

export function getSettingsMap(): Record<string, string> {
  const rows = db.prepare('SELECT key, value FROM site_settings').all() as { key: string; value: string }[];
  const map: Record<string, string> = {};
  for (const row of rows) {
    map[row.key] = row.value;
  }
  return map;
}
