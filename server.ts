import 'dotenv/config';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import fs from 'fs';
import path from 'path';
import {
  db,
  initDatabase,
  getSettingsMap,
  roundMoney,
} from './src/server/db.ts';
import {
  hashPassword,
  verifyPassword,
  signToken,
  verifyToken,
  timingSafeStringEqual,
} from './src/server/auth.ts';
import type { TokenPayload } from './src/server/auth.ts';
import { verifyTaskSubmission } from './src/server/verification.ts';

initDatabase();

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '512kb' }));

interface AuthenticatedRequest extends Request {
  auth?: TokenPayload;
}

const BD_PHONE_REGEX = /^01[3-9]\d{8}$/;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function sanitizeUser(row: Record<string, unknown>) {
  return {
    id: Number(row.id),
    full_name: String(row.full_name),
    email: String(row.email),
    phone: String(row.phone || ''),
    role: String(row.role),
    wallet_balance: roundMoney(Number(row.wallet_balance || 0)),
    pending_withdrawal: roundMoney(Number(row.pending_withdrawal || 0)),
    total_earned: roundMoney(Number(row.total_earned || 0)),
    total_withdrawn: roundMoney(Number(row.total_withdrawn || 0)),
    bkash_number: String(row.bkash_number || ''),
    nagad_number: String(row.nagad_number || ''),
    is_active: Number(row.is_active) === 1,
    is_demo: Number(row.is_demo) === 1,
    created_at: String(row.created_at),
  };
}

function sanitizeTaskForUser(task: Record<string, unknown>) {
  let parsedConfig: Record<string, unknown> = {};
  try {
    parsedConfig = JSON.parse(String(task.verification_config || '{}'));
  } catch {
    parsedConfig = {};
  }

  // Never expose server_rubric answers to client
  if (task.verification_method === 'server_rubric' && Array.isArray(parsedConfig.questions)) {
    parsedConfig = {
      ...parsedConfig,
      questions: parsedConfig.questions.map((q: Record<string, unknown>) => ({
        id: q.id,
        prompt: q.prompt,
        options: q.options,
      })),
    };
  }

  return {
    id: Number(task.id),
    title: String(task.title),
    category: String(task.category),
    short_description: String(task.short_description),
    instructions: String(task.instructions),
    reward_amount: roundMoney(Number(task.reward_amount)),
    max_completions: Number(task.max_completions),
    current_completions: Number(task.current_completions),
    per_user_limit: Number(task.per_user_limit),
    verification_method: String(task.verification_method),
    verification_config: parsedConfig,
    estimated_minutes: Number(task.estimated_minutes),
    status: String(task.status),
    created_at: String(task.created_at),
  };
}

function getPaymentGatewayCapabilities() {
  const bkashConfigured = Boolean(
    process.env.BKASH_APP_KEY?.trim() &&
      process.env.BKASH_APP_SECRET?.trim() &&
      process.env.BKASH_USERNAME?.trim() &&
      process.env.BKASH_PASSWORD?.trim()
  );
  const nagadConfigured = Boolean(
    process.env.NAGAD_MERCHANT_ID?.trim() &&
      process.env.NAGAD_PUBLIC_KEY?.trim() &&
      process.env.NAGAD_PRIVATE_KEY?.trim()
  );
  return {
    bkash_merchant_api: bkashConfigured,
    nagad_merchant_api: nagadConfigured,
  };
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const token = header.slice('Bearer '.length).trim();
  const payload = verifyToken(token);
  if (!payload) {
    res.status(401).json({ error: 'Session expired or invalid. Please sign in again.' });
    return;
  }
  const userRow = db
    .prepare('SELECT id, role, is_active FROM users WHERE id = ?')
    .get(payload.userId) as { id: number; role: string; is_active: number } | undefined;

  if (!userRow || userRow.is_active !== 1 || userRow.role !== payload.role) {
    res.status(403).json({ error: 'Account inactive or role mismatch.' });
    return;
  }

  req.auth = payload;
  next();
}

function requireAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  if (!req.auth || req.auth.role !== 'admin') {
    res.status(403).json({ error: 'Administrator access required.' });
    return;
  }
  next();
}

// Health check
app.get('/api/health', (_req, res) => {
  res.json({ ok: true });
});

// Public configuration (safe non-secret settings only)
app.get('/api/public/config', (_req, res) => {
  const s = getSettingsMap();
  const gateways = getPaymentGatewayCapabilities();
  res.json({
    site_name: s.site_name || 'PROXIFY.DESIGN',
    tagline: s.tagline || '',
    currency_symbol: s.currency_symbol || '৳',
    currency_code: s.currency_code || 'BDT',
    min_withdrawal: Number(s.min_withdrawal || 200),
    withdrawal_commission_pct: Number(s.withdrawal_commission_pct || 2.5),
    bkash_enabled: s.bkash_enabled === '1',
    bkash_label: s.bkash_label || 'bKash Personal / Agent',
    bkash_min: Number(s.bkash_min || 200),
    bkash_max: Number(s.bkash_max || 25000),
    nagad_enabled: s.nagad_enabled === '1',
    nagad_label: s.nagad_label || 'Nagad Personal',
    nagad_min: Number(s.nagad_min || 200),
    nagad_max: Number(s.nagad_max || 25000),
    registration_enabled: s.registration_enabled !== '0',
    maintenance_mode: s.maintenance_mode === '1',
    support_email: s.support_email || 'payouts@proxify.design',
    gateways,
  });
});

// ================= USER AUTHENTICATION =================

app.post('/api/auth/register', (req, res) => {
  const settings = getSettingsMap();
  if (settings.registration_enabled === '0') {
    res.status(403).json({ error: 'New registrations are currently paused by the administrator.' });
    return;
  }

  const fullName = String(req.body?.fullName || '').trim();
  const email = String(req.body?.email || '').trim().toLowerCase();
  const phone = String(req.body?.phone || '').trim();
  const password = String(req.body?.password || '');

  if (fullName.length < 2 || fullName.length > 80) {
    res.status(400).json({ error: 'Full name must be between 2 and 80 characters.' });
    return;
  }
  if (!EMAIL_REGEX.test(email)) {
    res.status(400).json({ error: 'Please provide a valid email address.' });
    return;
  }
  if (phone && !BD_PHONE_REGEX.test(phone)) {
    res.status(400).json({ error: 'Phone number must be a valid 11-digit BD mobile (01XXXXXXXXX).' });
    return;
  }
  if (password.length < 8) {
    res.status(400).json({ error: 'Password must be at least 8 characters long.' });
    return;
  }

  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (existing) {
    res.status(409).json({ error: 'An account with this email already exists.' });
    return;
  }

  const passwordHash = hashPassword(password);
  const result = db
    .prepare(
      `INSERT INTO users (full_name, email, phone, password_hash, role, bkash_number)
       VALUES (?, ?, ?, ?, 'user', ?)`
    )
    .run(fullName, email, phone, passwordHash, phone);

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(result.lastInsertRowid) as Record<string, unknown>;
  const token = signToken({ userId: Number(user.id), role: 'user', email: String(user.email) });

  res.status(201).json({ token, user: sanitizeUser(user) });
});

app.post('/api/auth/login', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');

  if (!EMAIL_REGEX.test(email) || !password) {
    res.status(400).json({ error: 'Email and password are required.' });
    return;
  }

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email) as Record<string, unknown> | undefined;
  if (!user || !verifyPassword(password, String(user.password_hash))) {
    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }

  if (user.role === 'admin') {
    res.status(403).json({ error: 'Operators must sign in through the dedicated Admin Portal.' });
    return;
  }

  if (Number(user.is_active) !== 1) {
    res.status(403).json({ error: 'Your account has been suspended. Contact support.' });
    return;
  }

  const token = signToken({ userId: Number(user.id), role: 'user', email: String(user.email) });
  res.json({ token, user: sanitizeUser(user) });
});

app.post('/api/auth/demo', (_req, res) => {
  if (process.env.DEMO_MODE === 'false') {
    res.status(403).json({ error: 'Demo mode is disabled.' });
    return;
  }
  const demoUser = db
    .prepare("SELECT * FROM users WHERE is_demo = 1 AND role = 'user' AND is_active = 1 LIMIT 1")
    .get() as Record<string, unknown> | undefined;

  if (!demoUser) {
    res.status(404).json({ error: 'Demo user account is unavailable.' });
    return;
  }

  const token = signToken({
    userId: Number(demoUser.id),
    role: 'user',
    email: String(demoUser.email),
  });
  res.json({ token, user: sanitizeUser(demoUser) });
});

app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.auth!.userId) as Record<string, unknown> | undefined;
  if (!user) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }
  res.json({ user: sanitizeUser(user) });
});

// ================= USER PANEL ROUTES =================

app.get('/api/user/dashboard', requireAuth, (req: AuthenticatedRequest, res) => {
  const userId = req.auth!.userId;
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId) as Record<string, unknown>;
  const counts = db
    .prepare(
      `SELECT
        SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END) as approved_count,
        SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) as pending_count,
        SUM(CASE WHEN status = 'rejected' THEN 1 ELSE 0 END) as rejected_count
       FROM task_submissions WHERE user_id = ?`
    )
    .get(userId) as { approved_count: number | null; pending_count: number | null; rejected_count: number | null };

  const activeTasksCount = (
    db
      .prepare("SELECT COUNT(*) as c FROM tasks WHERE status = 'active' AND current_completions < max_completions")
      .get() as { c: number }
  ).c;

  const recentTransactions = db
    .prepare('SELECT * FROM transactions WHERE user_id = ? ORDER BY id DESC LIMIT 8')
    .all(userId);

  const recentSubmissions = db
    .prepare(
      `SELECT ts.*, t.title as task_title, t.category as task_category
       FROM task_submissions ts
       JOIN tasks t ON t.id = ts.task_id
       WHERE ts.user_id = ?
       ORDER BY ts.id DESC LIMIT 6`
    )
    .all(userId);

  res.json({
    user: sanitizeUser(user),
    stats: {
      approved_tasks: Number(counts?.approved_count || 0),
      pending_submissions: Number(counts?.pending_count || 0),
      rejected_submissions: Number(counts?.rejected_count || 0),
      available_tasks: activeTasksCount,
    },
    recentTransactions,
    recentSubmissions,
  });
});

app.get('/api/tasks', requireAuth, (req: AuthenticatedRequest, res) => {
  const userId = req.auth!.userId;
  const tasks = db
    .prepare("SELECT * FROM tasks WHERE status = 'active' ORDER BY id DESC")
    .all() as Array<Record<string, unknown>>;

  const userSubs = db
    .prepare(
      `SELECT task_id, status, COUNT(*) as count
       FROM task_submissions
       WHERE user_id = ? AND status IN ('pending', 'approved')
       GROUP BY task_id, status`
    )
    .all(userId) as Array<{ task_id: number; status: string; count: number }>;

  const subMap = new Map<number, { activeCount: number; latestStatus: string | null }>();
  for (const s of userSubs) {
    const existing = subMap.get(s.task_id) || { activeCount: 0, latestStatus: null };
    existing.activeCount += s.count;
    existing.latestStatus = s.status;
    subMap.set(s.task_id, existing);
  }

  const result = tasks.map((t) => {
    const sanitized = sanitizeTaskForUser(t);
    const subInfo = subMap.get(sanitized.id) || { activeCount: 0, latestStatus: null };
    const remainingSlots = Math.max(0, sanitized.max_completions - sanitized.current_completions);
    return {
      ...sanitized,
      remaining_slots: remainingSlots,
      user_submission_count: subInfo.activeCount,
      user_latest_status: subInfo.latestStatus,
      can_submit:
        remainingSlots > 0 && subInfo.activeCount < sanitized.per_user_limit,
    };
  });

  res.json({ tasks: result });
});

app.get('/api/tasks/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  const taskId = Number(req.params.id);
  const task = db
    .prepare("SELECT * FROM tasks WHERE id = ? AND status = 'active'")
    .get(taskId) as Record<string, unknown> | undefined;

  if (!task) {
    res.status(404).json({ error: 'Task not found or unavailable.' });
    return;
  }

  const userSubs = db
    .prepare('SELECT * FROM task_submissions WHERE task_id = ? AND user_id = ? ORDER BY id DESC')
    .all(taskId, req.auth!.userId);

  const sanitized = sanitizeTaskForUser(task);
  const activeCount = (userSubs as Array<{ status: string }>).filter(
    (s) => s.status === 'pending' || s.status === 'approved'
  ).length;
  const remainingSlots = Math.max(0, sanitized.max_completions - sanitized.current_completions);

  res.json({
    task: {
      ...sanitized,
      remaining_slots: remainingSlots,
      user_submission_count: activeCount,
      can_submit: remainingSlots > 0 && activeCount < sanitized.per_user_limit,
    },
    submissions: userSubs,
  });
});

app.post('/api/tasks/:id/submit', requireAuth, async (req: AuthenticatedRequest, res) => {
  const taskId = Number(req.params.id);
  const userId = req.auth!.userId;
  const evidence = (req.body?.evidence && typeof req.body.evidence === 'object' ? req.body.evidence : {}) as Record<
    string,
    unknown
  >;

  const task = db
    .prepare("SELECT * FROM tasks WHERE id = ? AND status = 'active'")
    .get(taskId) as
    | {
        id: number;
        title: string;
        reward_amount: number;
        max_completions: number;
        current_completions: number;
        per_user_limit: number;
        verification_method: string;
        verification_config: string;
      }
    | undefined;

  if (!task) {
    res.status(404).json({ error: 'Task not found or no longer active.' });
    return;
  }

  if (task.current_completions >= task.max_completions) {
    res.status(409).json({ error: 'This task has reached its maximum completion limit.' });
    return;
  }

  const preCheckCount = (
    db
      .prepare(
        "SELECT COUNT(*) as c FROM task_submissions WHERE task_id = ? AND user_id = ? AND status IN ('pending', 'approved')"
      )
      .get(taskId, userId) as { c: number }
  ).c;

  if (preCheckCount >= task.per_user_limit) {
    res.status(409).json({ error: 'Duplicate submission prevented: you already have a pending or approved submission for this task.' });
    return;
  }

  // Run server-side automated verification outside write lock
  const verification = await verifyTaskSubmission(task, evidence);

  // Commit inside immediate atomic transaction
  try {
    const commitTx = db.transaction(() => {
      const freshTask = db
        .prepare("SELECT * FROM tasks WHERE id = ? AND status = 'active'")
        .get(taskId) as typeof task | undefined;

      if (!freshTask) {
        throw new Error('TASK_UNAVAILABLE');
      }
      if (freshTask.current_completions >= freshTask.max_completions) {
        throw new Error('TASK_LIMIT_REACHED');
      }

      const activeCount = (
        db
          .prepare(
            "SELECT COUNT(*) as c FROM task_submissions WHERE task_id = ? AND user_id = ? AND status IN ('pending', 'approved')"
          )
          .get(taskId, userId) as { c: number }
      ).c;

      if (activeCount >= freshTask.per_user_limit) {
        throw new Error('DUPLICATE_SUBMISSION');
      }

      const isApproved = verification.status === 'approved';
      const rewardAmount = roundMoney(freshTask.reward_amount);

      const insertResult = db
        .prepare(
          `INSERT INTO task_submissions
            (task_id, user_id, evidence_payload, evidence_summary, status, verification_log, reward_amount, reward_credited, reviewed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          taskId,
          userId,
          JSON.stringify(evidence),
          verification.evidenceSummary,
          verification.status,
          verification.log,
          rewardAmount,
          isApproved ? 1 : 0,
          isApproved ? new Date().toISOString().replace('T', ' ').slice(0, 19) : null
        );

      const submissionId = Number(insertResult.lastInsertRowid);

      if (isApproved) {
        const userRow = db
          .prepare('SELECT wallet_balance, total_earned FROM users WHERE id = ?')
          .get(userId) as { wallet_balance: number; total_earned: number };

        const newBalance = roundMoney(userRow.wallet_balance + rewardAmount);
        const newEarned = roundMoney(userRow.total_earned + rewardAmount);

        db.prepare(
          "UPDATE users SET wallet_balance = ?, total_earned = ?, updated_at = datetime('now') WHERE id = ?"
        ).run(newBalance, newEarned, userId);

        db.prepare(
          "UPDATE tasks SET current_completions = current_completions + 1, updated_at = datetime('now') WHERE id = ?"
        ).run(taskId);

        db.prepare(
          `INSERT INTO transactions
            (user_id, type, amount, balance_after, description, reference_type, reference_id)
           VALUES (?, 'task_reward', ?, ?, ?, 'submission', ?)`
        ).run(
          userId,
          rewardAmount,
          newBalance,
          `Task verified: ${freshTask.title}`,
          submissionId
        );
      }

      const submission = db
        .prepare('SELECT * FROM task_submissions WHERE id = ?')
        .get(submissionId);
      const updatedUser = db
        .prepare('SELECT * FROM users WHERE id = ?')
        .get(userId) as Record<string, unknown>;

      return { submission, user: sanitizeUser(updatedUser) };
    });

    const outcome = commitTx.immediate();
    res.status(201).json(outcome);
  } catch (err) {
    const code = err instanceof Error ? err.message : '';
    if (code === 'DUPLICATE_SUBMISSION') {
      res.status(409).json({ error: 'Duplicate submission prevented.' });
      return;
    }
    if (code === 'TASK_LIMIT_REACHED') {
      res.status(409).json({ error: 'Task completion limit has just been reached.' });
      return;
    }
    if (code === 'TASK_UNAVAILABLE') {
      res.status(404).json({ error: 'Task is no longer active.' });
      return;
    }
    res.status(500).json({ error: 'Unable to record submission safely.' });
  }
});

app.get('/api/user/submissions', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows = db
    .prepare(
      `SELECT ts.*, t.title as task_title, t.category as task_category, t.verification_method
       FROM task_submissions ts
       JOIN tasks t ON t.id = ts.task_id
       WHERE ts.user_id = ?
       ORDER BY ts.id DESC`
    )
    .all(req.auth!.userId);
  res.json({ submissions: rows });
});

app.get('/api/user/transactions', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows = db
    .prepare('SELECT * FROM transactions WHERE user_id = ? ORDER BY id DESC')
    .all(req.auth!.userId);
  res.json({ transactions: rows });
});

app.get('/api/user/withdrawals', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows = db
    .prepare('SELECT * FROM withdrawals WHERE user_id = ? ORDER BY id DESC')
    .all(req.auth!.userId);
  res.json({ withdrawals: rows });
});

app.post('/api/user/withdrawals', requireAuth, (req: AuthenticatedRequest, res) => {
  const userId = req.auth!.userId;
  const method = String(req.body?.method || '').trim().toLowerCase();
  const accountNumber = String(req.body?.accountNumber || '').trim();
  const requestedAmount = roundMoney(Number(req.body?.amount));

  if (method !== 'bkash' && method !== 'nagad') {
    res.status(400).json({ error: 'Unsupported withdrawal method. Choose bKash or Nagad.' });
    return;
  }

  if (!BD_PHONE_REGEX.test(accountNumber)) {
    res.status(400).json({ error: 'Enter a valid 11-digit Bangladeshi mobile number (01XXXXXXXXX).' });
    return;
  }

  if (!Number.isFinite(requestedAmount) || requestedAmount <= 0) {
    res.status(400).json({ error: 'Enter a valid positive withdrawal amount.' });
    return;
  }

  const settings = getSettingsMap();
  const methodEnabled =
    method === 'bkash' ? settings.bkash_enabled === '1' : settings.nagad_enabled === '1';

  if (!methodEnabled) {
    res.status(403).json({ error: `${method === 'bkash' ? 'bKash' : 'Nagad'} withdrawals are currently disabled.` });
    return;
  }

  const globalMin = Number(settings.min_withdrawal || 200);
  const methodMin = Math.max(
    globalMin,
    Number(method === 'bkash' ? settings.bkash_min || 200 : settings.nagad_min || 200)
  );
  const methodMax = Number(
    method === 'bkash' ? settings.bkash_max || 25000 : settings.nagad_max || 25000
  );

  if (requestedAmount < methodMin) {
    res.status(400).json({ error: `Minimum withdrawal is ৳${methodMin.toFixed(2)}.` });
    return;
  }
  if (requestedAmount > methodMax) {
    res.status(400).json({ error: `Maximum withdrawal per request is ৳${methodMax.toFixed(2)}.` });
    return;
  }

  const commissionPct = Math.max(0, Math.min(25, Number(settings.withdrawal_commission_pct || 0)));
  const commissionAmount = roundMoney((requestedAmount * commissionPct) / 100);
  const netAmount = roundMoney(requestedAmount - commissionAmount);
  const gateways = getPaymentGatewayCapabilities();
  const gatewayMode =
    (method === 'bkash' && gateways.bkash_merchant_api) ||
    (method === 'nagad' && gateways.nagad_merchant_api)
      ? 'merchant_api'
      : 'manual_verified';

  try {
    const tx = db.transaction(() => {
      const userRow = db
        .prepare('SELECT wallet_balance, pending_withdrawal FROM users WHERE id = ?')
        .get(userId) as { wallet_balance: number; pending_withdrawal: number };

      if (roundMoney(userRow.wallet_balance) < requestedAmount) {
        throw new Error('INSUFFICIENT_BALANCE');
      }

      const newBalance = roundMoney(userRow.wallet_balance - requestedAmount);
      const newPending = roundMoney(userRow.pending_withdrawal + requestedAmount);

      db.prepare(
        "UPDATE users SET wallet_balance = ?, pending_withdrawal = ?, updated_at = datetime('now') WHERE id = ?"
      ).run(newBalance, newPending, userId);

      const wInsert = db
        .prepare(
          `INSERT INTO withdrawals
            (user_id, method, account_number, amount, commission_amount, net_amount, status, gateway_mode)
           VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)`
        )
        .run(
          userId,
          method,
          accountNumber,
          requestedAmount,
          commissionAmount,
          netAmount,
          gatewayMode
        );

      const withdrawalId = Number(wInsert.lastInsertRowid);

      db.prepare(
        `INSERT INTO transactions
          (user_id, type, amount, balance_after, description, reference_type, reference_id)
         VALUES (?, 'withdrawal_hold', ?, ?, ?, 'withdrawal', ?)`
      ).run(
        userId,
        -requestedAmount,
        newBalance,
        `Withdrawal requested via ${method === 'bkash' ? 'bKash' : 'Nagad'} (${accountNumber})`,
        withdrawalId
      );

      const withdrawal = db
        .prepare('SELECT * FROM withdrawals WHERE id = ?')
        .get(withdrawalId);
      const updatedUser = db
        .prepare('SELECT * FROM users WHERE id = ?')
        .get(userId) as Record<string, unknown>;

      return { withdrawal, user: sanitizeUser(updatedUser) };
    });

    const result = tx.immediate();
    res.status(201).json(result);
  } catch (err) {
    if (err instanceof Error && err.message === 'INSUFFICIENT_BALANCE') {
      res.status(400).json({ error: 'Insufficient wallet balance for this withdrawal.' });
      return;
    }
    res.status(500).json({ error: 'Failed to create withdrawal request.' });
  }
});

app.patch('/api/user/profile', requireAuth, (req: AuthenticatedRequest, res) => {
  const userId = req.auth!.userId;
  const fullName = String(req.body?.full_name || '').trim();
  const phone = String(req.body?.phone || '').trim();
  const bkashNumber = String(req.body?.bkash_number || '').trim();
  const nagadNumber = String(req.body?.nagad_number || '').trim();

  if (fullName.length < 2 || fullName.length > 80) {
    res.status(400).json({ error: 'Full name must be between 2 and 80 characters.' });
    return;
  }
  for (const [label, val] of [
    ['Phone', phone],
    ['bKash number', bkashNumber],
    ['Nagad number', nagadNumber],
  ]) {
    if (val && !BD_PHONE_REGEX.test(val)) {
      res.status(400).json({ error: `${label} must be a valid 11-digit BD mobile (01XXXXXXXXX).` });
      return;
    }
  }

  db.prepare(
    `UPDATE users
     SET full_name = ?, phone = ?, bkash_number = ?, nagad_number = ?, updated_at = datetime('now')
     WHERE id = ?`
  ).run(fullName, phone, bkashNumber, nagadNumber, userId);

  const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(userId) as Record<string, unknown>;
  res.json({ user: sanitizeUser(updated) });
});

app.post('/api/user/change-password', requireAuth, (req: AuthenticatedRequest, res) => {
  const userId = req.auth!.userId;
  const currentPassword = String(req.body?.currentPassword || '');
  const newPassword = String(req.body?.newPassword || '');

  if (newPassword.length < 8) {
    res.status(400).json({ error: 'New password must be at least 8 characters.' });
    return;
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId) as Record<string, unknown>;
  if (Number(user.is_demo) === 1) {
    res.status(403).json({ error: 'Demo account password cannot be changed.' });
    return;
  }

  if (!verifyPassword(currentPassword, String(user.password_hash))) {
    res.status(401).json({ error: 'Current password is incorrect.' });
    return;
  }

  db.prepare("UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?").run(
    hashPassword(newPassword),
    userId
  );

  res.json({ ok: true });
});

// ================= SEPARATE ADMIN AUTHENTICATION =================

app.get('/api/admin/auth/status', (_req, res) => {
  const envPasscode = process.env.ADMIN_PASSCODE?.trim();
  const settings = getSettingsMap();
  const hasClaimed = Boolean(settings.admin_claimed_hash);
  res.json({
    configured: Boolean(envPasscode) || hasClaimed,
    envOverride: Boolean(envPasscode),
    adminEmailConfigured: Boolean(process.env.ADMIN_EMAIL?.trim() || settings.admin_claimed_email),
  });
});

app.post('/api/admin/auth/claim', (req, res) => {
  const envPasscode = process.env.ADMIN_PASSCODE?.trim();
  if (envPasscode) {
    res.status(403).json({ error: 'Admin passcode is managed via environment secrets.' });
    return;
  }

  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const fullName = String(req.body?.fullName || 'Platform Operator').trim();

  if (!EMAIL_REGEX.test(email)) {
    res.status(400).json({ error: 'Please enter a valid operator email.' });
    return;
  }
  if (password.length < 8) {
    res.status(400).json({ error: 'Operator password must be at least 8 characters.' });
    return;
  }

  try {
    const claimTx = db.transaction(() => {
      const existingClaim = db
        .prepare("SELECT value FROM site_settings WHERE key = 'admin_claimed_hash'")
        .get() as { value: string } | undefined;

      if (existingClaim && existingClaim.value) {
        throw new Error('ALREADY_CLAIMED');
      }

      const hash = hashPassword(password);
      db.prepare(
        "INSERT OR REPLACE INTO site_settings (key, value, updated_at) VALUES ('admin_claimed_email', ?, datetime('now'))"
      ).run(email);
      db.prepare(
        "INSERT OR REPLACE INTO site_settings (key, value, updated_at) VALUES ('admin_claimed_hash', ?, datetime('now'))"
      ).run(hash);

      const existingUser = db.prepare('SELECT id FROM users WHERE email = ?').get(email) as
        | { id: number }
        | undefined;

      let adminId: number;
      if (existingUser) {
        db.prepare(
          "UPDATE users SET role = 'admin', password_hash = ?, full_name = ?, is_active = 1 WHERE id = ?"
        ).run(hash, fullName, existingUser.id);
        adminId = existingUser.id;
      } else {
        const ins = db
          .prepare(
            "INSERT INTO users (full_name, email, password_hash, role, is_active) VALUES (?, ?, ?, 'admin', 1)"
          )
          .run(fullName, email, hash);
        adminId = Number(ins.lastInsertRowid);
      }

      return db.prepare('SELECT * FROM users WHERE id = ?').get(adminId) as Record<string, unknown>;
    });

    const adminRow = claimTx.immediate();
    const token = signToken({
      userId: Number(adminRow.id),
      role: 'admin',
      email: String(adminRow.email),
    });
    res.status(201).json({ token, user: sanitizeUser(adminRow) });
  } catch (err) {
    if (err instanceof Error && err.message === 'ALREADY_CLAIMED') {
      res.status(409).json({ error: 'Admin access has already been claimed. Please sign in.' });
      return;
    }
    res.status(500).json({ error: 'Unable to complete operator setup.' });
  }
});

app.post('/api/admin/auth/login', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const envPasscode = process.env.ADMIN_PASSCODE?.trim();
  const envAdminEmail = process.env.ADMIN_EMAIL?.trim().toLowerCase();

  if (!EMAIL_REGEX.test(email) || !password) {
    res.status(400).json({ error: 'Operator email and password are required.' });
    return;
  }

  if (envPasscode) {
    if (envAdminEmail && email !== envAdminEmail) {
      res.status(401).json({ error: 'Invalid operator credentials.' });
      return;
    }
    if (!timingSafeStringEqual(password, envPasscode)) {
      res.status(401).json({ error: 'Invalid operator credentials.' });
      return;
    }

    let adminRow = db
      .prepare("SELECT * FROM users WHERE email = ? AND role = 'admin'")
      .get(email) as Record<string, unknown> | undefined;

    if (!adminRow) {
      const ins = db
        .prepare(
          "INSERT INTO users (full_name, email, password_hash, role, is_active) VALUES ('Platform Operator', ?, ?, 'admin', 1)"
        )
        .run(email, hashPassword(envPasscode));
      adminRow = db.prepare('SELECT * FROM users WHERE id = ?').get(ins.lastInsertRowid) as Record<
        string,
        unknown
      >;
    }

    const token = signToken({
      userId: Number(adminRow.id),
      role: 'admin',
      email: String(adminRow.email),
    });
    res.json({ token, user: sanitizeUser(adminRow) });
    return;
  }

  const settings = getSettingsMap();
  const claimedEmail = (settings.admin_claimed_email || '').toLowerCase();
  const claimedHash = settings.admin_claimed_hash || '';

  if (!claimedHash) {
    res.status(403).json({ error: 'Operator credentials not yet claimed. Complete setup first.' });
    return;
  }

  if (email !== claimedEmail || !verifyPassword(password, claimedHash)) {
    res.status(401).json({ error: 'Invalid operator credentials.' });
    return;
  }

  const adminRow = db
    .prepare("SELECT * FROM users WHERE email = ? AND role = 'admin' AND is_active = 1")
    .get(email) as Record<string, unknown> | undefined;

  if (!adminRow) {
    res.status(403).json({ error: 'Operator account unavailable.' });
    return;
  }

  const token = signToken({
    userId: Number(adminRow.id),
    role: 'admin',
    email: String(adminRow.email),
  });
  res.json({ token, user: sanitizeUser(adminRow) });
});

// ================= ADMIN PANEL ROUTES =================

app.get('/api/admin/stats', requireAuth, requireAdmin, (_req, res) => {
  const userStats = db
    .prepare(
      `SELECT
        COUNT(*) as total_users,
        SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END) as active_users,
        COALESCE(SUM(wallet_balance), 0) as total_wallet_liability,
        COALESCE(SUM(total_earned), 0) as total_user_earnings
       FROM users WHERE role = 'user'`
    )
    .get() as Record<string, number>;

  const taskStats = db
    .prepare(
      `SELECT
        COUNT(*) as total_tasks,
        SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) as active_tasks,
        COALESCE(SUM(current_completions), 0) as total_completions
       FROM tasks`
    )
    .get() as Record<string, number>;

  const subStats = db
    .prepare(
      `SELECT
        SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) as pending_submissions,
        SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END) as approved_submissions,
        SUM(CASE WHEN status = 'rejected' THEN 1 ELSE 0 END) as rejected_submissions
       FROM task_submissions`
    )
    .get() as Record<string, number>;

  const withdrawalStats = db
    .prepare(
      `SELECT
        SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) as pending_withdrawals,
        COALESCE(SUM(CASE WHEN status = 'pending' THEN amount ELSE 0 END), 0) as pending_withdrawal_amount,
        COALESCE(SUM(CASE WHEN status = 'approved' THEN net_amount ELSE 0 END), 0) as total_paid_out,
        COALESCE(SUM(CASE WHEN status = 'approved' THEN commission_amount ELSE 0 END), 0) as total_commission
       FROM withdrawals`
    )
    .get() as Record<string, number>;

  const recentWithdrawals = db
    .prepare(
      `SELECT w.*, u.full_name, u.email
       FROM withdrawals w
       JOIN users u ON u.id = w.user_id
       ORDER BY w.id DESC LIMIT 5`
    )
    .all();

  const recentSubmissions = db
    .prepare(
      `SELECT ts.*, u.full_name, t.title as task_title
       FROM task_submissions ts
       JOIN users u ON u.id = ts.user_id
       JOIN tasks t ON t.id = ts.task_id
       ORDER BY ts.id DESC LIMIT 6`
    )
    .all();

  res.json({
    stats: {
      total_users: Number(userStats.total_users || 0),
      active_users: Number(userStats.active_users || 0),
      total_wallet_liability: roundMoney(Number(userStats.total_wallet_liability || 0)),
      total_user_earnings: roundMoney(Number(userStats.total_user_earnings || 0)),
      total_tasks: Number(taskStats.total_tasks || 0),
      active_tasks: Number(taskStats.active_tasks || 0),
      total_completions: Number(taskStats.total_completions || 0),
      pending_submissions: Number(subStats.pending_submissions || 0),
      approved_submissions: Number(subStats.approved_submissions || 0),
      rejected_submissions: Number(subStats.rejected_submissions || 0),
      pending_withdrawals: Number(withdrawalStats.pending_withdrawals || 0),
      pending_withdrawal_amount: roundMoney(Number(withdrawalStats.pending_withdrawal_amount || 0)),
      total_paid_out: roundMoney(Number(withdrawalStats.total_paid_out || 0)),
      total_commission: roundMoney(Number(withdrawalStats.total_commission || 0)),
    },
    recentWithdrawals,
    recentSubmissions,
  });
});

// Admin Tasks CRUD
app.get('/api/admin/tasks', requireAuth, requireAdmin, (_req, res) => {
  const tasks = db.prepare('SELECT * FROM tasks ORDER BY id DESC').all() as Array<Record<string, unknown>>;
  res.json({
    tasks: tasks.map((t) => ({
      ...t,
      verification_config: (() => {
        try {
          return JSON.parse(String(t.verification_config || '{}'));
        } catch {
          return {};
        }
      })(),
    })),
  });
});

app.post('/api/admin/tasks', requireAuth, requireAdmin, (req, res) => {
  const title = String(req.body?.title || '').trim();
  const category = String(req.body?.category || '').trim();
  const shortDescription = String(req.body?.short_description || '').trim();
  const instructions = String(req.body?.instructions || '').trim();
  const rewardAmount = roundMoney(Number(req.body?.reward_amount));
  const maxCompletions = Math.floor(Number(req.body?.max_completions || 100));
  const perUserLimit = Math.floor(Number(req.body?.per_user_limit || 1));
  const estimatedMinutes = Math.floor(Number(req.body?.estimated_minutes || 5));
  const verificationMethod = String(req.body?.verification_method || 'manual_review').trim();
  const status = String(req.body?.status || 'active').trim();
  const verificationConfig = req.body?.verification_config || {};

  if (!title || !category || !shortDescription || !instructions) {
    res.status(400).json({ error: 'Title, category, summary, and instructions are required.' });
    return;
  }
  if (!Number.isFinite(rewardAmount) || rewardAmount <= 0) {
    res.status(400).json({ error: 'Reward amount must be greater than zero.' });
    return;
  }
  if (maxCompletions < 1 || perUserLimit < 1) {
    res.status(400).json({ error: 'Limits must be at least 1.' });
    return;
  }
  if (!['active', 'paused', 'archived'].includes(status)) {
    res.status(400).json({ error: 'Invalid task status.' });
    return;
  }

  const ins = db
    .prepare(
      `INSERT INTO tasks
        (title, category, short_description, instructions, reward_amount, max_completions, per_user_limit, verification_method, verification_config, estimated_minutes, status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      title,
      category,
      shortDescription,
      instructions,
      rewardAmount,
      maxCompletions,
      perUserLimit,
      verificationMethod,
      JSON.stringify(verificationConfig),
      Math.max(1, estimatedMinutes),
      status
    );

  const created = db.prepare('SELECT * FROM tasks WHERE id = ?').get(ins.lastInsertRowid);
  res.status(201).json({ task: created });
});

app.patch('/api/admin/tasks/:id', requireAuth, requireAdmin, (req, res) => {
  const taskId = Number(req.params.id);
  const existing = db.prepare('SELECT * FROM tasks WHERE id = ?').get(taskId) as Record<string, unknown> | undefined;
  if (!existing) {
    res.status(404).json({ error: 'Task not found.' });
    return;
  }

  const title = req.body?.title !== undefined ? String(req.body.title).trim() : String(existing.title);
  const category = req.body?.category !== undefined ? String(req.body.category).trim() : String(existing.category);
  const shortDescription =
    req.body?.short_description !== undefined
      ? String(req.body.short_description).trim()
      : String(existing.short_description);
  const instructions =
    req.body?.instructions !== undefined ? String(req.body.instructions).trim() : String(existing.instructions);
  const rewardAmount =
    req.body?.reward_amount !== undefined
      ? roundMoney(Number(req.body.reward_amount))
      : Number(existing.reward_amount);
  const maxCompletions =
    req.body?.max_completions !== undefined
      ? Math.floor(Number(req.body.max_completions))
      : Number(existing.max_completions);
  const perUserLimit =
    req.body?.per_user_limit !== undefined
      ? Math.floor(Number(req.body.per_user_limit))
      : Number(existing.per_user_limit);
  const estimatedMinutes =
    req.body?.estimated_minutes !== undefined
      ? Math.max(1, Math.floor(Number(req.body.estimated_minutes)))
      : Number(existing.estimated_minutes);
  const verificationMethod =
    req.body?.verification_method !== undefined
      ? String(req.body.verification_method).trim()
      : String(existing.verification_method);
  const status =
    req.body?.status !== undefined ? String(req.body.status).trim() : String(existing.status);
  const verificationConfig =
    req.body?.verification_config !== undefined
      ? JSON.stringify(req.body.verification_config)
      : String(existing.verification_config);

  if (!Number.isFinite(rewardAmount) || rewardAmount <= 0) {
    res.status(400).json({ error: 'Invalid reward amount.' });
    return;
  }
  if (!['active', 'paused', 'archived'].includes(status)) {
    res.status(400).json({ error: 'Invalid status.' });
    return;
  }

  db.prepare(
    `UPDATE tasks SET
      title = ?, category = ?, short_description = ?, instructions = ?,
      reward_amount = ?, max_completions = ?, per_user_limit = ?,
      verification_method = ?, verification_config = ?, estimated_minutes = ?,
      status = ?, updated_at = datetime('now')
     WHERE id = ?`
  ).run(
    title,
    category,
    shortDescription,
    instructions,
    rewardAmount,
    maxCompletions,
    perUserLimit,
    verificationMethod,
    verificationConfig,
    estimatedMinutes,
    status,
    taskId
  );

  const updated = db.prepare('SELECT * FROM tasks WHERE id = ?').get(taskId);
  res.json({ task: updated });
});

app.delete('/api/admin/tasks/:id', requireAuth, requireAdmin, (req, res) => {
  const taskId = Number(req.params.id);
  const existing = db.prepare('SELECT id FROM tasks WHERE id = ?').get(taskId);
  if (!existing) {
    res.status(404).json({ error: 'Task not found.' });
    return;
  }
  db.prepare('DELETE FROM tasks WHERE id = ?').run(taskId);
  res.json({ ok: true });
});

// Admin Submissions Review
app.get('/api/admin/submissions', requireAuth, requireAdmin, (_req, res) => {
  const rows = db
    .prepare(
      `SELECT ts.*, u.full_name as user_name, u.email as user_email, t.title as task_title, t.verification_method
       FROM task_submissions ts
       JOIN users u ON u.id = ts.user_id
       JOIN tasks t ON t.id = ts.task_id
       ORDER BY CASE WHEN ts.status = 'pending' THEN 0 ELSE 1 END, ts.id DESC`
    )
    .all();
  res.json({ submissions: rows });
});

app.post('/api/admin/submissions/:id/review', requireAuth, requireAdmin, (req: AuthenticatedRequest, res) => {
  const submissionId = Number(req.params.id);
  const action = String(req.body?.action || '').trim().toLowerCase();
  const note = String(req.body?.note || '').trim();

  if (action !== 'approve' && action !== 'reject') {
    res.status(400).json({ error: 'Action must be approve or reject.' });
    return;
  }

  try {
    const tx = db.transaction(() => {
      const sub = db
        .prepare('SELECT * FROM task_submissions WHERE id = ?')
        .get(submissionId) as
        | {
            id: number;
            task_id: number;
            user_id: number;
            status: string;
            reward_amount: number;
            reward_credited: number;
          }
        | undefined;

      if (!sub) throw new Error('NOT_FOUND');
      if (sub.status !== 'pending') throw new Error('ALREADY_REVIEWED');

      const task = db.prepare('SELECT title, current_completions, max_completions FROM tasks WHERE id = ?').get(
        sub.task_id
      ) as { title: string; current_completions: number; max_completions: number };

      if (action === 'approve') {
        if (sub.reward_credited === 1) throw new Error('ALREADY_CREDITED');
        if (task.current_completions >= task.max_completions) throw new Error('LIMIT_REACHED');

        const user = db
          .prepare('SELECT wallet_balance, total_earned FROM users WHERE id = ?')
          .get(sub.user_id) as { wallet_balance: number; total_earned: number };

        const reward = roundMoney(sub.reward_amount);
        const newBalance = roundMoney(user.wallet_balance + reward);
        const newEarned = roundMoney(user.total_earned + reward);

        db.prepare(
          "UPDATE users SET wallet_balance = ?, total_earned = ?, updated_at = datetime('now') WHERE id = ?"
        ).run(newBalance, newEarned, sub.user_id);

        db.prepare(
          "UPDATE tasks SET current_completions = current_completions + 1, updated_at = datetime('now') WHERE id = ?"
        ).run(sub.task_id);

        db.prepare(
          `UPDATE task_submissions
           SET status = 'approved', reward_credited = 1, verification_log = ?, reviewed_by = ?, reviewed_at = datetime('now')
           WHERE id = ?`
        ).run(
          note || 'Approved by operator review.',
          req.auth!.userId,
          submissionId
        );

        db.prepare(
          `INSERT INTO transactions
            (user_id, type, amount, balance_after, description, reference_type, reference_id)
           VALUES (?, 'task_reward', ?, ?, ?, 'submission', ?)`
        ).run(sub.user_id, reward, newBalance, `Task approved: ${task.title}`, submissionId);
      } else {
        db.prepare(
          `UPDATE task_submissions
           SET status = 'rejected', verification_log = ?, reviewed_by = ?, reviewed_at = datetime('now')
           WHERE id = ?`
        ).run(
          note || 'Rejected by operator review.',
          req.auth!.userId,
          submissionId
        );
      }

      return db.prepare('SELECT * FROM task_submissions WHERE id = ?').get(submissionId);
    });

    const updated = tx.immediate();
    res.json({ submission: updated });
  } catch (err) {
    const code = err instanceof Error ? err.message : '';
    if (code === 'NOT_FOUND') {
      res.status(404).json({ error: 'Submission not found.' });
      return;
    }
    if (code === 'ALREADY_REVIEWED' || code === 'ALREADY_CREDITED') {
      res.status(409).json({ error: 'Submission has already been processed.' });
      return;
    }
    if (code === 'LIMIT_REACHED') {
      res.status(409).json({ error: 'Task completion cap already reached.' });
      return;
    }
    res.status(500).json({ error: 'Failed to process submission review.' });
  }
});

// Admin Users Management
app.get('/api/admin/users', requireAuth, requireAdmin, (_req, res) => {
  const users = db
    .prepare("SELECT * FROM users WHERE role = 'user' ORDER BY id DESC")
    .all() as Array<Record<string, unknown>>;
  res.json({ users: users.map(sanitizeUser) });
});

app.patch('/api/admin/users/:id', requireAuth, requireAdmin, (req, res) => {
  const targetId = Number(req.params.id);
  const existing = db
    .prepare("SELECT * FROM users WHERE id = ? AND role = 'user'")
    .get(targetId) as Record<string, unknown> | undefined;

  if (!existing) {
    res.status(404).json({ error: 'Member not found.' });
    return;
  }

  if (req.body?.is_active !== undefined) {
    const nextActive = req.body.is_active ? 1 : 0;
    db.prepare("UPDATE users SET is_active = ?, updated_at = datetime('now') WHERE id = ?").run(
      nextActive,
      targetId
    );
  }

  if (req.body?.balanceAdjustment !== undefined && Number(req.body.balanceAdjustment) !== 0) {
    const delta = roundMoney(Number(req.body.balanceAdjustment));
    const reason = String(req.body?.reason || 'Operator balance adjustment').trim();
    try {
      const tx = db.transaction(() => {
        const u = db.prepare('SELECT wallet_balance, total_earned FROM users WHERE id = ?').get(targetId) as {
          wallet_balance: number;
          total_earned: number;
        };
        const nextBalance = roundMoney(u.wallet_balance + delta);
        if (nextBalance < 0) throw new Error('NEGATIVE_BALANCE');
        const nextEarned = delta > 0 ? roundMoney(u.total_earned + delta) : u.total_earned;
        db.prepare(
          "UPDATE users SET wallet_balance = ?, total_earned = ?, updated_at = datetime('now') WHERE id = ?"
        ).run(nextBalance, nextEarned, targetId);
        db.prepare(
          `INSERT INTO transactions
            (user_id, type, amount, balance_after, description, reference_type, reference_id)
           VALUES (?, 'admin_adjustment', ?, ?, ?, 'admin', ?)`
        ).run(targetId, delta, nextBalance, reason, targetId);
      });
      tx.immediate();
    } catch (err) {
      if (err instanceof Error && err.message === 'NEGATIVE_BALANCE') {
        res.status(400).json({ error: 'Adjustment would result in a negative wallet balance.' });
        return;
      }
      res.status(500).json({ error: 'Balance adjustment failed.' });
      return;
    }
  }

  const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(targetId) as Record<string, unknown>;
  res.json({ user: sanitizeUser(updated) });
});

// Admin Withdrawals Management
app.get('/api/admin/withdrawals', requireAuth, requireAdmin, (_req, res) => {
  const rows = db
    .prepare(
      `SELECT w.*, u.full_name as user_name, u.email as user_email
       FROM withdrawals w
       JOIN users u ON u.id = w.user_id
       ORDER BY CASE WHEN w.status = 'pending' THEN 0 ELSE 1 END, w.id DESC`
    )
    .all();
  res.json({ withdrawals: rows });
});

app.post('/api/admin/withdrawals/:id/process', requireAuth, requireAdmin, (req: AuthenticatedRequest, res) => {
  const withdrawalId = Number(req.params.id);
  const action = String(req.body?.action || '').trim().toLowerCase();
  const trxId = String(req.body?.trxId || '').trim();
  const adminNote = String(req.body?.adminNote || '').trim();

  if (action !== 'approve' && action !== 'reject') {
    res.status(400).json({ error: 'Action must be approve or reject.' });
    return;
  }
  if (action === 'approve' && trxId.length < 4) {
    res.status(400).json({ error: 'A valid bKash/Nagad transaction ID (TrxID) is required to confirm payout.' });
    return;
  }

  try {
    const tx = db.transaction(() => {
      const w = db.prepare('SELECT * FROM withdrawals WHERE id = ?').get(withdrawalId) as
        | {
            id: number;
            user_id: number;
            method: string;
            account_number: string;
            amount: number;
            net_amount: number;
            status: string;
          }
        | undefined;

      if (!w) throw new Error('NOT_FOUND');
      if (w.status !== 'pending') throw new Error('ALREADY_PROCESSED');

      const user = db
        .prepare('SELECT wallet_balance, pending_withdrawal, total_withdrawn FROM users WHERE id = ?')
        .get(w.user_id) as { wallet_balance: number; pending_withdrawal: number; total_withdrawn: number };

      const newPending = Math.max(0, roundMoney(user.pending_withdrawal - w.amount));

      if (action === 'approve') {
        const newWithdrawn = roundMoney(user.total_withdrawn + w.amount);
        db.prepare(
          "UPDATE users SET pending_withdrawal = ?, total_withdrawn = ?, updated_at = datetime('now') WHERE id = ?"
        ).run(newPending, newWithdrawn, w.user_id);

        db.prepare(
          `UPDATE withdrawals
           SET status = 'approved', trx_id = ?, admin_note = ?, processed_by = ?, processed_at = datetime('now')
           WHERE id = ?`
        ).run(trxId, adminNote || 'Disbursed and verified.', req.auth!.userId, withdrawalId);

        db.prepare(
          `INSERT INTO transactions
            (user_id, type, amount, balance_after, description, reference_type, reference_id)
           VALUES (?, 'withdrawal_completed', 0, ?, ?, 'withdrawal', ?)`
        ).run(
          w.user_id,
          roundMoney(user.wallet_balance),
          `${w.method === 'bkash' ? 'bKash' : 'Nagad'} payout settled · TrxID ${trxId}`,
          withdrawalId
        );
      } else {
        const refundedBalance = roundMoney(user.wallet_balance + w.amount);
        db.prepare(
          "UPDATE users SET wallet_balance = ?, pending_withdrawal = ?, updated_at = datetime('now') WHERE id = ?"
        ).run(refundedBalance, newPending, w.user_id);

        db.prepare(
          `UPDATE withdrawals
           SET status = 'rejected', admin_note = ?, processed_by = ?, processed_at = datetime('now')
           WHERE id = ?`
        ).run(adminNote || 'Rejected by operator.', req.auth!.userId, withdrawalId);

        db.prepare(
          `INSERT INTO transactions
            (user_id, type, amount, balance_after, description, reference_type, reference_id)
           VALUES (?, 'withdrawal_refund', ?, ?, ?, 'withdrawal', ?)`
        ).run(
          w.user_id,
          w.amount,
          refundedBalance,
          `Withdrawal refunded (${adminNote || 'Operator rejected'})`,
          withdrawalId
        );
      }

      return db.prepare('SELECT * FROM withdrawals WHERE id = ?').get(withdrawalId);
    });

    const updated = tx.immediate();
    res.json({ withdrawal: updated });
  } catch (err) {
    const code = err instanceof Error ? err.message : '';
    if (code === 'NOT_FOUND') {
      res.status(404).json({ error: 'Withdrawal request not found.' });
      return;
    }
    if (code === 'ALREADY_PROCESSED') {
      res.status(409).json({ error: 'Withdrawal has already been processed.' });
      return;
    }
    res.status(500).json({ error: 'Failed to process withdrawal.' });
  }
});

// Admin Verification Methods Config
app.get('/api/admin/verification-methods', requireAuth, requireAdmin, (_req, res) => {
  const methods = db.prepare('SELECT * FROM verification_methods ORDER BY key ASC').all();
  res.json({ methods });
});

app.patch('/api/admin/verification-methods/:key', requireAuth, requireAdmin, (req, res) => {
  const key = String(req.params.key || '').trim();
  const existing = db.prepare('SELECT * FROM verification_methods WHERE key = ?').get(key) as
    | Record<string, unknown>
    | undefined;
  if (!existing) {
    res.status(404).json({ error: 'Verification method not found.' });
    return;
  }

  const isEnabled =
    req.body?.is_enabled !== undefined ? (req.body.is_enabled ? 1 : 0) : Number(existing.is_enabled);
  const autoApprove =
    req.body?.auto_approve !== undefined ? (req.body.auto_approve ? 1 : 0) : Number(existing.auto_approve);
  const timeoutMs =
    req.body?.timeout_ms !== undefined
      ? Math.max(2000, Math.min(15000, Number(req.body.timeout_ms)))
      : Number(existing.timeout_ms);

  db.prepare(
    "UPDATE verification_methods SET is_enabled = ?, auto_approve = ?, timeout_ms = ?, updated_at = datetime('now') WHERE key = ?"
  ).run(isEnabled, autoApprove, timeoutMs, key);

  const updated = db.prepare('SELECT * FROM verification_methods WHERE key = ?').get(key);
  res.json({ method: updated });
});

// Admin All Transactions
app.get('/api/admin/transactions', requireAuth, requireAdmin, (_req, res) => {
  const rows = db
    .prepare(
      `SELECT tx.*, u.full_name as user_name, u.email as user_email
       FROM transactions tx
       JOIN users u ON u.id = tx.user_id
       ORDER BY tx.id DESC LIMIT 200`
    )
    .all();
  res.json({ transactions: rows });
});

// Admin Website & Payment Settings
app.get('/api/admin/settings', requireAuth, requireAdmin, (_req, res) => {
  const s = getSettingsMap();
  const gateways = getPaymentGatewayCapabilities();
  res.json({
    settings: {
      site_name: s.site_name || 'PROXIFY.DESIGN',
      tagline: s.tagline || '',
      currency_symbol: s.currency_symbol || '৳',
      currency_code: s.currency_code || 'BDT',
      min_withdrawal: Number(s.min_withdrawal || 200),
      withdrawal_commission_pct: Number(s.withdrawal_commission_pct || 2.5),
      bkash_enabled: s.bkash_enabled === '1',
      bkash_label: s.bkash_label || 'bKash Personal / Agent',
      bkash_min: Number(s.bkash_min || 200),
      bkash_max: Number(s.bkash_max || 25000),
      nagad_enabled: s.nagad_enabled === '1',
      nagad_label: s.nagad_label || 'Nagad Personal',
      nagad_min: Number(s.nagad_min || 200),
      nagad_max: Number(s.nagad_max || 25000),
      registration_enabled: s.registration_enabled !== '0',
      maintenance_mode: s.maintenance_mode === '1',
      support_email: s.support_email || 'payouts@proxify.design',
    },
    gateways,
  });
});

app.patch('/api/admin/settings', requireAuth, requireAdmin, (req, res) => {
  const allowedKeys = [
    'site_name',
    'tagline',
    'min_withdrawal',
    'withdrawal_commission_pct',
    'bkash_enabled',
    'bkash_label',
    'bkash_min',
    'bkash_max',
    'nagad_enabled',
    'nagad_label',
    'nagad_min',
    'nagad_max',
    'registration_enabled',
    'maintenance_mode',
    'support_email',
  ];

  const upsert = db.prepare(
    "INSERT OR REPLACE INTO site_settings (key, value, updated_at) VALUES (?, ?, datetime('now'))"
  );

  for (const key of allowedKeys) {
    if (req.body?.[key] === undefined) continue;
    let val = req.body[key];
    if (typeof val === 'boolean') {
      val = val ? '1' : '0';
    } else {
      val = String(val).trim();
    }
    if (key === 'min_withdrawal' || key === 'bkash_min' || key === 'nagad_min') {
      const n = Number(val);
      if (!Number.isFinite(n) || n < 10) {
        res.status(400).json({ error: `${key} must be at least 10.` });
        return;
      }
      val = String(roundMoney(n));
    }
    if (key === 'withdrawal_commission_pct') {
      const n = Number(val);
      if (!Number.isFinite(n) || n < 0 || n > 25) {
        res.status(400).json({ error: 'Commission percentage must be between 0 and 25.' });
        return;
      }
      val = String(roundMoney(n));
    }
    upsert.run(key, val);
  }

  res.json({ ok: true });
});

// ================= VITE DEV MIDDLEWARE / PRODUCTION STATIC =================

async function startServer() {
  const port = Number(process.env.PORT || 3000);
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found.');
      }
    });
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`PROXIFY.DESIGN server running on http://0.0.0.0:${port}`);
  });
}

startServer();
