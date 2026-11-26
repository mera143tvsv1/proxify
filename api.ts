export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export async function apiFetch<T>(
  path: string,
  options: {
    method?: string;
    body?: unknown;
    token?: string | null;
  } = {}
): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }

  const response = await fetch(path, {
    method: options.method || 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new ApiError(data?.error || `Request failed (${response.status})`, response.status);
  }
  return data as T;
}

export function formatMoney(amount: number, symbol = '৳'): string {
  const safe = Number.isFinite(amount) ? amount : 0;
  return `${symbol}${safe.toLocaleString('en-US', {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  })}`;
}

export function formatDateTime(raw: string | null | undefined): string {
  if (!raw) return '—';
  const normalized = raw.includes('T') ? raw : raw.replace(' ', 'T') + 'Z';
  const date = new Date(normalized);
  if (Number.isNaN(date.getTime())) return raw;
  return date.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function verificationMethodLabel(method: string): string {
  switch (method) {
    case 'github_api':
      return 'GitHub API Verification';
    case 'http_meta_check':
      return 'HTTPS Live Check';
    case 'dns_txt_check':
      return 'DNS TXT Lookup';
    case 'server_rubric':
      return 'Automated Assessment';
    case 'manual_review':
      return 'Operator Review';
    default:
      return method;
  }
}

export function txTypeLabel(type: string): string {
  switch (type) {
    case 'task_reward':
      return 'Task Reward';
    case 'withdrawal_hold':
      return 'Withdrawal Hold';
    case 'withdrawal_completed':
      return 'Payout Settled';
    case 'withdrawal_refund':
      return 'Withdrawal Refund';
    case 'admin_adjustment':
      return 'Operator Adjustment';
    default:
      return type;
  }
}
