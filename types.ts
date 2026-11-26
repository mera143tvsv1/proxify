export type UserRole = 'user' | 'admin';

export interface UserProfile {
  id: number;
  full_name: string;
  email: string;
  phone: string;
  role: UserRole;
  wallet_balance: number;
  pending_withdrawal: number;
  total_earned: number;
  total_withdrawn: number;
  bkash_number: string;
  nagad_number: string;
  is_active: boolean;
  is_demo: boolean;
  created_at: string;
}

export interface RubricQuestion {
  id: string;
  prompt: string;
  options: string[];
  answer?: string;
}

export interface TaskItem {
  id: number;
  title: string;
  category: string;
  short_description: string;
  instructions: string;
  reward_amount: number;
  max_completions: number;
  current_completions: number;
  per_user_limit: number;
  verification_method: string;
  verification_config: {
    mode?: string;
    minPublicRepos?: number;
    targetRepo?: string;
    requiredToken?: string;
    caseInsensitive?: boolean;
    minNotesLength?: number;
    requireUrl?: boolean;
    questions?: RubricQuestion[];
    [key: string]: unknown;
  };
  estimated_minutes: number;
  status: 'active' | 'paused' | 'archived';
  created_at: string;
  remaining_slots?: number;
  user_submission_count?: number;
  user_latest_status?: string | null;
  can_submit?: boolean;
}

export interface TaskSubmission {
  id: number;
  task_id: number;
  user_id: number;
  task_title?: string;
  task_category?: string;
  full_name?: string;
  user_name?: string;
  user_email?: string;
  verification_method?: string;
  evidence_payload: string;
  evidence_summary: string;
  status: 'pending' | 'approved' | 'rejected';
  verification_log: string;
  reward_amount: number;
  reward_credited: number;
  reviewed_at: string | null;
  created_at: string;
}

export interface WithdrawalItem {
  id: number;
  user_id: number;
  full_name?: string;
  user_name?: string;
  user_email?: string;
  method: 'bkash' | 'nagad';
  account_number: string;
  amount: number;
  commission_amount: number;
  net_amount: number;
  status: 'pending' | 'approved' | 'rejected';
  gateway_mode: 'manual_verified' | 'merchant_api';
  trx_id: string;
  admin_note: string;
  processed_at: string | null;
  created_at: string;
}

export interface TransactionItem {
  id: number;
  user_id: number;
  user_name?: string;
  user_email?: string;
  type: 'task_reward' | 'withdrawal_hold' | 'withdrawal_completed' | 'withdrawal_refund' | 'admin_adjustment';
  amount: number;
  balance_after: number;
  description: string;
  reference_type: string;
  reference_id: number | null;
  created_at: string;
}

export interface PublicSiteConfig {
  site_name: string;
  tagline: string;
  currency_symbol: string;
  currency_code: string;
  min_withdrawal: number;
  withdrawal_commission_pct: number;
  bkash_enabled: boolean;
  bkash_label: string;
  bkash_min: number;
  bkash_max: number;
  nagad_enabled: boolean;
  nagad_label: string;
  nagad_min: number;
  nagad_max: number;
  registration_enabled: boolean;
  maintenance_mode: boolean;
  support_email: string;
  gateways: {
    bkash_merchant_api: boolean;
    nagad_merchant_api: boolean;
  };
}

export interface VerificationMethodItem {
  key: string;
  name: string;
  description: string;
  provider: string;
  is_enabled: number;
  auto_approve: number;
  timeout_ms: number;
  config_json: string;
  updated_at: string;
}

export interface AdminStats {
  total_users: number;
  active_users: number;
  total_wallet_liability: number;
  total_user_earnings: number;
  total_tasks: number;
  active_tasks: number;
  total_completions: number;
  pending_submissions: number;
  approved_submissions: number;
  rejected_submissions: number;
  pending_withdrawals: number;
  pending_withdrawal_amount: number;
  total_paid_out: number;
  total_commission: number;
}
