// Shapes returned by the Django API (backend/api/serializers.py).

export type Role = "analyst" | "approver";
export interface Membership { tenant: string; name: string; role: Role }
export interface Me { username: string; memberships: Membership[] }

export type RunStatus =
  | "queued" | "running" | "awaiting_approval" | "completed" | "budget_exceeded"
  | "no_verdict" | "refused" | "failed" | "not_found";

export const ACTIVE: RunStatus[] = ["queued", "running", "awaiting_approval"];

export interface Alert {
  external_id: string; type: string; severity: "low" | "medium" | "high" | "critical";
  title: string; description: string; entities: Record<string, string>;
  occurred_at: string; received_at: string;
  latest_run: { id: string; status: RunStatus; needs_review: boolean; verdict: string | null } | null;
}

export interface RecommendedAction { action: string; target: string; reason: string }
export interface Verdict {
  verdict: "true_positive" | "false_positive" | "inconclusive"; confidence: string; summary: string;
  evidence: string[]; mitre_techniques: string[]; recommended_actions: RecommendedAction[];
}

export interface Run {
  id: string; status: RunStatus;
  alert: { external_id: string; type: string; severity: string; title: string };
  requested_by: string | null; model: string; effort: string; prompt_version: string;
  verdict: Verdict | null; error: string; model_calls: number;
  input_tokens: number; output_tokens: number; cache_read_tokens: number; cache_write_tokens: number;
  cost_usd: string | null; injection_detected: boolean; needs_review: boolean;
  created_at: string; started_at: string | null; finished_at: string | null;
}

export interface Taint { field: string; path: string; excerpt: string }

export interface Approval {
  id: string; run_id: string; alert: string; action: string; target: string;
  agent_reason: string; blast_radius: string; taint: Taint[];
  status: "pending" | "approved" | "denied" | "expired";
  requested_at: string; expires_at: string; decided_at: string | null;
  decided_by: string | null; decision_note: string;
}

export interface Step { seq: number; type: string; at: string; data: Record<string, unknown> }

export interface OverviewCounts {
  pending_approvals: number; injection_runs_7d: number; open_alerts: number; needs_review: number; active_runs: number;
}
export interface Overview { counts: OverviewCounts; recent_runs: Run[] }
