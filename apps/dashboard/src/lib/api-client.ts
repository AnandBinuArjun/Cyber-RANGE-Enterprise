/**
 * CyberRange Enterprise — Typed REST API v1 Client & Design System Tokens
 * Strictly aligned with API_CONTRACTS.md, DESIGN.md, and FastAPI OpenAPI schema.
 * Never fabricates telemetry, chart values, or connector statuses.
 */

export const DESIGN_TOKENS = {
  colors: {
    background: "#090A0B",
    surface: "#141618",
    surfaceSecondary: "#202326",
    border: "#34383D",
    text: "#F2F0E9",
    muted: "#9CA3AF",
    accent: "#FF6B35",
    healthy: "#52E5B5",
  },
  navigation: [
    "Overview",
    "Assets",
    "Alerts",
    "Cases",
    "Detections",
    "Identity",
    "Cloud",
    "Network",
    "Evidence",
    "Playbooks",
    "Compliance",
    "Integrations",
    "Settings",
  ] as const,
} as const;

export type DataMode = "live" | "fixture";
export type LabRole = "viewer" | "analyst" | "responder" | "approver" | "admin" | "auditor";
export type Severity = "low" | "medium" | "high" | "critical";
export type AssetStatus = "online" | "stale" | "offline" | "isolated";
export type AlertStatus = "new" | "triaged" | "in_case" | "benign" | "closed";
export type CaseStatus = "open" | "investigating" | "contained" | "closed";
export type RuleBackend = "sigma" | "splunk" | "kql" | "yara";
export type RuleStatus = "draft" | "testing" | "active" | "deprecated";
export type ActionType =
  | "isolate_host"
  | "disable_synthetic_user"
  | "revoke_sessions"
  | "block_internal_ip"
  | "restore_snapshot";
export type ActionState =
  | "pending_approval"
  | "approved"
  | "rejected"
  | "queued"
  | "executing"
  | "completed"
  | "failed"
  | "rolled_back"
  | "expired";

export interface ProblemDetails {
  type: string;
  title: string;
  status: number;
  detail: string;
  instance?: string;
  correlation_id: string;
  errors?: Array<{ loc: string[]; msg: string; type: string }>;
}

export interface PaginatedResponse<T> {
  items: T[];
  next_cursor: string | null;
  total_returned: number;
  data_mode: DataMode;
}

export interface HealthResponse {
  status: "ok" | "degraded";
  version: string;
  data_mode: DataMode;
  timestamp: string;
}

export interface Asset {
  id: string;
  lab_id: string;
  external_id: string;
  hostname: string;
  platform: string;
  last_seen: string;
  status: AssetStatus;
}

export interface Alert {
  id: string;
  lab_id: string;
  event_id: string;
  rule_id: string | null;
  severity: Severity;
  status: AlertStatus;
  dedup_key: string;
}

export interface AlertDetail extends Alert {
  source_event_id: string;
  connector_id: string;
  asset_id: string | null;
  occurred_at: string;
  ingested_at: string;
  summary: string;
  raw_ref: string;
}

export interface Case {
  id: string;
  lab_id: string;
  title: string;
  severity: Severity;
  status: CaseStatus;
  owner_id: string | null;
  version: number;
  opened_at: string;
  closed_at: string | null;
}

export interface ActionRequestPayload {
  case_id: string;
  asset_id: string;
  type: ActionType;
  parameters: Record<string, unknown>;
}

export interface ActionRecord {
  id: string;
  lab_id: string;
  case_id: string;
  asset_id: string;
  action_type: ActionType;
  parameters: Record<string, unknown>;
  parameter_hash: string;
  state: ActionState;
  requested_by: string;
  expires_at: string;
  idempotency_key: string;
}

export class CyberRangeApiError extends Error {
  public readonly problem: ProblemDetails;

  constructor(problem: ProblemDetails) {
    super(`[${problem.status}] ${problem.title}: ${problem.detail} (correlation_id=${problem.correlation_id})`);
    this.name = "CyberRangeApiError";
    this.problem = problem;
  }
}

export class CyberRangeApiClient {
  private readonly baseUrl: string;
  private readonly getAccessToken: () => string | null;

  constructor(baseUrl: string, getAccessToken: () => string | null) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.getAccessToken = getAccessToken;
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers ?? {});
    headers.set("Accept", "application/json, application/problem+json");
    const token = this.getAccessToken();
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
    const response = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers,
    });
    if (!response.ok) {
      const problem = (await response.json()) as ProblemDetails;
      throw new CyberRangeApiError(problem);
    }
    return (await response.json()) as T;
  }

  public async getHealth(): Promise<HealthResponse> {
    return this.request<HealthResponse>("/health");
  }

  public async listAssets(
    labId: string,
    params?: { cursor?: string; status?: AssetStatus; limit?: number }
  ): Promise<PaginatedResponse<Asset>> {
    const query = new URLSearchParams();
    if (params?.cursor) query.set("cursor", params.cursor);
    if (params?.status) query.set("status", params.status);
    if (params?.limit) query.set("limit", String(params.limit));
    const qs = query.toString() ? `?${query.toString()}` : "";
    return this.request<PaginatedResponse<Asset>>(`/labs/${encodeURIComponent(labId)}/assets${qs}`);
  }

  public async listAlerts(
    labId: string,
    params?: { cursor?: string; severity?: Severity; status?: AlertStatus; from?: string; to?: string }
  ): Promise<PaginatedResponse<Alert>> {
    const query = new URLSearchParams();
    if (params?.cursor) query.set("cursor", params.cursor);
    if (params?.severity) query.set("severity", params.severity);
    if (params?.status) query.set("status", params.status);
    if (params?.from) query.set("from", params.from);
    if (params?.to) query.set("to", params.to);
    const qs = query.toString() ? `?${query.toString()}` : "";
    return this.request<PaginatedResponse<Alert>>(`/labs/${encodeURIComponent(labId)}/alerts${qs}`);
  }

  public async createCase(
    labId: string,
    payload: { title: string; severity: Severity; alert_ids: string[] }
  ): Promise<Case> {
    return this.request<Case>(`/labs/${encodeURIComponent(labId)}/cases`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  }

  public async requestAction(
    labId: string,
    payload: ActionRequestPayload,
    idempotencyKey: string
  ): Promise<ActionRecord> {
    return this.request<ActionRecord>(`/labs/${encodeURIComponent(labId)}/actions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": idempotencyKey,
      },
      body: JSON.stringify(payload),
    });
  }
}
