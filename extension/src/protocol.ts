export const WIRE = {
  "version": 3,
  "host": "dev.octoii.browser",
  "extension_max_frame": 1048576,
  "bridge_max_frame": 8388608,
  "methods": ["open", "observe", "act", "handoff.begin", "handoff.wait", "close", "release", "list", "validate.url", "cdp.call", "handoff.remote_attach", "handoff.remote_detach", "handoff.remote_call", "handoff.resolve"],
  "events": ["extension_hello", "policy_changed", "tab_lent", "tab_reclaimed", "tab_closed", "tab_navigated", "handoff_resolved", "cite_selected", "cdp_event", "tab_adopted"]
} as const;

export type Method = (typeof WIRE.methods)[number];

export interface OpenRequest {
  url: string;
  location: "user_browser";
  viewport?: Viewport | null;
  label?: string | null;
  idle_ttl_secs?: number | null;
}

export interface Viewport {
  width: number;
  height: number;
  device_scale_factor: number;
}

export interface CiteSelection {
  selector: string;
  tag_name: string;
  text: string;
  bounds: [number, number, number, number];
}

export type HandoffReason =
  | "login" | "two_factor" | "passkey" | "captcha" | "payment" | "permission"
  | { custom: string };

export interface Handoff {
  state: "waiting_for_human";
  handoff_id: string;
  handle_id: string;
  origin: string;
  expires_at_ms: number | null;
  reason: HandoffReason;
  instructions: string;
  started_at_ms: number;
}

export type Resolution = "continue" | "reclaim";

export interface OpenParams {
  request: OpenRequest;
  origin: string;
}

export interface CdpCall {
  tab_id: number;
  command: string;
  params: Record<string, unknown>;
}

export interface RemoteHandoffParams {
  tab_id: number;
  handoff_id: string;
}

export type RemoteHandoffCall = RemoteHandoffParams & CdpCall;

export interface ResolveHandoffParams extends RemoteHandoffParams {
  resolution: Resolution;
}

export type BridgeEvent =
  | { kind: "extension_hello"; version: number; allowed_origins: string[] }
  | { kind: "policy_changed"; allowed_origins: string[] }
  | { kind: "tab_lent" | "tab_navigated"; tab_id: number; url: string }
  | { kind: "tab_reclaimed" | "tab_closed"; tab_id: number }
  | { kind: "handoff_resolved"; tab_id: number; handoff_id: string; resolution: Resolution; url: string | null }
  | { kind: "cite_selected"; tab_id: number; selection: CiteSelection }
  | { kind: "cdp_event"; tab_id: number; method: string; params: object }
  | { kind: "tab_adopted"; tab_id: number; opener_id: number; url: string; group_id: number };

export interface BridgeError {
  code: "policy_denied" | "invalid_url" | "tab_not_leased" | "handle_not_found" |
    "stale_element_ref" | "handoff_pending" | "handoff_reclaimed" | "handoff_not_active" |
    "origin_or_rp_mismatch" | "eval_approval_mismatch" |
    "payload_too_large" | "timeout" | "backend_unavailable" | "protocol" | "io";
  detail?: string;
}

export type BridgeFrame =
  | { type: "request"; id: number; method: Method; params: unknown }
  | { type: "response"; id: number; ok: true; result?: unknown }
  | { type: "response"; id: number; ok: false; error: BridgeError }
  | { type: "event"; event: BridgeEvent };

export class BridgeFailure extends Error {
  constructor(readonly fault: BridgeError) {
    super(fault.detail ?? fault.code);
  }
}

export type PopupCommand =
  | { kind: "status"; tab_id: number }
  | { kind: "lend" | "reclaim" | "continue" | "cite"; tab_id: number }
  | { kind: "allow_origin" | "deny_origin"; origin: string };

export interface PopupStatus {
  connected: boolean;
  agents: number;
  origins: string[];
  lent: boolean;
  leased: boolean;
  waiting: boolean;
}
