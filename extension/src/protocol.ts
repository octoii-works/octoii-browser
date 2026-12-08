export const WIRE = {
  "version": 1,
  "host": "dev.octoii.browser",
  "extension_max_frame": 1048576,
  "bridge_max_frame": 4194304,
  "methods": ["open", "observe", "act", "handoff.begin", "handoff.wait", "close", "release", "list", "validate.url"],
  "events": ["extension_hello", "policy_changed", "tab_lent", "tab_reclaimed", "tab_closed", "tab_navigated", "handoff_resolved", "cite_selected"]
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

export interface ObserveRequest {
  include_text: boolean;
  include_a11y: boolean;
  include_screenshot: boolean;
  annotate_screenshot: boolean;
  diag_cursor?: number | null;
  max_text_bytes: number;
  max_a11y_nodes: number;
  max_screenshot_bytes: number;
}

export interface A11yNode {
  ref_id: string;
  role: string;
  name: string;
  value: string | null;
  description: string | null;
  focused: boolean;
  disabled: boolean;
  interactive: boolean;
  in_viewport: boolean;
  parent_index: number | null;
}

export interface ObservedTab {
  url: string;
  title: string;
  epoch: number;
  text: string | null;
  text_truncated: boolean;
  a11y: A11yNode[];
  a11y_truncated: boolean;
  screenshot: string | null;
}

export interface CiteSelection {
  selector: string;
  tag_name: string;
  text: string;
  bounds: [number, number, number, number];
}

export type BrowserAction =
  | { kind: "navigate"; url: string }
  | { kind: "back" | "forward" }
  | { kind: "reload"; ignore_cache: boolean }
  | { kind: "click"; ref_id: string; button: "left" | "middle" | "right"; click_count: number }
  | { kind: "type"; ref_id: string; text: string; clear_first: boolean; submit: boolean }
  | { kind: "press"; key: string; modifiers: ("alt" | "ctrl" | "meta" | "shift")[] }
  | { kind: "select"; ref_id: string; values: string[] }
  | { kind: "hover"; ref_id: string }
  | { kind: "scroll"; delta_x: number; delta_y: number; ref_id?: string | null }
  | { kind: "upload"; ref_id: string; paths: string[] }
  | { kind: "resize"; viewport: Viewport }
  | { kind: "dialog"; accept: boolean; prompt_text?: string | null }
  | { kind: "eval"; script: string; approval_digest: string };

export type HandoffReason =
  | "login" | "two_factor" | "passkey" | "captcha" | "payment" | "permission"
  | { custom: string };

export interface Handoff {
  state: "waiting_for_human";
  handoff_id: string;
  reason: HandoffReason;
  instructions: string;
  started_at_ms: number;
}

export type Resolution = "continue" | "reclaim";

export type BridgeEvent =
  | { kind: "extension_hello"; version: number; allowed_origins: string[] }
  | { kind: "policy_changed"; allowed_origins: string[] }
  | { kind: "tab_lent" | "tab_navigated"; tab_id: number; url: string }
  | { kind: "tab_reclaimed" | "tab_closed"; tab_id: number }
  | { kind: "handoff_resolved"; tab_id: number; handoff_id: string; resolution: Resolution; url: string | null }
  | { kind: "cite_selected"; tab_id: number; selection: CiteSelection };

export interface BridgeError {
  code: "policy_denied" | "invalid_url" | "tab_not_leased" | "handle_not_found" |
    "stale_element_ref" | "handoff_pending" | "handoff_reclaimed" | "eval_approval_mismatch" |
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
