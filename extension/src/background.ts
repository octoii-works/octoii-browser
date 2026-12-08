import { driveDocument, type DriverCommand, type DriverResult } from "./content-driver.js";
import { NativeLink } from "./native.js";
import {
  BridgeFailure, WIRE, type BrowserAction, type CiteSelection, type Handoff,
  type Method, type ObserveRequest, type OpenRequest, type PopupCommand,
  type PopupStatus, type Resolution,
} from "./protocol.js";
import { GRANTS_KEY, grantedOrigins, httpUrl, permissionPattern, siteOrigin, storedOrigins } from "./site.js";

interface Lease {
  id: number;
  kind: "agent" | "lent";
  origin: string;
  refs?: number;
  handoff?: Handoff;
  bannerDocument?: string;
  citeDocument?: string;
}

interface DocumentRef {
  id: string;
  url: string;
}

const leases = new Map<number, Lease>();
const groups = new Map<number, number>();
const native = new NativeLink(grantedOrigins, dispatch, disconnect);
let epoch = 0;
let activation = 0;
let opening = Promise.resolve();

chrome.runtime.onStartup.addListener(() => native.start());
chrome.runtime.onInstalled.addListener(() => native.start());
chrome.tabs.onActivated.addListener(() => { activation++; });
chrome.windows.onFocusChanged.addListener(() => { activation++; });
chrome.tabGroups.onRemoved.addListener((group) => {
  if (groups.get(group.windowId) === group.id) groups.delete(group.windowId);
});
chrome.tabs.onRemoved.addListener((id) => {
  if (leases.delete(id) && native.connected) native.event({ kind: "tab_closed", tab_id: id });
});
chrome.tabs.onUpdated.addListener((id, change, tab) => {
  const lease = leases.get(id);
  if (!lease) return;
  if (change.status === "loading" || change.url) {
    lease.refs = undefined;
    lease.citeDocument = undefined;
  }
  void trackNavigation(lease, change, tab).catch(() => {});
});
chrome.permissions.onRemoved.addListener(() => {
  void syncGrants().catch(() => {});
});
chrome.runtime.onMessage.addListener((message: unknown, sender, reply) => {
  if (sender.id !== chrome.runtime.id || !message || typeof message !== "object") return false;
  let task: Promise<unknown>;
  if (sender.url === chrome.runtime.getURL("popup.html")) {
    task = popup(message as PopupCommand);
  } else if (sender.tab?.id !== undefined && sender.frameId === 0 && sender.documentId) {
    task = contentMessage(sender.tab.id, sender.documentId, message as Record<string, unknown>);
  } else return false;
  void task.then(
    (result) => reply({ ok: true, result }),
    (error: unknown) => reply({ ok: false, error: error instanceof BridgeFailure ? error.message : "Chromium could not complete the operation" }),
  );
  return true;
});
native.start();

function installed(id: number): Lease {
  const lease = leases.get(id);
  if (!lease) throw new BridgeFailure({ code: "tab_not_leased" });
  return lease;
}

function active(id: number): Lease {
  const lease = installed(id);
  if (lease.handoff) throw new BridgeFailure({ code: "handoff_pending" });
  return lease;
}

function current(lease: Lease): void {
  if (leases.get(lease.id) !== lease) throw new BridgeFailure({ code: "tab_not_leased" });
}

async function dispatch(method: Method, params: unknown): Promise<unknown> {
  if (!params || typeof params !== "object") throw new BridgeFailure({ code: "protocol" });
  if (method === "open") {
    const next = opening.then(() => open(params as OpenRequest));
    opening = next.then(() => {}, () => {});
    return next;
  }
  const { tab_id } = params as { tab_id: number };
  if (!Number.isSafeInteger(tab_id)) throw new BridgeFailure({ code: "protocol" });
  switch (method) {
    case "observe": return observe(active(tab_id), (params as { request: ObserveRequest }).request);
    case "act":
      await act(active(tab_id), (params as { request: BrowserAction }).request);
      return { value: null };
    case "handoff.begin":
      await handoff(active(tab_id), (params as { state: Handoff }).state);
      return null;
    case "close":
      await close(installed(tab_id));
      return null;
    case "release":
      await release(installed(tab_id));
      return null;
    default: throw new BridgeFailure({ code: "protocol" });
  }
}

async function open(request: OpenRequest): Promise<{ tab_id: number; url: string; group_id: number }> {
  if (request.location !== "user_browser") throw new BridgeFailure({ code: "protocol" });
  if (request.viewport) {
    throw new BridgeFailure({ code: "policy_denied", detail: "Viewport emulation is available in Host" });
  }
  const requested = httpUrl(request.url);
  const expected = await native.validate({ scope: "granted", url: requested.href });
  if (expected !== requested.origin || !(await grantedOrigins()).includes(expected)) {
    throw new BridgeFailure({ code: "policy_denied", detail: "Approve this origin in the Octoii popup" });
  }
  const tab = await chrome.tabs.create({ url: "about:blank", active: false });
  if (tab.id === undefined) throw new BridgeFailure({ code: "protocol" });
  const id = tab.id;
  try {
    const group = groups.get(tab.windowId);
    const groupId = await chrome.tabs.group(group === undefined ?
      { tabIds: [id], createProperties: { windowId: tab.windowId } } :
      { tabIds: [id], groupId: group });
    groups.set(tab.windowId, groupId);
    await chrome.tabGroups.update(groupId, { title: "Octoii Agents", color: "blue", collapsed: true });
    if (request.label) await chrome.action.setTitle({ tabId: id, title: `Octoii Browser · ${request.label}` });
    await chrome.tabs.update(id, { url: requested.href });
    const loaded = await waitForPage(id);
    const url = httpUrl(loaded.url ?? "");
    const redirect = await native.validate({ scope: "granted", url: url.href });
    if (redirect !== expected) throw new BridgeFailure({ code: "policy_denied", detail: "The tab redirected outside its granted origin" });
    leases.set(id, { id, kind: "agent", origin: expected });
    return { tab_id: id, url: url.href, group_id: groupId };
  } catch (error) {
    await chrome.tabs.remove(id).catch(() => {});
    throw error;
  }
}

async function waitForPage(id: number): Promise<chrome.tabs.Tab> {
  const deadline = Date.now() + 7_000;
  while (Date.now() < deadline) {
    const tab = await chrome.tabs.get(id);
    if (!tab.pendingUrl && tab.status === "complete" && tab.url && tab.url !== "about:blank") return tab;
    await new Promise<void>((resolve) => setTimeout(resolve, 80));
  }
  throw new BridgeFailure({ code: "timeout" });
}

async function checkTab(lease: Lease): Promise<chrome.tabs.Tab> {
  current(lease);
  const tab = await chrome.tabs.get(lease.id);
  if (tab.pendingUrl || !tab.url || httpUrl(tab.url).origin !== lease.origin) {
    throw new BridgeFailure({ code: "policy_denied", detail: "The tab is navigating or outside its granted origin" });
  }
  const origin = await native.validate({ scope: "tab", tab_id: lease.id, url: tab.url });
  current(lease);
  if (origin !== lease.origin) throw new BridgeFailure({ code: "policy_denied" });
  return tab;
}

async function inject(
  lease: Lease, command: DriverCommand, documentId?: string,
): Promise<{ result: Extract<DriverResult, { ok: true }>; document: DocumentRef }> {
  current(lease);
  const target = documentId ? { tabId: lease.id, documentIds: [documentId] } :
    { tabId: lease.id, frameIds: [0] };
  const [execution] = await chrome.scripting.executeScript({
    target, world: "ISOLATED", func: driveDocument, args: [lease.origin, command],
  });
  current(lease);
  const result = execution?.result;
  if (!result || !execution?.documentId || execution.frameId !== 0) {
    throw new BridgeFailure({ code: "stale_element_ref" });
  }
  if (!result.ok) throw new BridgeFailure(result.error);
  return { result, document: { id: execution.documentId, url: result.url } };
}

async function documentFor(lease: Lease): Promise<DocumentRef> {
  const tab = await checkTab(lease);
  const probe = await inject(lease, { kind: "probe" });
  if (!tab.url || probe.document.url !== new URL(tab.url).href) {
    throw new BridgeFailure({ code: "stale_element_ref" });
  }
  return probe.document;
}

async function observe(lease: Lease, request: ObserveRequest) {
  const document = await documentFor(lease);
  if (lease.handoff) throw new BridgeFailure({ code: "handoff_pending" });
  const revision = ++epoch;
  const { result } = await inject(lease, { kind: "observe", epoch: revision, request }, document.id);
  const observation = result.observation;
  if (!observation) throw new BridgeFailure({ code: "protocol" });
  if (request.include_screenshot) {
    observation.screenshot = await capture(lease, document, request.max_screenshot_bytes);
  }
  const after = await documentFor(lease);
  if (after.id !== document.id || after.url !== document.url || lease.handoff) {
    throw new BridgeFailure({ code: "stale_element_ref" });
  }
  if (request.include_a11y) lease.refs = revision;
  return observation;
}

async function capture(lease: Lease, document: DocumentRef, maxBytes: number): Promise<string> {
  const tab = await checkTab(lease);
  const generation = activation;
  if (!tab.active || !(await chrome.windows.get(tab.windowId)).focused) {
    throw new BridgeFailure({ code: "policy_denied", detail: "Focus the leased tab and open the Octoii popup before capturing" });
  }
  const data = await chrome.tabs.captureVisibleTab(tab.windowId, { format: "png" }).catch(() => {
    throw new BridgeFailure({ code: "policy_denied", detail: "Open the Octoii popup in the tab to grant capture permission" });
  });
  const after = await documentFor(lease);
  const afterTab = await chrome.tabs.get(lease.id);
  if (generation !== activation || !afterTab.active || afterTab.windowId !== tab.windowId ||
    after.id !== document.id || after.url !== document.url) {
    throw new BridgeFailure({ code: "stale_element_ref", detail: "The visible tab changed during capture" });
  }
  const prefix = "data:image/png;base64,";
  if (!data.startsWith(prefix)) throw new BridgeFailure({ code: "protocol" });
  const base64 = data.slice(prefix.length);
  if (base64.length > Math.min(Math.ceil(maxBytes / 3) * 4, WIRE.bridge_max_frame - 65_536)) {
    throw new BridgeFailure({ code: "payload_too_large" });
  }
  return base64;
}

async function act(lease: Lease, action: BrowserAction): Promise<void> {
  if (action.kind === "upload" || action.kind === "resize" || action.kind === "dialog" || action.kind === "eval") {
    throw new BridgeFailure({ code: "policy_denied", detail: "This action is available only in Host" });
  }
  const document = await documentFor(lease);
  if (lease.handoff) throw new BridgeFailure({ code: "handoff_pending" });
  if (action.kind === "navigate") {
    const url = httpUrl(action.url);
    if (url.origin !== lease.origin) throw new BridgeFailure({ code: "policy_denied", detail: "Open another tab for a different origin" });
    await native.validate({ scope: "tab", tab_id: lease.id, url: url.href });
    current(lease);
    lease.refs = undefined;
    await chrome.tabs.update(lease.id, { url: url.href });
  } else if (action.kind === "reload") {
    lease.refs = undefined;
    await chrome.tabs.reload(lease.id, { bypassCache: action.ignore_cache });
  } else {
    if ("ref_id" in action && action.ref_id && (!lease.refs || !action.ref_id.startsWith(`e${lease.refs}-`))) {
      throw new BridgeFailure({ code: "stale_element_ref" });
    }
    await inject(lease, { kind: "act", action }, document.id);
  }
}

async function trackNavigation(lease: Lease, change: { status?: string; url?: string }, tab: chrome.tabs.Tab) {
  if (lease.handoff) {
    // The user can visit an identity provider during the handoff. Continue
    // becomes available again when the tab returns to the granted origin.
    if (change.status === "complete") await mountBanner(lease);
    return;
  }
  const raw = tab.pendingUrl ?? change.url ?? tab.url;
  if (!raw) return;
  try {
    if (httpUrl(raw).origin !== lease.origin) throw new BridgeFailure({ code: "policy_denied" });
    current(lease);
    if (change.url) native.event({ kind: "tab_navigated", tab_id: lease.id, url: raw });
  } catch {
    if (leases.get(lease.id) !== lease) return;
    await release(lease);
    if (native.connected) native.event({ kind: "tab_reclaimed", tab_id: lease.id });
  }
}

async function handoff(lease: Lease, state: Handoff): Promise<void> {
  if (state.state !== "waiting_for_human") throw new BridgeFailure({ code: "protocol" });
  const tab = await checkTab(lease);
  lease.handoff = state;
  lease.refs = undefined;
  lease.citeDocument = undefined;
  await chrome.tabs.update(lease.id, { active: true });
  await chrome.windows.update(tab.windowId, { focused: true });
  await mountBanner(lease).catch(() => {});
}

async function mountBanner(lease: Lease): Promise<void> {
  const state = lease.handoff;
  if (!state) return;
  const document = await documentFor(lease);
  if (lease.handoff !== state) return;
  await inject(lease, { kind: "handoff", state }, document.id);
  lease.bannerDocument = document.id;
}

async function clearBanner(lease: Lease): Promise<void> {
  if (!lease.bannerDocument) return;
  await inject(lease, { kind: "clear_handoff" }, lease.bannerDocument).catch(() => {});
  lease.bannerDocument = undefined;
}

async function resolve(lease: Lease, resolution: Resolution, id?: string): Promise<void> {
  const state = lease.handoff;
  if (!state || (id && id !== state.handoff_id)) throw new BridgeFailure({ code: "handoff_reclaimed" });
  let url: string | null = null;
  if (resolution === "continue") url = (await documentFor(lease)).url;
  await clearBanner(lease);
  current(lease);
  if (lease.handoff !== state) throw new BridgeFailure({ code: "handoff_reclaimed" });
  native.event({ kind: "handoff_resolved", tab_id: lease.id, handoff_id: state.handoff_id, resolution, url });
  lease.handoff = undefined;
  if (resolution === "reclaim") await release(lease);
}

async function lend(id: number): Promise<void> {
  if (leases.has(id)) return;
  const tab = await chrome.tabs.get(id);
  if (!tab.active || tab.pendingUrl || !tab.url) throw new BridgeFailure({ code: "policy_denied", detail: "Wait for the active tab to finish loading" });
  const url = httpUrl(tab.url);
  const origin = await native.validate({ scope: "lending", url: url.href });
  if (url.origin !== origin) throw new BridgeFailure({ code: "policy_denied" });
  const lease: Lease = { id, kind: "lent", origin };
  leases.set(id, lease);
  try {
    const probe = await inject(lease, { kind: "probe" });
    if (probe.document.url !== url.href) throw new BridgeFailure({ code: "stale_element_ref" });
    native.event({ kind: "tab_lent", tab_id: id, url: url.href });
  } catch (error) {
    await release(lease);
    throw error;
  }
}

async function close(lease: Lease): Promise<void> {
  await release(lease);
  if (lease.kind === "agent") await chrome.tabs.remove(lease.id);
}

async function release(lease: Lease): Promise<void> {
  if (leases.get(lease.id) !== lease) return;
  leases.delete(lease.id);
  if (lease.bannerDocument) {
    await chrome.scripting.executeScript({
      target: { tabId: lease.id, documentIds: [lease.bannerDocument] },
      world: "ISOLATED", func: driveDocument, args: [lease.origin, { kind: "clear_handoff" }],
    }).catch(() => {});
  }
  if (lease.kind === "agent") await chrome.tabs.ungroup(lease.id).catch(() => {});
}

async function disconnect(): Promise<void> {
  await Promise.allSettled([...leases.values()].map((lease) => lease.kind === "agent" && !lease.handoff ?
    close(lease) : release(lease)));
  groups.clear();
}

async function syncGrants(): Promise<void> {
  const grants = await grantedOrigins();
  if (native.connected) native.event({ kind: "policy_changed", allowed_origins: grants });
  for (const lease of leases.values()) {
    if (lease.kind !== "agent" || grants.includes(lease.origin)) continue;
    await release(lease);
    if (native.connected) native.event({ kind: "tab_reclaimed", tab_id: lease.id });
  }
}

async function changeGrant(origin: string, command: "allow_origin" | "deny_origin"): Promise<void> {
  const canonical = siteOrigin(origin);
  const origins = new Set(await storedOrigins());
  const pattern = permissionPattern(canonical);
  if (command === "allow_origin") {
    if (!(await chrome.permissions.contains({ origins: [pattern] }))) throw new BridgeFailure({ code: "policy_denied" });
    if (origins.size >= 256 && !origins.has(canonical)) throw new BridgeFailure({ code: "payload_too_large" });
    origins.add(canonical);
  } else {
    origins.delete(canonical);
  }
  await chrome.storage.local.set({ [GRANTS_KEY]: [...origins].sort() });
  if (command === "deny_origin") {
    for (const lease of leases.values()) {
      if (lease.origin === canonical) {
        await release(lease);
        if (native.connected) native.event({ kind: "tab_reclaimed", tab_id: lease.id });
      }
    }
    if (![...origins].some((allowed) => permissionPattern(allowed) === pattern)) {
      await chrome.permissions.remove({ origins: [pattern] });
    }
  }
  await syncGrants();
}

async function popup(command: PopupCommand): Promise<PopupStatus | null> {
  native.start();
  switch (command.kind) {
    case "status": {
      const lease = leases.get(command.tab_id);
      return {
        connected: native.connected, origins: await grantedOrigins(),
        agents: [...leases.values()].filter((lease) => lease.kind === "agent").length,
        lent: lease?.kind === "lent", leased: lease !== undefined, waiting: lease?.handoff !== undefined,
      };
    }
    case "lend": await lend(command.tab_id); break;
    case "continue": await resolve(installed(command.tab_id), "continue"); break;
    case "reclaim": {
      const lease = installed(command.tab_id);
      if (lease.handoff) await resolve(lease, "reclaim");
      else {
        await release(lease);
        if (native.connected) native.event({ kind: "tab_reclaimed", tab_id: lease.id });
      }
      break;
    }
    case "cite": {
      const lease = active(command.tab_id);
      const document = await documentFor(lease);
      await inject(lease, { kind: "cite" }, document.id);
      lease.citeDocument = document.id;
      break;
    }
    case "allow_origin":
    case "deny_origin": await changeGrant(command.origin, command.kind); break;
  }
  return null;
}

async function contentMessage(id: number, doc: string, message: Record<string, unknown>): Promise<null> {
  const lease = installed(id);
  if (message.kind === "banner_resolution" && doc === lease.bannerDocument &&
    typeof message.handoff_id === "string" && (message.resolution === "continue" || message.resolution === "reclaim")) {
    await resolve(lease, message.resolution, message.handoff_id);
  } else if (message.kind === "cite_selected" && doc === lease.citeDocument && !lease.handoff &&
    (await documentFor(lease)).id === doc) {
    const selection = message.selection as CiteSelection;
    native.event({ kind: "cite_selected", tab_id: id, selection });
    lease.citeDocument = undefined;
  } else {
    throw new BridgeFailure({ code: "policy_denied" });
  }
  return null;
}
