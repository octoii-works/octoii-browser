import {
  HANDOFF_SCREENCAST_EVENTS, allowedEvents, allowedMethods, eventParams, handoffMethods, record,
} from "./cdp-policy.js";
import { NativeLink } from "./native.js";
import { showOverlay, type OverlayCommand } from "./overlay.js";
import {
  BridgeFailure, type BridgeEvent, type CdpCall, type CiteSelection, type Handoff,
  type Method, type OpenParams, type PopupCommand, type PopupStatus, type RemoteHandoffCall,
  type RemoteHandoffParams, type ResolveHandoffParams,
} from "./protocol.js";
import { GRANTS_KEY, grantedOrigins, httpUrl, permissionPattern, siteOrigin, storedOrigins } from "./site.js";

interface Attachment {
  started: Promise<void>;
  attached: boolean;
  revision: number;
  frameId?: string;
}

interface RemoteAttachment {
  handoff: Handoff;
  expiry?: ReturnType<typeof setTimeout>;
  world?: { contextId: number; loader: string };
  screencasting?: true;
  objects?: Set<string>;
}

interface Lease {
  id: number;
  kind: "agent" | "lent";
  origin: string;
  revoked?: boolean;
  published?: boolean;
  grouped?: boolean;
  attachment?: Attachment;
  detaching?: Promise<void>;
  releasing?: Promise<void>;
  handoff?: Handoff;
  remote?: RemoteAttachment;
  resolving?: true;
  overlay?: { kind: "handoff" | "cite"; documentId: string };
}

const leases = new Map<number, Lease>();
const groups = new Map<number, number>();
let grouping = Promise.resolve();
let generation = 0;
let localGrants: string[] = [];
const native = new NativeLink(readGrants, dispatch, disconnect);

chrome.runtime.onStartup.addListener(() => native.start());
chrome.runtime.onInstalled.addListener(() => native.start());
chrome.tabGroups.onRemoved.addListener((group) => {
  if (groups.get(group.windowId) === group.id) groups.delete(group.windowId);
});
chrome.tabs.onRemoved.addListener(tabClosed);
chrome.tabs.onReplaced.addListener((_addedId, removedId) => tabClosed(removedId));
chrome.tabs.onCreated.addListener((tab) => { void adopt(tab).catch(() => {}); });
chrome.tabs.onUpdated.addListener((id, change, tab) => {
  const lease = leases.get(id);
  if (!lease || lease.revoked) return;
  if (lease.handoff && !lease.attachment) {
    if (change.status === "complete") void mountBanner(lease).catch(() => {});
    return;
  }
  if (change.status === "loading" && lease.overlay?.kind === "cite") lease.overlay = undefined;
  if (lease.attachment && (change.status === "loading" || change.url)) lease.attachment.revision++;
  if (outsideOrigin(lease, tab) || (change.url && !matchesOrigin(change.url, lease.origin))) {
    void retire(lease, "tab_reclaimed").catch(() => {});
  } else if (change.url && lease.published && !lease.handoff) {
    publish({ kind: "tab_navigated", tab_id: id, url: change.url });
  }
});
chrome.debugger.onDetach.addListener(({ tabId }, reason) => {
  const lease = tabId === undefined ? undefined : leases.get(tabId);
  if (!lease?.attachment) return;
  lease.attachment = undefined;
  void retire(lease, reason === "target_closed" ? "tab_closed" : "tab_reclaimed").catch(() => {});
});
chrome.debugger.onEvent.addListener(({ tabId, sessionId }, method, value) => {
  if (tabId === undefined || sessionId !== undefined) return;
  const lease = leases.get(tabId);
  const attachment = lease?.attachment;
  if (!lease || !attachment?.frameId || lease.revoked || !lease.published) return;
  if (method === HANDOFF_SCREENCAST_EVENTS[0]) {
    const remote = lease.remote;
    if (remote?.screencasting) void forwardScreencast(lease, attachment, remote, value).catch(() => {});
    return;
  }
  if (!allowedEvents.has(method)) return;
  const params = record(value);
  const frame = record(params.frame);
  const url = method === "Page.frameNavigated" && !frame.parentId ? frame.url :
    method === "Page.navigatedWithinDocument" && params.frameId === attachment.frameId ? params.url : undefined;
  if (url !== undefined) {
    if (!matchesOrigin(url, lease.origin)) {
      void retire(lease, "tab_reclaimed").catch(() => {});
      return;
    }
    attachment.revision++;
    if (method === "Page.frameNavigated" && typeof frame.id === "string") attachment.frameId = frame.id;
  }
  if (!lease.handoff) void forwardEvent(lease, attachment, method, eventParams(method, params)).catch(() => {});
});
chrome.permissions.onRemoved.addListener(() => { void syncGrants().catch(() => {}); });
chrome.runtime.onMessage.addListener((message: unknown, sender, reply) => {
  if (sender.id !== chrome.runtime.id || !message || typeof message !== "object") return false;
  let task: Promise<unknown>;
  if (sender.url === chrome.runtime.getURL("popup.html")) {
    task = popup(message as PopupCommand);
  } else if (sender.tab?.id !== undefined && sender.frameId === 0 && sender.documentId) {
    task = contentMessage(sender.tab.id, sender.documentId, record(message));
  } else return false;
  void task.then(
    (result) => reply({ ok: true, result }),
    (error: unknown) => reply({
      ok: false, error: error instanceof BridgeFailure ? error.message : "Chromium could not complete the operation",
    }),
  );
  return true;
});
native.start();

function publish(event: BridgeEvent): void {
  if (native.connected) native.event(event);
}

function installed(id: number): Lease {
  const lease = leases.get(id);
  if (!lease || lease.revoked || !lease.published) throw new BridgeFailure({ code: "tab_not_leased" });
  return lease;
}

function current(lease: Lease): void {
  if (leases.get(lease.id) !== lease || lease.revoked) throw new BridgeFailure({ code: "tab_not_leased" });
}

function active(lease: Lease): Attachment {
  current(lease);
  if (lease.handoff) throw new BridgeFailure({ code: "handoff_pending" });
  if (!lease.attachment?.frameId) throw new BridgeFailure({ code: "tab_not_leased" });
  return lease.attachment;
}

function sameAttachment(lease: Lease, attachment: Attachment): void {
  current(lease);
  if (lease.attachment !== attachment) {
    throw new BridgeFailure({ code: lease.handoff ? "handoff_pending" : "stale_element_ref" });
  }
}

function requireConnection(expected: number): void {
  if (!native.connected || generation !== expected) throw new BridgeFailure({ code: "backend_unavailable" });
}

async function dispatch(method: Method, params: unknown): Promise<unknown> {
  const { tab_id } = record(params);
  if (method === "open") return open(params as OpenParams);
  if (typeof tab_id !== "number" || !Number.isSafeInteger(tab_id)) throw new BridgeFailure({ code: "protocol" });
  const lease = installed(tab_id);
  switch (method) {
    case "cdp.call": return callCdp(lease, params as CdpCall);
    case "handoff.begin":
      await beginHandoff(lease, (params as { state: Handoff }).state);
      return null;
    case "handoff.remote_attach":
      await attachRemote(lease, params as RemoteHandoffParams);
      return null;
    case "handoff.remote_detach":
      remoteHandoff(lease, (params as RemoteHandoffParams).handoff_id);
      await detachRemote(lease);
      await checkedTab(lease);
      return null;
    case "handoff.remote_call":
      return callRemote(lease, params as RemoteHandoffCall);
    case "handoff.resolve":
      await resolveRemote(lease, params as ResolveHandoffParams);
      return null;
    case "close":
      await close(lease);
      return null;
    case "release":
      await release(lease);
      return null;
    default: throw new BridgeFailure({ code: "protocol" });
  }
}

async function open({ request, origin }: OpenParams): Promise<{ tab_id: number; url: string; group_id: number }> {
  if (request?.location !== "user_browser" || typeof request.url !== "string") {
    throw new BridgeFailure({ code: "protocol" });
  }
  const connection = generation;
  const requested = httpUrl(request.url);
  if (requested.origin !== origin) throw new BridgeFailure({ code: "policy_denied" });
  const tab = await chrome.tabs.create({ url: "about:blank", active: false });
  if (tab.id === undefined) throw new BridgeFailure({ code: "protocol" });
  const id = tab.id;
  const lease: Lease = { id, kind: "agent", origin };
  try {
    requireConnection(connection);
    const groupId = await groupTab(lease, tab.windowId);
    if (request.label) await chrome.action.setTitle({ tabId: id, title: "Octoii Browser · " + request.label });
    requireConnection(connection);
    await chrome.tabs.update(id, { url: requested.href });
    await waitForPage(id);
    requireConnection(connection);
    leases.set(id, lease);
    const url = await attach(lease);
    lease.published = true;
    return { tab_id: id, url, group_id: groupId };
  } catch (error) {
    await release(lease).catch(() => {});
    await chrome.tabs.remove(id).catch(() => {});
    throw error;
  }
}

async function groupTab(lease: Lease, windowId: number): Promise<number> {
  const next = grouping.then(async () => {
    if (lease.revoked) throw new BridgeFailure({ code: "tab_not_leased" });
    const existing = groups.get(windowId);
    const groupId = await chrome.tabs.group(existing === undefined ?
      { tabIds: [lease.id], createProperties: { windowId } } : { tabIds: [lease.id], groupId: existing });
    groups.set(windowId, groupId);
    if (lease.revoked) {
      await chrome.tabs.ungroup(lease.id).catch(() => {});
      throw new BridgeFailure({ code: "tab_not_leased" });
    }
    lease.grouped = true;
    await chrome.tabGroups.update(groupId, { title: "Octoii Agents", color: "blue", collapsed: true });
    return groupId;
  });
  grouping = next.then(() => {}, () => {});
  return next;
}

async function adopt(created: chrome.tabs.Tab): Promise<void> {
  const id = created.id;
  const openerId = created.openerTabId;
  if (id === undefined || openerId === undefined) return;
  const opener = installed(openerId);
  const attachment = active(opener);
  const page = await waitForPage(id);
  const url = httpUrl(page.url ?? "");
  if (url.origin !== opener.origin) return;
  await checkedTab(opener);
  sameAttachment(opener, attachment);
  if (leases.has(id)) return;

  const lease: Lease = { id, kind: "agent", origin: opener.origin };
  leases.set(id, lease);
  try {
    const groupId = await groupTab(lease, page.windowId);
    await checkedTab(opener);
    sameAttachment(opener, attachment);
    const adoptedUrl = await attach(lease);
    sameAttachment(opener, attachment);
    lease.published = true;
    native.event({ kind: "tab_adopted", tab_id: id, opener_id: opener.id, url: adoptedUrl, group_id: groupId });
  } catch (error) {
    await release(lease);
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

function matchesOrigin(raw: unknown, origin: string): boolean {
  if (typeof raw !== "string") return false;
  try {
    return httpUrl(raw).origin === origin;
  } catch {
    return false;
  }
}

function outsideOrigin(lease: Lease, tab: chrome.tabs.Tab): boolean {
  return !matchesOrigin(tab.url, lease.origin) ||
    (tab.pendingUrl !== undefined && !matchesOrigin(tab.pendingUrl, lease.origin));
}

async function checkedTab(lease: Lease): Promise<chrome.tabs.Tab & { url: string }> {
  current(lease);
  const tab = await chrome.tabs.get(lease.id);
  current(lease);
  if (outsideOrigin(lease, tab)) {
    if (!lease.handoff || lease.attachment) void retire(lease, "tab_reclaimed").catch(() => {});
    throw new BridgeFailure({ code: "policy_denied", detail: "The tab is outside its leased origin" });
  }
  return tab as chrome.tabs.Tab & { url: string };
}

async function attach(lease: Lease, remote?: RemoteAttachment): Promise<string> {
  const tab = await checkedTab(lease);
  if (remote) checkRemote(lease, remote);
  if (tab.pendingUrl || lease.attachment || lease.detaching) throw new BridgeFailure({ code: "stale_element_ref" });
  const target = { tabId: lease.id };
  const attachment: Attachment = { attached: false, revision: 0, started: chrome.debugger.attach(target, "1.3") };
  lease.attachment = attachment;
  try {
    await attachment.started;
    attachment.attached = true;
    sameAttachment(lease, attachment);
    const document = await frameSnapshot(lease, attachment);
    const verified = await checkedTab(lease);
    sameAttachment(lease, attachment);
    if (remote) checkRemote(lease, remote);
    if (verified.pendingUrl || httpUrl(verified.url).href !== document.url) {
      throw new BridgeFailure({ code: "stale_element_ref" });
    }
    attachment.frameId = document.id;
    return document.url;
  } catch (error) {
    if (lease.attachment === attachment) await detach(lease);
    throw error;
  }
}

function detach(lease: Lease): Promise<void> {
  const remote = lease.remote;
  clearTimeout(remote?.expiry);
  lease.remote = undefined;
  const attachment = lease.attachment;
  if (!attachment) return lease.detaching ?? Promise.resolve();
  // Invalidate all command and event continuations before asking Chrome to detach.
  lease.attachment = undefined;
  const target = { tabId: lease.id };
  const detachDebugger = () => chrome.debugger.detach(target);
  const detached = remote?.screencasting ?
    chrome.debugger.sendCommand(target, "Page.stopScreencast").catch(() => {}).then(detachDebugger) :
    attachment.attached ? detachDebugger() : attachment.started.then(detachDebugger, () => {});
  lease.detaching = detached.finally(() => { lease.detaching = undefined; });
  return lease.detaching;
}

async function frameSnapshot(lease: Lease, attachment: Attachment) {
  sameAttachment(lease, attachment);
  const result = record(await chrome.debugger.sendCommand({ tabId: lease.id }, "Page.getFrameTree"));
  sameAttachment(lease, attachment);
  const frame = record(record(result.frameTree).frame);
  if (typeof frame.id !== "string" || typeof frame.loaderId !== "string" || typeof frame.url !== "string") {
    throw new BridgeFailure({ code: "protocol" });
  }
  if (!matchesOrigin(frame.url, lease.origin)) {
    void retire(lease, "tab_reclaimed").catch(() => {});
    throw new BridgeFailure({ code: "policy_denied", detail: "The debugger document is outside its leased origin" });
  }
  const url = httpUrl(frame.url + (typeof frame.urlFragment === "string" ? frame.urlFragment : "")).href;
  return { id: frame.id, loader: frame.loaderId, url, result };
}

async function callCdp(lease: Lease, { command, params }: CdpCall): Promise<object | null> {
  const attachment = active(lease);
  if (!allowedMethods.has(command)) throw new BridgeFailure({ code: "policy_denied" });
  if (!params || typeof params !== "object" || Array.isArray(params)) throw new BridgeFailure({ code: "protocol" });
  if (command === "Runtime.releaseObject" || command === "Runtime.releaseObjectGroup") {
    await chrome.debugger.sendCommand({ tabId: lease.id }, command, params);
    sameAttachment(lease, attachment);
    return null;
  }
  if (command === "DOM.resolveNode") {
    return resolveNode(lease, attachment, params);
  }
  if (command === "Page.navigate") {
    const url = typeof params.url === "string" && httpUrl(params.url);
    if (!url || url.origin !== lease.origin || (params.frameId !== undefined && params.frameId !== attachment.frameId)) {
      throw new BridgeFailure({ code: "policy_denied" });
    }
    if (await native.validate({ scope: "tab", tab_id: lease.id, url: url.href }) !== lease.origin) {
      throw new BridgeFailure({ code: "policy_denied" });
    }
  }
  const tab = await checkedTab(lease);
  if (tab.pendingUrl) throw new BridgeFailure({ code: "stale_element_ref" });
  const revision = attachment.revision;
  const before = await frameSnapshot(lease, attachment);
  if (attachment.revision !== revision || before.url !== httpUrl(tab.url).href) {
    throw new BridgeFailure({ code: "stale_element_ref" });
  }
  const result = await chrome.debugger.sendCommand({ tabId: lease.id }, command, params);
  sameAttachment(lease, attachment);
  await checkedTab(lease);
  const after = await frameSnapshot(lease, attachment);
  const verified = await checkedTab(lease);
  sameAttachment(lease, attachment);

  // A command that triggers navigation can acknowledge a same-origin document
  // transition. Read results must still belong to the original document.
  const navigates = command === "Page.navigate" || command === "Page.reload" ||
    command === "Page.navigateToHistoryEntry" || command.startsWith("Input.") ||
    command === "Page.handleJavaScriptDialog";
  const documentChanged = attachment.revision !== revision || verified.pendingUrl || before.id !== after.id ||
    before.loader !== after.loader || before.url !== after.url || after.url !== httpUrl(verified.url).href;
  if (!navigates && documentChanged) {
    throw new BridgeFailure({ code: "stale_element_ref" });
  }
  return result ?? null;
}

async function resolveNode(lease: Lease, attachment: Attachment, params: Record<string, unknown>): Promise<object> {
  // Only return an opaque handle tied to the isolated world. Calls that read
  // the handle still check the frame and origin before returning their result.
  if (!Number.isSafeInteger(params.executionContextId)) {
    throw new BridgeFailure({ code: "policy_denied" });
  }
  const tab = await checkedTab(lease);
  sameAttachment(lease, attachment);
  if (tab.pendingUrl) throw new BridgeFailure({ code: "stale_element_ref" });
  const revision = attachment.revision;
  const result = record(await chrome.debugger.sendCommand({ tabId: lease.id }, "DOM.resolveNode", params));
  sameAttachment(lease, attachment);
  const objectId = record(result.object).objectId;
  if (attachment.revision !== revision || typeof objectId !== "string") {
    throw new BridgeFailure({ code: "stale_element_ref" });
  }
  return { object: { objectId } };
}

async function forwardEvent(lease: Lease, attachment: Attachment, method: string, params: object): Promise<void> {
  await checkedTab(lease);
  sameAttachment(lease, attachment);
  if (!lease.handoff) publish({ kind: "cdp_event", tab_id: lease.id, method, params });
}

function remoteHandoff(lease: Lease, id: unknown): Handoff {
  current(lease);
  const state = lease.handoff;
  if (!state || state.handoff_id !== id || lease.resolving ||
      (state.expires_at_ms !== null && state.expires_at_ms <= Date.now())) {
    throw new BridgeFailure({ code: "handoff_not_active" });
  }
  return state;
}

function checkRemote(lease: Lease, remote: RemoteAttachment): void {
  if (lease.remote !== remote || remoteHandoff(lease, remote.handoff.handoff_id) !== remote.handoff) {
    throw new BridgeFailure({ code: "handoff_not_active" });
  }
}

function scheduleRemoteExpiry(lease: Lease, remote: RemoteAttachment): void {
  const deadline = remote.handoff.expires_at_ms;
  if (lease.remote !== remote || deadline === null) return;
  const delay = deadline - Date.now();
  if (delay <= 0) {
    void detachRemote(lease).catch(() => {});
  } else {
    remote.expiry = setTimeout(() => scheduleRemoteExpiry(lease, remote), Math.min(delay, 2_147_483_647));
  }
}

async function attachRemote(lease: Lease, { handoff_id }: RemoteHandoffParams): Promise<void> {
  const handoff = remoteHandoff(lease, handoff_id);
  if (lease.remote || lease.attachment || lease.detaching) throw new BridgeFailure({ code: "stale_element_ref" });
  const remote: RemoteAttachment = { handoff };
  lease.remote = remote;
  scheduleRemoteExpiry(lease, remote);
  try {
    const tab = await checkedTab(lease);
    if (await native.validate({ scope: "tab", tab_id: lease.id, url: tab.url }) !== lease.origin) {
      throw new BridgeFailure({ code: "origin_or_rp_mismatch" });
    }
    await attach(lease, remote);
  } catch (error) {
    if (lease.remote === remote) await detachRemote(lease);
    throw error;
  }
}

async function detachRemote(lease: Lease): Promise<void> {
  if (!lease.remote) return lease.detaching;
  await detachForHandoff(lease);
  await mountBanner(lease).catch(() => {});
}

async function remoteDocument(lease: Lease, attachment: Attachment, remote: RemoteAttachment) {
  const revision = attachment.revision;
  const tab = await checkedTab(lease);
  const document = await frameSnapshot(lease, attachment);
  checkRemote(lease, remote);
  if (tab.pendingUrl || attachment.revision !== revision || document.url !== httpUrl(tab.url).href) {
    throw new BridgeFailure({ code: "stale_element_ref" });
  }
  return document;
}

function screencastParams(params: Record<string, unknown>) {
  const { format = "jpeg", quality = 75, maxWidth = 1920, maxHeight = 1920, everyNthFrame = 1 } = params;
  const inRange = (value: unknown, min: number, max: number) =>
    typeof value === "number" && Number.isInteger(value) && min <= value && value <= max;
  if ((format !== "jpeg" && format !== "png") || !inRange(maxWidth, 1, 1920) ||
      !inRange(maxHeight, 1, 1920) || !inRange(everyNthFrame, 1, 255) ||
      (format === "jpeg" && !inRange(quality, 30, 90))) {
    throw new BridgeFailure({ code: "policy_denied", detail: "Invalid screencast configuration" });
  }
  return { format, maxWidth, maxHeight, everyNthFrame, ...(format === "jpeg" && { quality }) };
}

async function callRemote(lease: Lease, { handoff_id, command, params }: RemoteHandoffCall): Promise<object | null> {
  const handoff = remoteHandoff(lease, handoff_id);
  const attachment = lease.attachment;
  const remote = lease.remote;
  if (!attachment?.frameId || remote?.handoff !== handoff) throw new BridgeFailure({ code: "handoff_not_active" });
  if (!handoffMethods.has(command)) throw new BridgeFailure({ code: "policy_denied" });
  if (!params || typeof params !== "object" || Array.isArray(params)) throw new BridgeFailure({ code: "protocol" });
  if (command === "Page.stopScreencast") {
    await detachRemote(lease);
    return null;
  }

  const target = { tabId: lease.id };
  if (command === "Page.screencastFrameAck") {
    if (!remote.screencasting) throw new BridgeFailure({ code: "handoff_not_active" });
    if (!Number.isSafeInteger(params.sessionId)) throw new BridgeFailure({ code: "protocol" });
    await checkedTab(lease);
    checkRemote(lease, remote);
    await chrome.debugger.sendCommand(target, command, { sessionId: params.sessionId });
    checkRemote(lease, remote);
    return null;
  }

  const before = await remoteDocument(lease, attachment, remote);
  checkRemote(lease, remote);
  switch (command) {
    case "Page.getFrameTree":
      return before.result;
    case "Page.startScreencast": {
      if (remote.screencasting) throw new BridgeFailure({ code: "policy_denied" });
      const config = screencastParams(params);
      remote.screencasting = true;
      try {
        await chrome.debugger.sendCommand(target, command, config);
        await remoteDocument(lease, attachment, remote);
        checkRemote(lease, remote);
      } catch (error) {
        if (lease.remote === remote) await detachRemote(lease);
        throw error;
      }
      return null;
    }
    case "Page.createIsolatedWorld": {
      if (params.frameId !== before.id) throw new BridgeFailure({ code: "policy_denied" });
      const { executionContextId } = record(await chrome.debugger.sendCommand(target, command, {
        frameId: before.id, worldName: "Octoii Browser Handoff",
      }));
      const after = await remoteDocument(lease, attachment, remote);
      checkRemote(lease, remote);
      if (after.loader !== before.loader || typeof executionContextId !== "number" ||
          !Number.isSafeInteger(executionContextId)) throw new BridgeFailure({ code: "stale_element_ref" });
      remote.world = { contextId: executionContextId, loader: before.loader };
      return { executionContextId };
    }
    case "Runtime.evaluate": {
      const world = remote.world;
      if (params.expression !== "location.href" || !world || world.loader !== before.loader ||
          params.contextId !== world.contextId) throw new BridgeFailure({ code: "policy_denied" });
      const { result } = record(await chrome.debugger.sendCommand(target, command, {
        expression: "location.href", contextId: world.contextId, returnByValue: true, timeout: 3000,
      }));
      const after = await remoteDocument(lease, attachment, remote);
      checkRemote(lease, remote);
      const { value } = record(result);
      if (after.loader !== before.loader || value !== after.url) throw new BridgeFailure({ code: "stale_element_ref" });
      return { result: { type: "string", value } };
    }
    case "DOM.resolveNode": {
      const world = remote.world;
      if (!world || world.loader !== before.loader || params.executionContextId !== world.contextId ||
          !Number.isSafeInteger(params.backendNodeId)) throw new BridgeFailure({ code: "policy_denied" });
      const { object } = record(await chrome.debugger.sendCommand(target, command, {
        backendNodeId: params.backendNodeId, executionContextId: world.contextId, objectGroup: "octoii-action",
      }));
      const after = await remoteDocument(lease, attachment, remote);
      const { objectId } = record(object);
      if (after.loader !== before.loader || typeof objectId !== "string") throw new BridgeFailure({ code: "stale_element_ref" });
      remote.objects ??= new Set();
      remote.objects.add(objectId);
      return { object: { objectId } };
    }
    case "Runtime.callFunctionOn": {
      const { objectId, functionDeclaration } = params;
      const focus = "function(){return this.isConnected && this.getRootNode().activeElement === this}";
      const select = "function(){if(typeof this.select==='function'){this.select()}else if(this.isContentEditable){getSelection().selectAllChildren(this)}else{throw new Error()}}";
      if (typeof objectId !== "string" || !remote.objects?.has(objectId) ||
          (functionDeclaration !== focus && functionDeclaration !== select) ||
          !Array.isArray(params.arguments) || params.arguments.length !== 0) throw new BridgeFailure({ code: "policy_denied" });
      const response = record(await chrome.debugger.sendCommand(target, command, {
        objectId, functionDeclaration, arguments: [], returnByValue: true,
      }));
      const after = await remoteDocument(lease, attachment, remote);
      if (after.loader !== before.loader) throw new BridgeFailure({ code: "stale_element_ref" });
      if (response.exceptionDetails) throw new BridgeFailure({ code: "protocol" });
      return { result: { value: functionDeclaration === focus ? record(response.result).value === true : null } };
    }
    case "Runtime.releaseObject": {
      if (typeof params.objectId !== "string" || !remote.objects?.delete(params.objectId)) {
        throw new BridgeFailure({ code: "policy_denied" });
      }
      await chrome.debugger.sendCommand(target, command, { objectId: params.objectId });
      return null;
    }
    default:
      await chrome.debugger.sendCommand(target, command, params);
      await checkedTab(lease);
      await frameSnapshot(lease, attachment);
      checkRemote(lease, remote);
      return null;
  }
}

async function forwardScreencast(
  lease: Lease, attachment: Attachment, remote: RemoteAttachment, value: unknown,
): Promise<void> {
  const { data, metadata, sessionId } = record(value);
  if (!Number.isSafeInteger(sessionId)) return;
  // Chrome limits frames in flight through acknowledgments. Drop oversized
  // frames locally and acknowledge them so they cannot stall the stream.
  const maxFrameBytes = 2 * 1024 * 1024;
  try {
    await remoteDocument(lease, attachment, remote);
    checkRemote(lease, remote);
    if (typeof data === "string") {
      const padding = data.endsWith("==") ? 2 : data.endsWith("=") ? 1 : 0;
      if (data.length * 3 / 4 - padding <= maxFrameBytes) {
        publish({
          kind: "cdp_event", tab_id: lease.id, method: HANDOFF_SCREENCAST_EVENTS[0],
          params: { data, metadata, sessionId },
        });
        return;
      }
    }
  } catch (error) {
    if (!(error instanceof BridgeFailure) || error.fault.code !== "stale_element_ref") throw error;
  }
  checkRemote(lease, remote);
  await chrome.debugger.sendCommand({ tabId: lease.id }, "Page.screencastFrameAck", { sessionId });
}

async function inject(lease: Lease, command: OverlayCommand, documentId?: string): Promise<string> {
  const target = documentId ? { tabId: lease.id, documentIds: [documentId] } :
    { tabId: lease.id, frameIds: [0] };
  const [execution] = await chrome.scripting.executeScript({
    target, world: "ISOLATED", func: showOverlay, args: [lease.origin, command],
  });
  if (!execution?.result || execution.frameId !== 0 || !execution.documentId) {
    throw new BridgeFailure({ code: "policy_denied", detail: "The overlay requires access to the leased page" });
  }
  return execution.documentId;
}

async function mountBanner(lease: Lease): Promise<void> {
  const state = lease.handoff;
  if (!state) return;
  await checkedTab(lease);
  if (lease.handoff !== state || lease.attachment) return;
  const documentId = await inject(lease, { kind: "handoff", state });
  if (lease.revoked || lease.handoff !== state || lease.attachment) {
    await clearOverlay(lease, documentId);
    return;
  }
  lease.overlay = { kind: "handoff", documentId };
}

async function clearOverlay(lease: Lease, documentId = lease.overlay?.documentId): Promise<void> {
  if (!documentId) return;
  if (lease.overlay?.documentId === documentId) lease.overlay = undefined;
  await inject(lease, { kind: "clear" }, documentId).catch(() => {});
}

async function beginHandoff(lease: Lease, state: Handoff): Promise<void> {
  if (state?.state !== "waiting_for_human" || typeof state.handoff_id !== "string" || !state.handoff_id ||
      typeof state.handle_id !== "string" || !state.handle_id ||
      (state.expires_at_ms !== null && !Number.isSafeInteger(state.expires_at_ms))) {
    throw new BridgeFailure({ code: "protocol" });
  }
  if (state.origin !== lease.origin) throw new BridgeFailure({ code: "origin_or_rp_mismatch" });
  active(lease);
  lease.handoff = state;
  await detachForHandoff(lease);
  current(lease);
  await clearOverlay(lease);
  current(lease);
  if (lease.handoff !== state) return;
  const tab = await chrome.tabs.update(lease.id, { active: true });
  current(lease);
  if (tab) await chrome.windows.update(tab.windowId, { focused: true });
  await mountBanner(lease).catch(() => {});
}

function waitingHandoff(lease: Lease, id?: string): Handoff {
  const state = lease.handoff;
  if (!state || (id !== undefined && id !== state.handoff_id)) throw new BridgeFailure({ code: "handoff_reclaimed" });
  return state;
}

async function detachForHandoff(lease: Lease): Promise<void> {
  try {
    await detach(lease);
  } catch (error) {
    await retire(lease, "tab_reclaimed");
    throw error;
  }
}

async function continueHandoff(lease: Lease, id?: string): Promise<void> {
  const state = waitingHandoff(lease, id);
  if (lease.resolving) throw new BridgeFailure({ code: "handoff_reclaimed" });
  lease.resolving = true;
  try {
    await detachForHandoff(lease);
    const tab = await checkedTab(lease);
    if (await native.validate({ scope: "tab", tab_id: lease.id, url: tab.url }) !== lease.origin) {
      throw new BridgeFailure({ code: "policy_denied" });
    }
    const url = await attach(lease);
    try {
      native.event({ kind: "handoff_resolved", tab_id: lease.id, handoff_id: state.handoff_id, resolution: "continue", url });
    } catch (error) {
      await detachForHandoff(lease);
      throw error;
    }
    lease.handoff = undefined;
    await clearOverlay(lease);
  } finally {
    lease.resolving = undefined;
    if (lease.handoff) await mountBanner(lease).catch(() => {});
  }
}

async function reclaim(lease: Lease, id?: string): Promise<void> {
  if (!lease.handoff && id === undefined) {
    await retire(lease, "tab_reclaimed");
    return;
  }
  const state = waitingHandoff(lease, id);
  try {
    await release(lease);
  } finally {
    publish({
      kind: "handoff_resolved", tab_id: lease.id, handoff_id: state.handoff_id, resolution: "reclaim", url: null,
    });
  }
}

async function resolveRemote(lease: Lease, { handoff_id, resolution }: ResolveHandoffParams): Promise<void> {
  remoteHandoff(lease, handoff_id);
  switch (resolution) {
    case "continue": return continueHandoff(lease, handoff_id);
    case "reclaim": return reclaim(lease, handoff_id);
    default: throw new BridgeFailure({ code: "protocol" });
  }
}

async function lend(id: number): Promise<void> {
  await leases.get(id)?.releasing;
  if (leases.has(id)) return;
  const connection = generation;
  const tab = await chrome.tabs.get(id);
  if (!tab.active || tab.pendingUrl || !tab.url) {
    throw new BridgeFailure({ code: "policy_denied", detail: "Wait for the active tab to finish loading" });
  }
  const url = httpUrl(tab.url);
  const origin = await native.validate({ scope: "lending", url: url.href });
  if (url.origin !== origin) throw new BridgeFailure({ code: "policy_denied" });
  requireConnection(connection);
  if (leases.has(id)) return;
  const lease: Lease = { id, kind: "lent", origin };
  leases.set(id, lease);
  try {
    const verified = await chrome.tabs.get(id);
    if (!verified.active || verified.url !== tab.url) throw new BridgeFailure({ code: "stale_element_ref" });
    const attachedUrl = await attach(lease);
    lease.published = true;
    native.event({ kind: "tab_lent", tab_id: id, url: attachedUrl });
  } catch (error) {
    await release(lease);
    throw error;
  }
}

async function tabClosed(id: number): Promise<void> {
  const lease = leases.get(id);
  if (lease) await retire(lease, "tab_closed").catch(() => {});
}

async function retire(lease: Lease, kind: "tab_reclaimed" | "tab_closed"): Promise<void> {
  if (lease.revoked) return;
  const released = release(lease);
  try {
    if (lease.published) publish({ kind, tab_id: lease.id });
  } finally {
    await released;
  }
}

async function close(lease: Lease): Promise<void> {
  try {
    await release(lease);
  } finally {
    if (lease.kind === "agent") await chrome.tabs.remove(lease.id);
  }
}

function release(lease: Lease): Promise<void> {
  if (lease.releasing) return lease.releasing;
  if (leases.get(lease.id) !== lease) return Promise.resolve();
  lease.revoked = true;
  lease.releasing = detach(lease).finally(async () => {
    await clearOverlay(lease);
    if (lease.grouped) await chrome.tabs.ungroup(lease.id).catch(() => {});
    leases.delete(lease.id);
  });
  return lease.releasing;
}

async function disconnect(): Promise<void> {
  generation++;
  await Promise.allSettled([...leases.values()].map((lease) => lease.revoked ? lease.releasing :
    lease.kind === "agent" && !lease.handoff && lease.published ? close(lease) : release(lease)));
  groups.clear();
}

async function readGrants(): Promise<string[]> {
  localGrants = await grantedOrigins();
  return localGrants;
}

async function syncGrants(): Promise<void> {
  const previous = localGrants;
  const grants = await readGrants();
  const revoked = [...leases.values()].filter((lease) => previous.includes(lease.origin) && !grants.includes(lease.origin));
  const releases = revoked.map((lease) => retire(lease, "tab_reclaimed"));
  publish({ kind: "policy_changed", allowed_origins: grants });
  await Promise.allSettled(releases);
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
    await Promise.allSettled([...leases.values()].filter((lease) => lease.origin === canonical)
      .map((lease) => retire(lease, "tab_reclaimed")));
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
      const live = [...leases.values()].filter((lease) => lease.published && !lease.revoked);
      const lease = live.find((lease) => lease.id === command.tab_id);
      return {
        connected: native.connected, origins: await grantedOrigins(),
        agents: live.filter((lease) => lease.kind === "agent").length,
        lent: lease?.kind === "lent", leased: lease !== undefined, waiting: lease?.handoff !== undefined,
      };
    }
    case "lend": await lend(command.tab_id); break;
    case "continue": await continueHandoff(installed(command.tab_id)); break;
    case "reclaim": await reclaim(installed(command.tab_id)); break;
    case "cite": {
      const lease = installed(command.tab_id);
      const attachment = active(lease);
      await checkedTab(lease);
      sameAttachment(lease, attachment);
      const documentId = await inject(lease, { kind: "cite" });
      try {
        sameAttachment(lease, attachment);
      } catch (error) {
        await clearOverlay(lease, documentId);
        throw error;
      }
      lease.overlay = { kind: "cite", documentId };
      break;
    }
    case "allow_origin":
    case "deny_origin": await changeGrant(command.origin, command.kind); break;
  }
  return null;
}

async function contentMessage(id: number, documentId: string, message: Record<string, unknown>): Promise<null> {
  const lease = installed(id);
  const overlay = lease.overlay;
  if (overlay?.documentId !== documentId) throw new BridgeFailure({ code: "policy_denied" });
  if (overlay.kind === "handoff" && message.kind === "banner_resolution" && typeof message.handoff_id === "string") {
    if (message.resolution === "continue") {
      await continueHandoff(lease, message.handoff_id);
      return null;
    }
    if (message.resolution === "reclaim") {
      await reclaim(lease, message.handoff_id);
      return null;
    }
  }
  if (overlay.kind === "cite" && message.kind === "cite_selected") {
    const attachment = active(lease);
    await checkedTab(lease);
    sameAttachment(lease, attachment);
    if (lease.overlay === overlay) {
      lease.overlay = undefined;
      native.event({ kind: "cite_selected", tab_id: id, selection: message.selection as CiteSelection });
      return null;
    }
  }
  throw new BridgeFailure({ code: "policy_denied" });
}
