import assert from "node:assert/strict";
import { test } from "node:test";
import { INSPECT_FORMS, SELECT_TRUSTED, SUBMIT_TRUSTED } from "../dist/handoff-scripts.js";

const origin = "https://app.example.com";
const otherOrigin = "https://other.example.net";
const state = {
  state: "waiting_for_human", handoff_id: "one", handle_id: "tab-two", origin,
  reason: "login", instructions: "Sign in", started_at_ms: Date.now(), expires_at_ms: null,
};

function event() {
  const listeners = [];
  return {
    addListener(listener) { listeners.push(listener); },
    fire(...args) {
      for (const listener of listeners) listener(...args);
    },
  };
}

function tick() {
  return new Promise((resolve) => setImmediate(resolve));
}

let fixtureId = 0;
async function fixture({ grants = [], resolveOrigin = (url) => new URL(url).origin } = {}) {
  const events = [];
  const requests = [];
  const operations = [];
  const replies = new Map();
  const attached = new Set();
  const tabs = new Map();
  const runtimeMessage = event();
  const tabUpdated = event();
  const tabCreated = event();
  const tabRemoved = event();
  const debuggerEvent = event();
  const debuggerDetached = event();
  const hooks = {};
  let stored = grants;
  let nextTab = 40;

  function add(id, url, options) {
    const tab = {
      id, windowId: 1, active: false, url, status: "complete", loader: "document-1", ...options,
    };
    tabs.set(id, tab);
    tabCreated.fire({ ...tab });
    return tab;
  }

  add(2, origin + "/account", { active: true });
  add(3, otherOrigin);

  const port = {
    onDisconnect: event(), onMessage: event(),
    postMessage(frame) {
      if (frame.type === "event") {
        const snapshot = JSON.parse(JSON.stringify(frame.event));
        events.push(snapshot);
        operations.push([snapshot.kind, snapshot.tab_id]);
      }
      if (frame.type === "response") {
        replies.get(frame.id)(frame);
        replies.delete(frame.id);
      }
      if (frame.type === "request") {
        requests.push(frame);
        assert.equal(frame.method, "validate.url");
        const result = resolveOrigin(frame.params.url);
        const response = result ?
          { type: "response", id: frame.id, ok: true, result } :
          { type: "response", id: frame.id, ok: false, error: { code: "policy_denied" } };
        queueMicrotask(() => this.onMessage.fire(response));
      }
    },
  };

  globalThis.chrome = {
    runtime: {
      id: "test", onStartup: event(), onInstalled: event(), onMessage: runtimeMessage,
      connectNative(name) { assert.equal(name, "dev.octoii.browser"); return port; },
      getURL(path) { return "chrome-extension://test/" + path; },
    },
    storage: {
      local: {
        async get() { return { allowed_origins: stored }; },
        async set({ allowed_origins }) { stored = allowed_origins; },
      },
    },
    permissions: { onRemoved: event(), async contains() { return true; }, async remove() {} },
    windows: {
      async update(id, { focused }) { operations.push(["window", id, focused]); },
    },
    debugger: {
      onEvent: debuggerEvent,
      onDetach: debuggerDetached,
      async attach(target, version) {
        const { tabId } = target;
        assert.deepEqual(target, { tabId });
        assert.equal(version, "1.3");
        assert.ok(tabs.has(tabId));
        assert.equal(attached.has(tabId), false);
        attached.add(tabId);
        operations.push(["attach", tabId]);
        await hooks.attach?.(tabId);
      },
      async detach(target) {
        const { tabId } = target;
        assert.deepEqual(target, { tabId });
        assert.equal(attached.delete(tabId), true);
        operations.push(["detach", tabId]);
        debuggerDetached.fire(target, "canceled_by_user");
        await hooks.detach?.();
      },
      async sendCommand(target, command, params) {
        const { tabId } = target;
        assert.deepEqual(target, { tabId });
        assert.ok(attached.has(tabId));
        operations.push(["command", tabId, command, params]);
        if (command === "Page.getFrameTree") {
          const { url, loader } = tabs.get(tabId);
          const parsed = new URL(url);
          const urlFragment = parsed.hash;
          parsed.hash = "";
          return { frameTree: { frame: { id: String(tabId), loaderId: loader, url: parsed.href, urlFragment } } };
        }
        return hooks.command ? hooks.command(tabId, command, params) : undefined;
      },
    },
    tabGroups: {
      onRemoved: event(),
      async update(id, properties) { operations.push(["group_style", id, properties]); },
    },
    tabs: {
      onRemoved: tabRemoved, onUpdated: tabUpdated, onCreated: tabCreated, onReplaced: event(),
      async get(id) {
        if (!tabs.has(id)) throw new Error("Tab closed");
        return { ...tabs.get(id) };
      },
      async create(options) {
        const id = ++nextTab;
        operations.push(["create", id, options]);
        return add(id, options.url, options);
      },
      async group({ tabIds }) {
        operations.push(["group", tabIds[0]]);
        return 17;
      },
      async ungroup(id) { operations.push(["ungroup", id]); },
      async update(id, changes) {
        const tab = Object.assign(tabs.get(id), changes);
        operations.push(["update", id, changes]);
        if (changes.url) tab.url = hooks.redirect ?? new URL(changes.url).href;
        return { ...tab };
      },
      async remove(id) {
        tabs.delete(id);
        operations.push(["remove", id]);
        tabRemoved.fire(id);
      },
    },
    scripting: {
      async executeScript({ target, world, args: [expected, command] }) {
        const tab = tabs.get(target.tabId);
        assert.equal(world, "ISOLATED");
        assert.equal(expected, new URL(tab.url).origin);
        assert.equal(["handoff", "cite", "clear"].includes(command.kind), true);
        operations.push(["overlay", tab.id, command.kind]);
        return [{ frameId: 0, documentId: target.documentIds?.[0] ?? tab.loader, result: true }];
      },
    },
  };

  await import("../dist/background.js?fixture=" + ++fixtureId);
  await tick();
  assert.deepEqual(events, [{ kind: "extension_hello", version: 3, allowed_origins: grants }]);
  assert.deepEqual(attached, new Set());

  let serial = 0;
  function call(method, params) {
    const id = ++serial;
    return new Promise((resolve) => {
      replies.set(id, resolve);
      port.onMessage.fire({ type: "request", id, method, params });
    });
  }

  return {
    add, attached, call, debuggerEvent, events, hooks, operations, requests, tabs,
    popup(message) {
      return new Promise((resolve) => runtimeMessage.fire(
        message, { id: "test", url: "chrome-extension://test/popup.html" }, resolve,
      ));
    },
    open(url = origin, grantedOrigin = origin) {
      return call("open", { request: { location: "user_browser", url }, origin: grantedOrigin });
    },
    cdp(tab_id, command, params = {}) {
      return call("cdp.call", { tab_id, command, params });
    },
    update(id, changes) {
      const tab = Object.assign(tabs.get(id), changes);
      tabUpdated.fire(id, changes, { ...tab });
    },
    externalDetach(id, reason) {
      assert.equal(attached.delete(id), true);
      if (reason === "target_closed") tabs.delete(id);
      debuggerDetached.fire({ tabId: id }, reason);
    },
    disconnect() { port.onDisconnect.fire(); },
  };
}

test("daemon grants allow background open and CDP stays confined to leased tabs and allowed methods", async () => {
  const f = await fixture();
  assert.equal((await f.open(otherOrigin)).error.code, "policy_denied");
  assert.equal((await f.cdp(3, "Page.getFrameTree")).error.code, "tab_not_leased");
  assert.equal(f.operations.some(([kind]) => kind === "create" || kind === "command"), false);

  f.hooks.redirect = otherOrigin;
  assert.equal((await f.open()).error.code, "policy_denied");
  assert.deepEqual(f.attached, new Set());
  assert.equal(f.tabs.has(41), false);
  delete f.hooks.redirect;

  const opened = await f.open();
  assert.deepEqual(opened.result, { tab_id: 42, url: origin + "/", group_id: 17 });
  assert.equal(f.tabs.get(42).active, false);
  assert.deepEqual(f.requests, []);
  assert.ok(f.operations.some(([kind, id, properties]) => kind === "group_style" && id === 17 && properties.collapsed));

  const calls = f.operations.length;
  for (const method of ["Network.getCookies", "Target.setAutoAttach", "Storage.clearDataForOrigin", "page.enable"]) {
    assert.equal((await f.cdp(42, method)).error.code, "policy_denied");
  }
  assert.equal((await f.cdp(42, "Page.navigate", { url: otherOrigin })).error.code, "policy_denied");
  assert.equal(f.operations.length, calls);

  f.hooks.command = (_id, method) => method === "Page.captureScreenshot" ? { data: "a".repeat(5_593_000) } : {};
  const screenshot = await f.cdp(42, "Page.captureScreenshot");
  assert.equal(screenshot.result.data.length, 5_593_000);
  f.hooks.command = (id) => {
    f.tabs.get(id).loader = "document-2";
    return { sample: "stale data" };
  };
  assert.equal((await f.cdp(42, "Accessibility.getFullAXTree")).error.code, "stale_element_ref");
  f.hooks.command = (id, _method, { url }) => {
    Object.assign(f.tabs.get(id), { url, loader: "document-3" });
    return { loaderId: "document-3" };
  };
  assert.deepEqual((await f.cdp(42, "Page.navigate", { url: origin + "/page" })).result, { loaderId: "document-3" });
  f.hooks.command = (id) => {
    f.tabs.get(id).url = otherOrigin;
    return { sample: "out-of-scope document" };
  };
  const crossed = await f.cdp(42, "DOM.getDocument");
  assert.equal(crossed.error.code, "policy_denied");
  assert.equal(Object.hasOwn(crossed, "result"), false);
  assert.equal(f.attached.has(42), false);
  assert.equal(f.operations.some(([kind]) => kind === "overlay"), false);
});

test("the relay drops unleased, child-session and raw Network events and projects safe diagnostics", async () => {
  const f = await fixture();
  assert.ok((await f.popup({ kind: "lend", tab_id: 2 })).ok);
  const request = {
    requestId: "r1", type: "Document", headers: { Authorization: "secret" },
    request: {
      url: origin + "/", method: "POST", headers: { Cookie: "secret" },
      postData: "secret", postDataEntries: [{ bytes: "secret" }],
    },
    redirectResponse: {
      url: origin + "/redirect", status: 302, headers: { "Set-Cookie": "secret" },
      headersText: "secret", requestHeaders: { Cookie: "secret" }, requestHeadersText: "secret",
    },
  };
  const response = {
    requestId: "r1", type: "Document",
    response: { url: origin + "/", status: 200, headers: { "Set-Cookie": "secret" }, requestHeaders: { Cookie: "secret" } },
  };
  f.debuggerEvent.fire({ tabId: 3 }, "Network.requestWillBeSent", request);
  f.debuggerEvent.fire({ tabId: 2, sessionId: "child" }, "Network.requestWillBeSent", request);
  f.debuggerEvent.fire({ tabId: 2 }, "Network.requestWillBeSentExtraInfo", request);
  f.debuggerEvent.fire({ tabId: 2 }, "Network.responseReceivedExtraInfo", response);
  f.debuggerEvent.fire({ tabId: 2 }, "Network.requestWillBeSent", request);
  f.debuggerEvent.fire({ tabId: 2 }, "Network.responseReceived", response);
  await tick();
  assert.deepEqual(f.events.filter(({ kind }) => kind === "cdp_event"), [
    {
      kind: "cdp_event", tab_id: 2, method: "Network.requestWillBeSent",
      params: {
        requestId: "r1", type: "Document", request: { url: origin + "/", method: "POST" },
        redirectResponse: { url: origin + "/redirect", status: 302 },
      },
    },
    {
      kind: "cdp_event", tab_id: 2, method: "Network.responseReceived",
      params: { requestId: "r1", type: "Document", response: { url: origin + "/", status: 200 } },
    },
  ]);
  assert.equal(request.request.headers.Cookie, "secret");
});

test("handoff detaches synchronously, blocks in-flight and new commands, and only resumes on the exact origin", async () => {
  const f = await fixture();
  assert.ok((await f.popup({ kind: "lend", tab_id: 2 })).ok);
  assert.equal(f.requests[0].params.scope, "lending");
  assert.deepEqual(f.attached, new Set([2]));
  let finishCommand;
  f.hooks.command = () => new Promise((resolve) => { finishCommand = resolve; });
  let finishDetach;
  f.hooks.detach = () => new Promise((resolve) => { finishDetach = resolve; });
  const pendingCommand = f.cdp(2, "DOM.getDocument");
  await tick();

  const handoff = f.call("handoff.begin", { tab_id: 2, state });
  assert.equal(f.operations.at(-1)[0], "detach");
  assert.equal(f.attached.has(2), false);
  const afterDetach = f.operations.length;
  f.debuggerEvent.fire({ tabId: 2 }, "Runtime.consoleAPICalled", { args: ["sensitive"] });
  assert.equal((await f.cdp(2, "Input.insertText", { text: "blocked" })).error.code, "handoff_pending");
  finishCommand({ sample: "stale command" });
  assert.equal((await pendingCommand).error.code, "handoff_pending");
  assert.equal(f.operations.length, afterDetach);

  finishDetach();
  assert.ok((await handoff).ok);
  assert.ok(f.operations.find(([kind, , command]) => kind === "overlay" && command === "handoff"));
  delete f.hooks.detach;
  f.update(2, { url: origin + ":8443/login", status: "complete" });
  assert.equal((await f.popup({ kind: "continue", tab_id: 2 })).ok, false);
  assert.equal(f.attached.has(2), false);
  assert.equal((await f.popup({ kind: "status", tab_id: 2 })).result.waiting, true);

  f.update(2, { url: origin + "/account", loader: "return", status: "complete" });
  await tick();
  assert.ok((await f.popup({ kind: "continue", tab_id: 2 })).ok);
  assert.equal(f.attached.has(2), true);
  assert.equal(f.events.at(-1).resolution, "continue");
  assert.ok(f.operations.findIndex(([kind]) => kind === "handoff_resolved") >
    f.operations.findLastIndex(([kind]) => kind === "attach"));

  assert.ok((await f.popup({ kind: "reclaim", tab_id: 2 })).ok);
  assert.equal(f.attached.has(2), false);
  assert.equal(f.events.at(-1).kind, "tab_reclaimed");
  assert.ok(f.tabs.has(2));
});

test("lending denial, cross-origin pending URLs and unauthorized detach all fail closed", async () => {
  const f = await fixture({ resolveOrigin: (url) => url.startsWith(origin) ? origin : undefined });
  f.tabs.get(3).active = true;
  assert.equal((await f.popup({ kind: "lend", tab_id: 3 })).ok, false);
  assert.deepEqual(f.attached, new Set());
  assert.ok((await f.popup({ kind: "lend", tab_id: 2 })).ok);
  f.update(2, { pendingUrl: otherOrigin, status: "loading" });
  assert.equal(f.attached.has(2), false);
  assert.equal(f.events.at(-1).kind, "tab_reclaimed");
  assert.equal((await f.cdp(2, "Page.getFrameTree")).error.code, "tab_not_leased");
  delete f.tabs.get(2).pendingUrl;

  assert.ok((await f.popup({ kind: "lend", tab_id: 2 })).ok);
  f.externalDetach(2, "canceled_by_user");
  assert.equal(f.events.at(-1).kind, "tab_reclaimed");
  assert.equal((await f.cdp(2, "Page.getFrameTree")).error.code, "tab_not_leased");

  assert.ok((await f.popup({ kind: "lend", tab_id: 2 })).ok);
  f.externalDetach(2, "target_closed");
  assert.equal(f.events.at(-1).kind, "tab_closed");
});

test("only a child ending at the attached opener's exact origin is grouped and adopted", async () => {
  const f = await fixture();
  assert.ok((await f.popup({ kind: "lend", tab_id: 2 })).ok);
  f.add(4, otherOrigin, { openerTabId: 2 });
  f.add(5, origin + "/unleased-opener", { openerTabId: 3 });
  f.add(6, origin + "/child", { openerTabId: 2 });
  await tick();
  assert.deepEqual(f.attached, new Set([2, 6]));
  assert.deepEqual(f.events.at(-1), {
    kind: "tab_adopted", tab_id: 6, opener_id: 2, url: origin + "/child", group_id: 17,
  });
  assert.deepEqual(f.operations.filter(([kind, id]) =>
    id === 6 && ["group", "attach", "tab_adopted"].includes(kind)), [
    ["group", 6], ["attach", 6], ["tab_adopted", 6],
  ]);
  assert.ok((await f.call("handoff.begin", { tab_id: 2, state })).ok);
  f.add(7, origin + "/handoff-opener", { openerTabId: 2 });
  await tick();
  assert.deepEqual(f.attached, new Set([6]));
  assert.equal(f.operations.some(([, id]) => id === 7), false);
});

test("context-bound node handles and cleanup do not repeat the frame tree during a large snapshot", async () => {
  const f = await fixture();
  assert.equal((await f.popup({ kind: "lend", tab_id: 2 })).ok, true);
  const elements = 96;
  f.hooks.command = (_id, method, params) => {
    if (method === "DOM.resolveNode") {
      return { object: { objectId: String(params.backendNodeId), description: "not part of the handle" } };
    }
    return {};
  };
  const before = f.operations.length;
  const handles = await Promise.all(Array.from({ length: elements }, (_, index) => f.call("cdp.call", {
    tab_id: 2, command: "DOM.resolveNode",
    params: { backendNodeId: index + 1, executionContextId: 1, objectGroup: "octoii-snapshot" },
  })));
  assert.deepEqual(handles[0].result, { object: { objectId: "1" } });
  assert.equal(handles.every((reply) => reply.ok), true);
  assert.equal((await f.call("cdp.call", {
    tab_id: 2, command: "Runtime.callFunctionOn",
    params: { executionContextId: 1, arguments: handles.map(({ result }) => result.object) },
  })).ok, true);
  for (const [command, params] of [
    ["Runtime.releaseObjectGroup", { objectGroup: "octoii-snapshot" }],
    ["Runtime.releaseObject", { objectId: "1" }],
  ]) {
    assert.equal((await f.call("cdp.call", { tab_id: 2, command, params })).ok, true);
  }
  const commands = f.operations.slice(before).filter(([kind]) => kind === "command");
  assert.equal(commands.filter(([, , method]) => method === "DOM.resolveNode").length, elements);
  assert.equal(commands.filter(([, , method]) => method === "Page.getFrameTree").length, 2);
  assert.equal((await f.call("cdp.call", {
    tab_id: 2, command: "DOM.resolveNode", params: { backendNodeId: 1 },
  })).error.code, "policy_denied");
});

const remote = { tab_id: 2, handoff_id: state.handoff_id };
const frame = { data: "aW1hZ2U=", metadata: { deviceWidth: 800 }, sessionId: 4 };
const screencastEvent = "Page.screencastFrame";

function remoteCall(f, command, params = {}) {
  return f.call("handoff.remote_call", { ...remote, command, params });
}

async function startRemoteScreen(f) {
  assert.ok((await f.popup({ kind: "lend", tab_id: 2 })).ok);
  assert.ok((await f.call("handoff.begin", { tab_id: 2, state })).ok);
  assert.ok((await f.call("handoff.remote_attach", remote)).ok);
  assert.ok((await remoteCall(f, "Page.startScreencast")).ok);
}

function assertStoppedBeforeDetach(f) {
  const stop = f.operations.findLastIndex(([kind, , method]) => kind === "command" && method === "Page.stopScreencast");
  const detach = f.operations.findLastIndex(([kind]) => kind === "detach");
  assert.ok(stop >= 0 && detach > stop);
}

test("remote screencast and input require explicit access to the matching handoff", async () => {
  const f = await fixture();
  assert.ok((await f.popup({ kind: "lend", tab_id: 2 })).ok);
  for (const method of ["Page.startScreencast", "Page.stopScreencast", "Page.screencastFrameAck"]) {
    assert.equal((await f.cdp(2, method)).error.code, "policy_denied");
  }
  f.debuggerEvent.fire({ tabId: 2 }, screencastEvent, frame);
  assert.equal((await f.call("handoff.remote_attach", remote)).error.code, "handoff_not_active");

  assert.ok((await f.call("handoff.begin", { tab_id: 2, state })).ok);
  assert.equal(f.attached.has(2), false);
  assert.equal((await remoteCall(f, "Page.startScreencast")).error.code, "handoff_not_active");
  for (const handoff_id of ["stale", undefined]) {
    assert.equal((await f.call("handoff.remote_attach", { ...remote, handoff_id })).error.code, "handoff_not_active");
  }
  f.update(2, { pendingUrl: otherOrigin });
  assert.equal((await f.call("handoff.remote_attach", remote)).error.code, "origin_or_rp_mismatch");
  delete f.tabs.get(2).pendingUrl;
  assert.ok((await f.call("handoff.remote_attach", remote)).ok);
  assert.equal((await f.call("handoff.remote_detach", { ...remote, handoff_id: "stale" })).error.code, "handoff_not_active");
  assert.equal(f.attached.has(2), true);
  f.debuggerEvent.fire({ tabId: 2 }, screencastEvent, frame);
  await tick();
  assert.equal(f.events.some(({ kind }) => kind === "cdp_event"), false);

  assert.equal((await remoteCall(f, "Page.startScreencast", { maxWidth: 1921 })).error.code, "policy_denied");
  assert.ok((await remoteCall(f, "Page.startScreencast", { format: "png", maxWidth: 800 })).ok);
  assert.equal((await f.cdp(2, "Page.startScreencast")).error.code, "handoff_pending");
  assert.equal((await f.cdp(2, "Input.insertText", { text: "blocked" })).error.code, "handoff_pending");
  for (const command of ["Page.captureScreenshot", "Network.getCookies", "DOM.getDocument", "Page.navigate"]) {
    assert.equal((await remoteCall(f, command)).error.code, "policy_denied");
  }
  assert.equal((await remoteCall(f, "Runtime.evaluate", { expression: "document.cookie" })).error.code, "policy_denied");
  assert.equal((await remoteCall(f, "Page.createIsolatedWorld", { frameId: "child" })).error.code, "policy_denied");
  assert.equal((await remoteCall(f, "Page.getFrameTree")).result.frameTree.frame.id, "2");

  const secret = "unique-remote-input-canary";
  f.hooks.command = (_tab, command, params) => {
    if (command === "Page.createIsolatedWorld") {
      assert.deepEqual(params, { frameId: "2", worldName: "Octoii Browser Handoff" });
      return { executionContextId: 7 };
    }
    if (command === "Runtime.evaluate") {
      assert.deepEqual(params, { expression: "location.href", contextId: 7, returnByValue: true, timeout: 3000 });
      return { result: { value: origin + "/account" }, discarded: secret };
    }
    return { discarded: secret };
  };
  const world = await remoteCall(f, "Page.createIsolatedWorld", { frameId: "2", grantUniveralAccess: true });
  assert.deepEqual(world.result, { executionContextId: 7 });
  const location = await remoteCall(f, "Runtime.evaluate", { expression: "location.href", contextId: 7 });
  assert.deepEqual(location.result, { result: { type: "string", value: origin + "/account" } });
  for (const [command, params] of [
    ["DOM.focus", { backendNodeId: 1 }],
    ["Input.insertText", { text: secret }],
    ["Input.dispatchKeyEvent", { type: "keyDown", key: "Enter" }],
    ["Input.dispatchMouseEvent", { type: "mouseMoved", x: 10, y: 20 }],
    ["Page.screencastFrameAck", { sessionId: frame.sessionId }],
  ]) {
    const reply = await remoteCall(f, command, params);
    assert.ok(reply.ok, command);
    assert.equal(reply.result, null);
    assert.deepEqual(f.operations.findLast(([kind, , method]) => kind === "command" && method === command),
      ["command", 2, command, params]);
  }

  f.debuggerEvent.fire({ tabId: 2 }, "Runtime.consoleAPICalled", { args: [secret] });
  f.debuggerEvent.fire({ tabId: 2 }, "Network.requestWillBeSent", { request: { headers: { Cookie: secret } } });
  f.debuggerEvent.fire({ tabId: 3 }, screencastEvent, frame);
  f.debuggerEvent.fire({ tabId: 2, sessionId: "child" }, screencastEvent, frame);
  f.debuggerEvent.fire({ tabId: 2 }, screencastEvent, { ...frame, data: "a".repeat(2_796_204) });
  f.debuggerEvent.fire({ tabId: 2 }, screencastEvent, frame);
  await tick();
  assert.deepEqual(f.events.filter(({ kind }) => kind === "cdp_event"), [
    { kind: "cdp_event", tab_id: 2, method: screencastEvent, params: frame },
  ]);
  assert.equal(JSON.stringify(f.events).includes(secret), false);

  const stopped = remoteCall(f, "Page.stopScreencast");
  f.debuggerEvent.fire({ tabId: 2 }, screencastEvent, frame);
  assert.ok((await stopped).ok);
  assertStoppedBeforeDetach(f);
  assert.equal(f.attached.has(2), false);
  assert.equal((await f.popup({ kind: "status", tab_id: 2 })).result.waiting, true);
  assert.equal((await remoteCall(f, "Input.insertText", { text: secret })).error.code, "handoff_not_active");
  assert.ok((await f.call("handoff.remote_detach", remote)).ok);
  assert.equal(f.events.filter(({ kind }) => kind === "cdp_event").length, 1);
});

test("form inspection only forwards golden scripts and document-scoped result handles", async () => {
  const f = await fixture();
  await startRemoteScreen(f);
  const url = f.tabs.get(2).url;
  const metadata = JSON.stringify({ origin, forms: [] });
  f.hooks.command = (_tab, command, params) => {
    switch (command) {
      case "Page.createIsolatedWorld": return { executionContextId: 7 };
      case "Runtime.callFunctionOn":
        if (params.functionDeclaration === INSPECT_FORMS) {
          assert.deepEqual(params, { executionContextId: 7, functionDeclaration: INSPECT_FORMS,
            arguments: [{ value: url }], returnByValue: false, objectGroup: "octoii-forms" });
          return { result: { objectId: "inspection", description: "discard" } };
        }
        if (params.functionDeclaration === SUBMIT_TRUSTED) {
          f.update(2, { url: origin + "/next", loader: "next" });
        } else {
          assert.deepEqual(params, { objectId: "control", functionDeclaration: SELECT_TRUSTED,
            arguments: [{ value: url }, { value: ["choice"] }], returnByValue: true });
        }
        return { result: { value: true, description: "discard" } };
      case "Runtime.getProperties":
        assert.deepEqual(params, { objectId: "inspection", ownProperties: true });
        return { result: [
          { name: "metadata", value: { value: metadata }, get: { objectId: "discard" } },
          { name: "n0", value: { subtype: "node", objectId: "node", description: "discard" } },
          { name: "unexpected", value: { subtype: "node", objectId: "discard" } },
        ], internalProperties: [{ value: "discard" }] };
      case "DOM.describeNode":
        assert.deepEqual(params, { objectId: "node", depth: 0 });
        return { node: { backendNodeId: 5, attributes: ["value", "discard"] } };
      case "DOM.resolveNode": return { object: { objectId: "control" } };
      case "Runtime.releaseObjectGroup":
        assert.deepEqual(params, { objectGroup: "octoii-forms" });
        return {};
      default: throw new Error(command);
    }
  };
  assert.ok((await remoteCall(f, "Page.createIsolatedWorld", { frameId: "2" })).ok);
  const inspect = {
    executionContextId: 7, functionDeclaration: INSPECT_FORMS, arguments: [{ value: url, objectId: "discard" }],
    returnByValue: false, objectGroup: "octoii-forms",
  };
  for (const params of [
    { ...inspect, functionDeclaration: INSPECT_FORMS + " " },
    { ...inspect, executionContextId: 42 },
    { ...inspect, arguments: [{ value: origin + "/old" }] },
    { ...inspect, objectId: "discard" },
  ]) {
    assert.equal((await remoteCall(f, "Runtime.callFunctionOn", params)).error.code, "policy_denied");
  }
  assert.deepEqual((await remoteCall(f, "Runtime.callFunctionOn", inspect)).result, { result: { objectId: "inspection" } });
  assert.equal((await remoteCall(f, "Runtime.getProperties", { objectId: "node", ownProperties: true })).error.code, "policy_denied");
  assert.equal((await remoteCall(f, "Runtime.getProperties", { objectId: "inspection" })).error.code, "policy_denied");
  assert.deepEqual((await remoteCall(f, "Runtime.getProperties", { objectId: "inspection", ownProperties: true })).result, {
    result: [{ name: "metadata", value: { value: metadata } }, { name: "n0", value: { objectId: "node" } }],
  });
  for (const params of [{ objectId: "discard", depth: 0 }, { objectId: "node", depth: -1 }, { backendNodeId: 5, depth: 0 }]) {
    assert.equal((await remoteCall(f, "DOM.describeNode", params)).error.code, "policy_denied");
  }
  assert.deepEqual((await remoteCall(f, "DOM.describeNode", { objectId: "node", depth: 0, pierce: true })).result, {
    node: { backendNodeId: 5 },
  });
  assert.equal((await remoteCall(f, "Runtime.releaseObjectGroup", { objectGroup: "discard" })).error.code, "policy_denied");
  assert.ok((await remoteCall(f, "Runtime.releaseObjectGroup", { objectGroup: "octoii-forms" })).ok);
  assert.equal((await remoteCall(f, "DOM.describeNode", { objectId: "node", depth: 0 })).error.code, "policy_denied");

  const select = { objectId: "control", functionDeclaration: SELECT_TRUSTED,
    arguments: [{ value: url }, { value: ["choice"], objectId: "discard" }] };
  assert.equal((await remoteCall(f, "Runtime.callFunctionOn", select)).error.code, "policy_denied");
  assert.ok((await remoteCall(f, "DOM.resolveNode", { backendNodeId: 5, executionContextId: 7 })).ok);
  assert.equal((await remoteCall(f, "Runtime.callFunctionOn", { ...select, arguments: [{ value: url }, { value: [42] }] }))
    .error.code, "policy_denied");
  assert.deepEqual((await remoteCall(f, "Runtime.callFunctionOn", select)).result, { result: { value: true } });
  assert.deepEqual((await remoteCall(f, "Runtime.callFunctionOn", { ...select, functionDeclaration: SUBMIT_TRUSTED,
    arguments: [{ value: url }, { value: "autofilled" }] })).result, { result: { value: true } });
  assert.equal((await remoteCall(f, "Runtime.callFunctionOn", select)).error.code, "stale_element_ref");
  assert.ok(f.attached.has(2));
});

test("a cross-origin redirect during remote attach returns the origin mismatch and detaches", async () => {
  const f = await fixture();
  assert.ok((await f.popup({ kind: "lend", tab_id: 2 })).ok);
  assert.ok((await f.call("handoff.begin", { tab_id: 2, state })).ok);
  f.hooks.attach = async (id) => {
    await tick();
    f.update(id, { url: otherOrigin, status: "complete" });
  };
  assert.equal((await f.call("handoff.remote_attach", remote)).error.code, "origin_or_rp_mismatch");
  assert.equal(f.attached.has(2), false);
  assert.equal(f.events.at(-1).kind, "tab_reclaimed");
});

for (const resolution of ["continue", "reclaim"]) {
  test(`privileged ${resolution} stops the stream before resolving the handoff`, async () => {
    const f = await fixture();
    await startRemoteScreen(f);
    assert.equal((await f.call("handoff.resolve", { ...remote, handoff_id: "stale", resolution })).error.code,
      "handoff_not_active");
    assert.ok((await f.call("handoff.resolve", { ...remote, resolution })).ok);
    assertStoppedBeforeDetach(f);
    assert.deepEqual(f.events.at(-1), {
      kind: "handoff_resolved", ...remote, resolution, url: resolution === "continue" ? origin + "/account" : null,
    });
    assert.equal(f.tabs.has(2), true);
    assert.equal(f.attached.has(2), resolution === "continue");
    f.debuggerEvent.fire({ tabId: 2 }, screencastEvent, frame);
    await tick();
    assert.equal(f.events.some(({ kind }) => kind === "cdp_event"), false);
  });
}

test("remote detach stops the stream and keeps the original handoff available", async () => {
  const f = await fixture();
  await startRemoteScreen(f);
  f.hooks.command = (_tab, command) => {
    if (command === "Page.stopScreencast") throw new Error("Chrome already ended the stream");
  };
  assert.ok((await f.call("handoff.remote_detach", remote)).ok);
  assertStoppedBeforeDetach(f);
  assert.equal(f.attached.has(2), false);
  assert.equal((await f.popup({ kind: "status", tab_id: 2 })).result.waiting, true);
});

test("a handoff origin mismatch or expired lease cannot enable remote access", async () => {
  const f = await fixture();
  assert.ok((await f.popup({ kind: "lend", tab_id: 2 })).ok);
  const begin = (state) => f.call("handoff.begin", { tab_id: 2, state });
  assert.equal((await begin({ ...state, origin: otherOrigin })).error.code, "origin_or_rp_mismatch");
  assert.equal(f.attached.has(2), true);
  assert.ok((await begin({ ...state, expires_at_ms: Date.now() - 1 })).ok);
  assert.equal((await f.call("handoff.remote_attach", remote)).error.code, "handoff_not_active");
  assert.equal(f.attached.has(2), false);
});

test("cross-origin navigation and external debugger detach revoke remote access", async () => {
  const f = await fixture();
  await startRemoteScreen(f);
  f.debuggerEvent.fire({ tabId: 2 }, screencastEvent, frame);
  f.update(2, { pendingUrl: otherOrigin, status: "loading" });
  await tick();
  assertStoppedBeforeDetach(f);
  assert.equal(f.attached.has(2), false);
  assert.equal(f.events.at(-1).kind, "tab_reclaimed");
  assert.equal(f.events.some(({ kind }) => kind === "cdp_event"), false);

  delete f.tabs.get(2).pendingUrl;
  await startRemoteScreen(f);
  f.debuggerEvent.fire({ tabId: 2 }, screencastEvent, frame);
  f.externalDetach(2, "canceled_by_user");
  await tick();
  assert.equal(f.attached.has(2), false);
  assert.equal(f.events.at(-1).kind, "tab_reclaimed");
  assert.equal(f.events.some(({ kind }) => kind === "cdp_event"), false);
  assert.equal((await remoteCall(f, "Input.insertText", { text: "closed" })).error.code, "tab_not_leased");
});

test("native disconnect stops the stream and releases the lease", async () => {
  const f = await fixture();
  await startRemoteScreen(f);
  f.debuggerEvent.fire({ tabId: 2 }, screencastEvent, frame);
  f.disconnect();
  await tick();
  assertStoppedBeforeDetach(f);
  assert.equal(f.attached.has(2), false);
  assert.equal(f.tabs.has(2), true);
  assert.equal((await f.popup({ kind: "status", tab_id: 2 })).result.leased, false);
  assert.equal(f.events.some(({ kind }) => kind === "cdp_event"), false);
});
