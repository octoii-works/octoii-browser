import assert from "node:assert/strict";
import { test } from "node:test";

function event() {
  const listeners = [];
  return {
    addListener(listener) { listeners.push(listener); },
    fire(...args) {
      for (const listener of listeners) listener(...args);
    },
  };
}

test("agent tabs, lent tabs, document binding and human handoff", async () => {
  const origin = "https://app.example.com";
  const events = [];
  const commands = new Map();
  const groups = [];
  const injected = [];
  const removed = [];
  const captures = [];
  const tabs = new Map([
    [2, { id: 2, windowId: 1, active: true, url: `${origin}/account`, status: "complete", doc: "user" }],
    [3, { id: 3, windowId: 1, active: false, url: "https://private.example.net", status: "complete", doc: "private" }],
  ]);
  const runtimeMessage = event();
  const port = {
    onDisconnect: event(), onMessage: event(),
    postMessage(frame) {
      if (frame.type === "event") events.push(frame.event);
      if (frame.type === "response") {
        commands.get(frame.id)?.(frame);
        commands.delete(frame.id);
      }
      if (frame.type === "request") {
        assert.equal(frame.method, "validate.url");
        const url = new URL(frame.params.url);
        const reply = url.origin === origin ?
          { type: "response", id: frame.id, ok: true, result: url.origin } :
          { type: "response", id: frame.id, ok: false, error: { code: "policy_denied" } };
        queueMicrotask(() => this.onMessage.fire(reply));
      }
    },
  };
  const tabUpdated = event();
  const tabActivated = event();

  globalThis.chrome = {
    runtime: {
      id: "test", onStartup: event(), onInstalled: event(), onMessage: runtimeMessage,
      connectNative(name) { assert.equal(name, "dev.octoii.browser"); return port; },
      getURL(path) { return `chrome-extension://test/${path}`; },
    },
    storage: { local: { async get() { return { allowed_origins: [origin] }; }, async set() {} } },
    permissions: { onRemoved: event(), async contains() { return true; } },
    windows: { onFocusChanged: event(), async get() { return { focused: true }; }, async update() {} },
    tabGroups: {
      onRemoved: event(),
      async update(id, properties) { groups.push({ id, ...properties }); },
    },
    tabs: {
      onRemoved: event(), onUpdated: tabUpdated, onActivated: tabActivated,
      async get(id) { assert.ok(tabs.has(id)); return { ...tabs.get(id) }; },
      async create(options) {
        const tab = { id: 41, windowId: 1, active: options.active, url: options.url, status: "complete", doc: "owned" };
        tabs.set(tab.id, tab);
        return tab;
      },
      async group() { return 17; },
      async ungroup() {},
      async update(id, changes) { Object.assign(tabs.get(id), changes); },
      async remove(id) { tabs.delete(id); removed.push(id); },
      async captureVisibleTab() {
        captures.push("png");
        tabActivated.fire({ tabId: 3 });
        tabActivated.fire({ tabId: 2 });
        return "data:image/png;base64,AAAA";
      },
    },
    scripting: {
      async executeScript({ target, world, args: [expected, command] }) {
        assert.equal(world, "ISOLATED");
        const tab = tabs.get(target.tabId);
        injected.push({ tab: tab.id, doc: tab.doc, command: command.kind });
        assert.equal(new URL(tab.url).origin, expected);
        if (target.documentIds) assert.deepEqual(target.documentIds, [tab.doc]);
        else assert.deepEqual(target.frameIds, [0]);
        const result = { ok: true, url: tab.url };
        if (command.kind === "observe") {
          result.observation = {
            url: tab.url, title: "Fixture", text: "sample", epoch: command.epoch,
            a11y: [], text_truncated: false, a11y_truncated: false, screenshot: null,
          };
        }
        return [{ frameId: 0, documentId: tab.doc, result }];
      },
    },
  };

  await import("../dist/background.js");
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(events, [{ kind: "extension_hello", version: 1, allowed_origins: [origin] }]);
  assert.equal(injected.length, 0);

  let serial = 0;
  function call(method, params) {
    const id = ++serial;
    return new Promise((resolve) => {
      commands.set(id, resolve);
      port.onMessage.fire({ type: "request", id, method, params });
    });
  }
  function popup(message) {
    return new Promise((resolve) => runtimeMessage.fire(
      message, { id: "test", url: "chrome-extension://test/popup.html" }, resolve,
    ));
  }

  const opened = await call("open", { location: "user_browser", url: origin });
  assert.ok(opened.ok);
  assert.deepEqual(groups, [{ id: 17, collapsed: true, title: "Octoii Agents", color: "blue" }]);
  assert.equal(tabs.get(41).active, false);
  assert.equal((await call("observe", { tab_id: 3, request: {} })).error.code, "tab_not_leased");

  assert.ok((await popup({ kind: "lend", tab_id: 2 })).ok);
  assert.equal(events.at(-1).kind, "tab_lent");
  assert.ok((await call("observe", { tab_id: 2, request: { include_a11y: true } })).ok);
  const badCapture = await call("observe", { tab_id: 2, request: { include_screenshot: true, max_screenshot_bytes: 64 } });
  assert.equal(badCapture.error.code, "stale_element_ref");
  assert.equal(captures.length, 1);

  const state = { state: "waiting_for_human", handoff_id: "one", reason: "login", instructions: "Sign in" };
  assert.ok((await call("handoff.begin", { tab_id: 2, state })).ok);
  assert.equal((await call("act", { tab_id: 2, request: { kind: "back" } })).error.code, "handoff_pending");
  const lent = tabs.get(2);
  lent.url = "https://identity.example.net";
  lent.doc = "identity";
  tabUpdated.fire(2, { status: "complete", url: lent.url }, lent);
  assert.equal((await popup({ kind: "continue", tab_id: 2 })).ok, false);
  assert.equal((await popup({ kind: "status", tab_id: 2 })).result.waiting, true);
  lent.url = `${origin}/account`;
  lent.doc = "returned";
  tabUpdated.fire(2, { status: "complete", url: lent.url }, lent);
  await new Promise((resolve) => setImmediate(resolve));
  assert.ok((await popup({ kind: "continue", tab_id: 2 })).ok);
  assert.equal(events.at(-1).resolution, "continue");
  assert.ok((await popup({ kind: "reclaim", tab_id: 2 })).ok);
  assert.equal(events.at(-1).kind, "tab_reclaimed");
  assert.ok(tabs.has(2));

  const owned = tabs.get(41);
  owned.url = "https://other.example.net";
  tabUpdated.fire(owned.id, { url: owned.url }, owned);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal((await call("observe", { tab_id: 41, request: {} })).error.code, "tab_not_leased");
  assert.equal(injected.some((request) => request.tab === 3), false);
  assert.deepEqual(removed, []);
});
