import type { PopupCommand, PopupStatus } from "./protocol.js";
import { httpUrl, permissionPattern, siteOrigin } from "./site.js";

function element<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing popup control ${id}`);
  return node as T;
}

const status = element<HTMLParagraphElement>("status");
const error = element<HTMLParagraphElement>("error");
const lend = element<HTMLButtonElement>("lend");
const reclaim = element<HTMLButtonElement>("reclaim");
const continueButton = element<HTMLButtonElement>("continue");
const cite = element<HTMLButtonElement>("cite");
const form = element<HTMLFormElement>("add");
const originInput = element<HTMLInputElement>("origin");
const sites = element<HTMLUListElement>("origins");

let tabId: number | undefined;
let busy = false;

async function send<T>(command: PopupCommand): Promise<T> {
  const response = await chrome.runtime.sendMessage(command) as
    { ok: true; result: T } | { ok: false; error: string } | undefined;
  if (!response) throw new Error("The extension is unavailable");
  if (!response.ok) throw new Error(response.error);
  return response.result;
}

function showError(reason: unknown): void {
  error.textContent = reason instanceof Error ? reason.message : "The operation failed";
  error.hidden = false;
}

async function refresh(): Promise<void> {
  if (tabId === undefined) return;
  const data = await send<PopupStatus>({ kind: "status", tab_id: tabId });
  status.textContent = data.connected ?
    `Connected · ${data.agents} agent ${data.agents === 1 ? "tab" : "tabs"}` :
    "Native host disconnected";
  lend.hidden = data.leased;
  lend.disabled = !data.connected || busy;
  reclaim.hidden = !data.leased;
  reclaim.disabled = busy;
  continueButton.hidden = !data.waiting;
  continueButton.disabled = !data.connected || busy;
  cite.hidden = !data.leased || data.waiting;
  cite.disabled = !data.connected || busy;
  const previous = sites.dataset.origins;
  const origins = JSON.stringify(data.origins);
  if (origins !== previous) {
    sites.dataset.origins = origins;
    sites.replaceChildren(...data.origins.map((site) => {
      const entry = document.createElement("li");
      const text = document.createElement("span");
      text.textContent = site;
      const remove = document.createElement("button");
      remove.type = "button";
      remove.textContent = "Remove";
      remove.setAttribute("aria-label", `Remove ${site}`);
      remove.addEventListener("click", () => void run(() => send({ kind: "deny_origin", origin: site })));
      entry.append(text, remove);
      return entry;
    }));
  }
}

async function run(action: () => Promise<unknown>): Promise<void> {
  if (busy) return;
  busy = true;
  error.hidden = true;
  try {
    await action();
  } catch (reason) {
    showError(reason);
  } finally {
    busy = false;
    await refresh().catch(showError);
  }
}

for (const [button, kind] of [[lend, "lend"], [continueButton, "continue"], [reclaim, "reclaim"], [cite, "cite"]] as const) {
  button.addEventListener("click", () => {
    const id = tabId;
    if (id === undefined) return;
    void run(async () => {
      await send({ kind, tab_id: id });
      if (kind === "cite") window.close();
    });
  });
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  void run(async () => {
    const origin = siteOrigin(originInput.value.trim());
    const granted = await chrome.permissions.request({ origins: [permissionPattern(origin)] });
    if (!granted) throw new Error("Site permission was declined");
    await send({ kind: "allow_origin", origin });
    originInput.value = "";
  });
});

async function start(): Promise<void> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = tab?.id;
  try {
    if (tab?.url) originInput.value = httpUrl(tab.url).origin;
  } catch {
    // The active tab can be a browser settings page.
  }
  await refresh();
  setInterval(() => {
    if (!busy) void refresh().catch(showError);
  }, 1_000);
}

lend.disabled = true;
void start().catch(showError);
