import type { Handoff } from "./protocol.js";

export type OverlayCommand =
  | { kind: "handoff"; state: Handoff }
  | { kind: "cite" }
  | { kind: "clear" };

export function showOverlay(expectedOrigin: string, command: OverlayCommand): boolean {
  // Chrome serializes the function body for an isolated world.
  if (location.origin !== expectedOrigin || window !== window.top) return false;
  const globals = globalThis as typeof globalThis & {
    __octoiiOverlay?: { banner?: HTMLElement; stopCite?: () => void };
  };
  const state = globals.__octoiiOverlay ??= {};
  const edit = 'input,textarea,select,[contenteditable]:not([contenteditable="false"])';

  function visible(element: Element): boolean {
    return element.getClientRects().length > 0 &&
      getComputedStyle(element).visibility === "visible" &&
      !element.closest('[aria-hidden="true"],[inert],script,style,noscript,[data-octoii-ui]');
  }

  function pageText(root: Element, limit: number): { text: string; truncated: boolean } {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    let text = "";
    let scanned = 0;
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      if (++scanned > 65_536) return { text, truncated: true };
      const parent = node.parentElement;
      if (!parent || parent.closest(edit) || !visible(parent)) continue;
      const value = node.textContent?.trim();
      if (!value) continue;
      if (text) text += " ";
      if (text.length + value.length > limit) {
        return { text: (text + value).slice(0, limit), truncated: true };
      }
      text += value;
    }
    return { text, truncated: false };
  }

  function banner(handoff: Handoff): void {
    state.banner?.remove();
    const host = document.createElement("div");
    host.dataset.octoiiUi = "true";
    host.style.cssText = "all:initial;position:fixed;z-index:2147483647;top:0;left:0;right:0";
    const shadow = host.attachShadow({ mode: "closed" });
    const panel = document.createElement("div");
    panel.style.cssText = "background:#122740;color:#fff;font:14px system-ui;padding:12px;display:flex;gap:12px;align-items:center";
    const message = document.createElement("span");
    message.style.flex = "1";
    const reason = typeof handoff.reason === "string" ? handoff.reason.replaceAll("_", " ") : handoff.reason.custom;
    message.textContent = `Octoii handoff · ${reason} · ${handoff.instructions}`;
    panel.append(message);
    for (const [label, resolution] of [["Continue", "continue"], ["Reclaim", "reclaim"]] as const) {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = label;
      button.style.cssText = "font:inherit;color:#112335;background:#fff;border:0;border-radius:5px;padding:6px 12px";
      button.addEventListener("click", (event) => {
        if (!event.isTrusted) return;
        void chrome.runtime.sendMessage({
          kind: "banner_resolution", handoff_id: handoff.handoff_id, resolution,
        }).catch(() => {});
      });
      panel.append(button);
    }
    shadow.append(panel);
    document.documentElement.append(host);
    state.banner = host;
  }

  function cite(): void {
    state.stopCite?.();
    const marker = document.createElement("div");
    marker.dataset.octoiiUi = "true";
    marker.style.cssText = "position:fixed;pointer-events:none;border:2px solid #247aff;z-index:2147483647";
    document.documentElement.append(marker);
    function move(event: MouseEvent): void {
      if (!event.isTrusted || !(event.target instanceof Element)) return;
      const rect = event.target.getBoundingClientRect();
      Object.assign(marker.style, { top: `${rect.top}px`, left: `${rect.left}px`, width: `${rect.width}px`, height: `${rect.height}px` });
    }
    function click(event: MouseEvent): void {
      if (!event.isTrusted || !(event.target instanceof Element)) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      const target = event.target;
      const rect = target.getBoundingClientRect();
      const path: string[] = [];
      for (let node: Element | null = target; node && path.length < 12; node = node.parentElement) {
        if (node.id) {
          path.unshift(`#${CSS.escape(node.id)}`);
          break;
        }
        const siblings = Array.from(node.parentElement?.children ?? []).filter((child) => child.localName === node?.localName);
        path.unshift(`${CSS.escape(node.localName)}:nth-of-type(${siblings.indexOf(node) + 1})`);
      }
      void chrome.runtime.sendMessage({
        kind: "cite_selected", selection: {
          selector: path.join(" > "), tag_name: target.localName, text: pageText(target, 512).text,
          bounds: [rect.x, rect.y, rect.width, rect.height],
        },
      }).catch(() => {});
      stop();
    }
    function key(event: KeyboardEvent): void {
      if (event.isTrusted && event.key === "Escape") stop();
    }
    function stop(): void {
      clearTimeout(timer);
      marker.remove();
      document.removeEventListener("mousemove", move, true);
      document.removeEventListener("click", click, true);
      document.removeEventListener("keydown", key, true);
      state.stopCite = undefined;
    }
    state.stopCite = stop;
    const timer = setTimeout(stop, 30_000);
    document.addEventListener("mousemove", move, true);
    document.addEventListener("click", click, true);
    document.addEventListener("keydown", key, true);
  }

  switch (command.kind) {
    case "handoff":
      state.stopCite?.();
      banner(command.state);
      break;
    case "cite":
      cite();
      break;
    case "clear":
      state.stopCite?.();
      state.banner?.remove();
      state.banner = undefined;
      break;
  }
  return true;
}
