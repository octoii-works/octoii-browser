import type { A11yNode, BridgeError, BrowserAction, Handoff, ObservedTab, ObserveRequest } from "./protocol.js";

export type DriverCommand =
  | { kind: "probe" }
  | { kind: "observe"; epoch: number; request: ObserveRequest }
  | { kind: "act"; action: BrowserAction }
  | { kind: "handoff"; state: Handoff }
  | { kind: "clear_handoff" }
  | { kind: "cite" };

export type DriverResult =
  | { ok: true; url: string; observation?: ObservedTab }
  | { ok: false; error: BridgeError };

export function driveDocument(expectedOrigin: string, command: DriverCommand): DriverResult {
  // Chrome serializes this function into an isolated world. Every runtime
  // dependency lives inside the function body.
  if (location.origin !== expectedOrigin || window !== window.top) {
    return { ok: false, error: { code: "policy_denied", detail: "The document changed" } };
  }
  const originalUrl = location.href;
  const globals = globalThis as typeof globalThis & {
    __octoiiDriver?: {
      refs: Map<string, WeakRef<Element>>;
      banner?: HTMLElement;
      stopCite?: () => void;
    };
  };
  const state: NonNullable<typeof globals.__octoiiDriver> = globals.__octoiiDriver ??= { refs: new Map() };
  const edit = 'input,textarea,select,[contenteditable]:not([contenteditable="false"])';
  const protectedInput = [
    'input[type="password"]', 'input[type="file"]',
    '[autocomplete~="one-time-code"]', '[autocomplete~="current-password"]',
    '[autocomplete~="new-password"]', '[autocomplete~="cc-number"]',
    '[autocomplete~="cc-csc"]', '[autocomplete~="cc-exp"]',
  ].join(",");

  function fail(code: BridgeError["code"], detail?: string): never {
    throw { code, detail } satisfies BridgeError;
  }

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

  function role(element: Element): string | null {
    const declared = element.getAttribute("role");
    if (declared) return declared.slice(0, 80);
    if (/^h[1-6]$/.test(element.localName)) return "heading";
    if (element instanceof HTMLInputElement) {
      if (["button", "submit", "reset", "image"].includes(element.type)) return "button";
      if (["checkbox", "radio"].includes(element.type)) return element.type;
      return element.type === "hidden" ? null : "textbox";
    }
    if (element instanceof HTMLElement && element.isContentEditable) return "textbox";
    const roles: Record<string, string> = {
      a: "link", button: "button", form: "form", img: "img", label: "label",
      main: "main", nav: "navigation", select: "combobox", textarea: "textbox",
      ul: "list", ol: "list", li: "listitem", fieldset: "group", table: "table",
      tr: "row", th: "columnheader", td: "cell", summary: "button", dialog: "dialog",
    };
    return roles[element.localName] ?? null;
  }

  function name(element: Element): string {
    const label = element.getAttribute("aria-label") || element.getAttribute("alt");
    if (label) return label.slice(0, 2_048);
    const ariaLabelledBy = element.getAttribute("aria-labelledby")?.split(/\s+/).slice(0, 8);
    const labels = ariaLabelledBy?.map((id) => document.getElementById(id))
      .filter((label): label is HTMLElement => label !== null);
    if (labels?.length) return labels.map((label) => pageText(label, 256).text).join(" ");
    if (element instanceof HTMLInputElement || element instanceof HTMLSelectElement ||
      element instanceof HTMLTextAreaElement) {
      const label = element.labels?.item(0);
      return label ? pageText(label, 2_048).text : "";
    }
    return pageText(element, 2_048).text;
  }

  function tree(epoch: number, limit: number): { nodes: A11yNode[]; truncated: boolean } {
    const nodes: A11yNode[] = [];
    state.refs.clear();
    const parents = new WeakMap<Element, number>();
    const root = document.body;
    if (!root) return { nodes, truncated: false };
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
    let scanned = 0;
    for (let node = walker.nextNode(); node instanceof Element; node = walker.nextNode()) {
      if (++scanned > 65_536) return { nodes, truncated: true };
      const semantic = role(node);
      if (!semantic || !visible(node)) continue;
      if (nodes.length >= limit) return { nodes, truncated: true };
      let ancestor = node.parentElement;
      while (ancestor && !parents.has(ancestor)) ancestor = ancestor.parentElement;
      const ref = `e${epoch}-${nodes.length + 1}`;
      state.refs.set(ref, new WeakRef(node));
      parents.set(node, nodes.length);
      const disabled = node.matches(':disabled,[aria-disabled="true"]');
      const rect = node.getBoundingClientRect();
      nodes.push({
        in_viewport: rect.left < innerWidth && rect.right > 0 && rect.top < innerHeight && rect.bottom > 0,
        ref_id: ref, role: semantic, name: name(node), value: null,
        description: node.getAttribute("aria-description")?.slice(0, 2_048) ?? null,
        focused: document.activeElement === node, disabled,
        interactive: !disabled && (node.matches(edit) || ["link", "button", "checkbox", "radio"].includes(semantic)),
        parent_index: ancestor ? parents.get(ancestor) ?? null : null,
      });
    }
    return { nodes, truncated: false };
  }

  function find(ref: string): HTMLElement {
    const node = state.refs.get(ref)?.deref();
    if (!(node instanceof HTMLElement) || !node.isConnected || !visible(node)) {
      return fail("stale_element_ref");
    }
    return node;
  }

  function requireHumanFor(element: Element): void {
    const form = element.closest("form");
    if (element.matches(protectedInput) || form?.querySelector(protectedInput) ||
      element.closest('[data-sitekey],iframe[src*="captcha"],[autocomplete~="cc-name"]')) {
      fail("policy_denied", "Use browser.handoff for credentials, verification or payment");
    }
  }

  function requireSameOrigin(raw: string): void {
    const target = new URL(raw, location.href);
    if (target.origin !== expectedOrigin || !["http:", "https:"].includes(target.protocol) ||
      target.username || target.password) {
      fail("policy_denied", "The navigation leaves the granted HTTP(S) origin");
    }
  }

  function submit(form: HTMLFormElement): void {
    requireSameOrigin(form.action);
    form.requestSubmit();
  }

  function click(element: HTMLElement): void {
    const anchor = element.closest("a[href]");
    if (anchor instanceof HTMLAnchorElement) requireSameOrigin(anchor.href);
    if ((element instanceof HTMLButtonElement || element instanceof HTMLInputElement) &&
      ["submit", "image"].includes(element.type) && element.form) {
      requireSameOrigin(element.hasAttribute("formaction") ? element.formAction : element.form.action);
    }
    element.click();
  }

  function changeValue(input: HTMLInputElement | HTMLTextAreaElement, value: string): void {
    const prototype = input instanceof HTMLInputElement ? HTMLInputElement.prototype : HTMLTextAreaElement.prototype;
    Object.getOwnPropertyDescriptor(prototype, "value")?.set?.call(input, value);
    input.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText", data: value }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function press(key: string, modifiers: string[]): void {
    const target = document.activeElement;
    if (!(target instanceof HTMLElement)) return;
    requireHumanFor(target);
    if (modifiers.some((modifier) => modifier !== "shift")) fail("policy_denied", "Browser shortcuts are unavailable");
    const event = new KeyboardEvent("keydown", {
      key, bubbles: true, cancelable: true, shiftKey: modifiers.includes("shift"),
    });
    if (!target.dispatchEvent(event)) return;
    if (key === "Enter" && target instanceof HTMLInputElement && target.form) submit(target.form);
    else if (key === "Enter" && target.matches("button,a[href]")) click(target);
    else if (key === "Tab") {
      const targets = Array.from(document.querySelectorAll<HTMLElement>("a[href],button,input,textarea,select,[tabindex]"))
        .filter((element) => visible(element) && element.tabIndex >= 0 && !element.matches(":disabled"));
      const next = targets.indexOf(target) + (modifiers.includes("shift") ? -1 : 1);
      targets[(next + targets.length) % targets.length]?.focus();
    } else if (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement) {
      if (key.length === 1) changeValue(target, target.value + key);
      else if (key === "Backspace") changeValue(target, target.value.slice(0, -1));
    }
    target.dispatchEvent(new KeyboardEvent("keyup", { key, bubbles: true, shiftKey: modifiers.includes("shift") }));
  }

  function act(action: BrowserAction): void {
    if (action.kind === "press") {
      press(action.key, action.modifiers);
      return;
    }
    if (action.kind === "scroll") {
      const target = action.ref_id ? find(action.ref_id) : window;
      target.scrollBy({ left: action.delta_x, top: action.delta_y, behavior: "instant" });
      return;
    }
    if (action.kind === "back" || action.kind === "forward") {
      const win = window as Window & { navigation?: {
        currentEntry: { index: number } | null;
        entries(): { index: number; url: string }[];
      } };
      const current = win.navigation?.currentEntry?.index;
      const next = current === undefined ? undefined : win.navigation?.entries()
        .find((entry) => entry.index === current + (action.kind === "back" ? -1 : 1));
      if (!next || new URL(next.url).origin !== expectedOrigin) fail("policy_denied", "No same-origin history entry");
      history.go(action.kind === "back" ? -1 : 1);
      return;
    }
    if (!("ref_id" in action)) fail("policy_denied", "This action is unavailable in UserBrowser");
    const element = find(action.ref_id);
    requireHumanFor(element);
    if (element.matches(':disabled,[aria-disabled="true"]')) fail("policy_denied", "The element is disabled");
    switch (action.kind) {
      case "click": {
        if (action.button !== "left") fail("policy_denied", "Only primary clicks are supported in UserBrowser");
        element.scrollIntoView({ block: "nearest" });
        for (let i = 0; i < action.click_count; i++) click(element);
        if (action.click_count === 2) element.dispatchEvent(new MouseEvent("dblclick", { bubbles: true }));
        break;
      }
      case "type":
        element.focus();
        if (element instanceof HTMLInputElement || element instanceof HTMLTextAreaElement) {
          if (element.readOnly) fail("policy_denied", "The field is read-only");
          changeValue(element, action.clear_first ? action.text : element.value + action.text);
          if (action.submit && element.form) submit(element.form);
        } else if (element.isContentEditable) {
          element.textContent = action.clear_first ? action.text : (element.textContent ?? "") + action.text;
          element.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText" }));
        } else fail("policy_denied", "The element is not editable");
        break;
      case "select": {
        if (!(element instanceof HTMLSelectElement)) return fail("policy_denied", "The element is not a select");
        const options = Array.from(element.options);
        if (!action.values.every((value) => options.some((option) => option.value === value && !option.disabled)) ||
          (!element.multiple && action.values.length > 1)) fail("policy_denied", "Invalid select values");
        element.selectedIndex = -1;
        for (const option of options) option.selected = action.values.includes(option.value);
        element.dispatchEvent(new Event("input", { bubbles: true }));
        element.dispatchEvent(new Event("change", { bubbles: true }));
        break;
      }
      case "hover": {
        const rect = element.getBoundingClientRect();
        const point = { clientX: rect.left + rect.width / 2, clientY: rect.top + rect.height / 2 };
        element.dispatchEvent(new PointerEvent("pointerover", { ...point, bubbles: true }));
        element.dispatchEvent(new MouseEvent("mouseover", { ...point, bubbles: true }));
        break;
      }
      default:
        fail("policy_denied", "This action is unavailable in UserBrowser");
    }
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
      marker.remove();
      document.removeEventListener("mousemove", move, true);
      document.removeEventListener("click", click, true);
      document.removeEventListener("keydown", key, true);
      state.stopCite = undefined;
    }
    state.stopCite = stop;
    setTimeout(stop, 30_000);
    document.addEventListener("mousemove", move, true);
    document.addEventListener("click", click, true);
    document.addEventListener("keydown", key, true);
  }

  try {
    switch (command.kind) {
      case "observe": {
        const { request, epoch } = command;
        const text = request.include_text && document.body ? pageText(document.body, request.max_text_bytes) : null;
        const snapshot = request.include_a11y ? tree(epoch, request.max_a11y_nodes) : null;
        return { ok: true, url: originalUrl, observation: {
          url: originalUrl, title: document.title.slice(0, 2_048), epoch,
          text: text?.text ?? null, text_truncated: text?.truncated ?? false,
          a11y: snapshot?.nodes ?? [], a11y_truncated: snapshot?.truncated ?? false,
          screenshot: null,
        } };
      }
      case "act": act(command.action); break;
      case "handoff":
        state.stopCite?.();
        state.refs.clear();
        banner(command.state);
        break;
      case "clear_handoff":
        state.banner?.remove();
        state.banner = undefined;
        break;
      case "cite": cite(); break;
      case "probe": break;
    }
    return { ok: true, url: originalUrl };
  } catch (error) {
    if (error && typeof error === "object" && "code" in error) {
      return { ok: false, error: error as BridgeError };
    }
    return { ok: false, error: { code: "protocol", detail: "The document could not complete the action" } };
  }
}
