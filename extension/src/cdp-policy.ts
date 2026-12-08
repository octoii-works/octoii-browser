export const METHODS = [
  "Page.enable",
  "Page.getFrameTree",
  "Page.createIsolatedWorld",
  "Page.navigate",
  "Page.reload",
  "Page.getNavigationHistory",
  "Page.navigateToHistoryEntry",
  "Page.captureScreenshot",
  "Page.handleJavaScriptDialog",
  "Page.setLifecycleEventsEnabled",
  "Page.stopLoading",
  "DOM.enable",
  "DOM.getDocument",
  "DOM.describeNode",
  "DOM.resolveNode",
  "DOM.focus",
  "DOM.getNodeForLocation",
  "DOM.setFileInputFiles",
  "DOM.scrollIntoViewIfNeeded",
  "Accessibility.enable",
  "Accessibility.getFullAXTree",
  "Runtime.enable",
  "Runtime.evaluate",
  "Runtime.callFunctionOn",
  "Runtime.releaseObject",
  "Runtime.releaseObjectGroup",
  "Input.dispatchMouseEvent",
  "Input.dispatchKeyEvent",
  "Input.insertText",
  "Network.enable",
  "Emulation.setDeviceMetricsOverride",
  "Emulation.clearDeviceMetricsOverride"
] as const;

export const DENIED_METHODS = [
  "Network.getCookies",
  "Network.getAllCookies",
  "Network.setCookie",
  "Network.deleteCookies",
  "Network.getResponseBody",
  "Network.getRequestPostData",
  "Network.setExtraHTTPHeaders",
  "Storage.*",
  "DOMStorage.*",
  "IndexedDB.*",
  "CacheStorage.*",
  "Browser.*",
  "Target.*",
  "Fetch.*",
  "SystemInfo.*",
  "Security.*"
] as const;

export const EVENTS = [
  "Page.frameNavigated",
  "Page.navigatedWithinDocument",
  "Page.lifecycleEvent",
  "Page.javascriptDialogOpening",
  "Page.javascriptDialogClosed",
  "Runtime.executionContextsCleared",
  "Runtime.consoleAPICalled",
  "Runtime.exceptionThrown",
  "Network.requestWillBeSent",
  "Network.responseReceived",
  "Network.loadingFailed"
] as const;

export const HANDOFF_SCREENCAST_METHODS = ["Page.startScreencast", "Page.stopScreencast", "Page.screencastFrameAck"] as const;
export const HANDOFF_SCREENCAST_EVENTS = ["Page.screencastFrame"] as const;
export const HANDOFF_METHODS = [
  "Page.getFrameTree",
  "Page.createIsolatedWorld",
  "DOM.focus",
  "DOM.resolveNode",
  "DOM.describeNode",
  "Runtime.evaluate",
  "Runtime.callFunctionOn",
  "Runtime.getProperties",
  "Runtime.releaseObject",
  "Runtime.releaseObjectGroup",
  "Input.insertText",
  "Input.dispatchKeyEvent",
  "Input.dispatchMouseEvent"
] as const;

export const allowedMethods: ReadonlySet<string> = new Set(METHODS);
export const allowedEvents: ReadonlySet<string> = new Set(EVENTS);
export const handoffMethods: ReadonlySet<string> = new Set([...HANDOFF_SCREENCAST_METHODS, ...HANDOFF_METHODS]);

export function record(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ?
    value as Record<string, unknown> : {};
}

export function eventParams(method: string, value: unknown): object {
  const params = record(value);
  const { requestId, type } = params;
  // Project the diagnostics fields before passing anything to Native Messaging.
  // Chrome's Network objects also contain headers and bodies on redirect responses.
  switch (method) {
    case "Network.requestWillBeSent": {
      const request = record(params.request);
      const redirect = record(params.redirectResponse);
      return {
        requestId, type, request: { url: request.url, method: request.method },
        ...(params.redirectResponse !== undefined && { redirectResponse: { url: redirect.url, status: redirect.status } }),
      };
    }
    case "Network.responseReceived": {
      const response = record(params.response);
      return { requestId, type, response: { url: response.url, status: response.status } };
    }
    case "Network.loadingFailed":
      return { requestId, type, errorText: params.errorText };
    default:
      return params;
  }
}
