/// Protocol surface available to a tab-scoped `UserBrowser` transport.
#[derive(Debug, Clone, Copy)]
pub struct CdpMethodPolicy;

impl CdpMethodPolicy {
    pub const METHODS: &[&str] = &[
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
        "Emulation.clearDeviceMetricsOverride",
    ];

    pub const DENIED_METHODS: &[&str] = &[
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
        "Security.*",
    ];

    pub const EVENTS: &[&str] = &[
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
        "Network.loadingFailed",
    ];

    pub const HANDOFF_SCREENCAST_METHODS: &[&str] = &["Page.startScreencast", "Page.stopScreencast", "Page.screencastFrameAck"];
    pub const HANDOFF_SCREENCAST_EVENTS: &[&str] = &["Page.screencastFrame"];

    /// Tab-scoped commands that the handoff relay can validate further by argument and document.
    pub const HANDOFF_METHODS: &[&str] = &[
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
        "Input.dispatchMouseEvent",
    ];

    #[must_use]
    pub fn is_allowed_method(method: &str) -> bool {
        Self::METHODS.contains(&method)
    }

    #[must_use]
    pub fn is_allowed_event(event: &str) -> bool {
        Self::EVENTS.contains(&event)
    }
}

#[cfg(test)]
mod tests {
    use super::CdpMethodPolicy as Policy;

    #[test]
    fn allowlist_is_exact_and_disjoint_from_forbidden_domains() {
        for (index, entry) in Policy::METHODS.iter().enumerate() {
            assert!(Policy::is_allowed_method(entry));
            assert!(!Policy::METHODS[..index].contains(entry));
            for denied in Policy::DENIED_METHODS {
                if let Some(prefix) = denied.strip_suffix('*') {
                    assert!(!entry.starts_with(prefix));
                } else {
                    assert_ne!(entry, denied);
                }
            }
        }
        for denied in Policy::DENIED_METHODS {
            assert!(!Policy::is_allowed_method(denied));
            if let Some(prefix) = denied.strip_suffix('*') {
                assert!(!Policy::is_allowed_method(&format!("{prefix}enable")));
            }
        }
        assert!(!Policy::is_allowed_method("page.enable"));
        assert!(!Policy::is_allowed_method("Network.setCookies"));
        for (index, event) in Policy::EVENTS.iter().enumerate() {
            assert!(Policy::is_allowed_event(event));
            assert!(!Policy::EVENTS[..index].contains(event));
        }
        assert!(
            Policy::HANDOFF_SCREENCAST_METHODS
                .iter()
                .all(|method| !Policy::is_allowed_method(method)
                    && !Policy::DENIED_METHODS.iter().any(|denied| denied
                        .strip_suffix('*')
                        .map_or(*denied == *method, |prefix| method.starts_with(prefix))))
        );
        assert!(
            Policy::HANDOFF_SCREENCAST_EVENTS
                .iter()
                .all(|event| !Policy::is_allowed_event(event))
        );
        assert!(!Policy::is_allowed_event("Network.requestWillBeSentExtraInfo"));
        assert!(!Policy::is_allowed_event("Network.responseReceivedExtraInfo"));
    }
}
