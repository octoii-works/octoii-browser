import { BridgeFailure } from "./protocol.js";

export const GRANTS_KEY = "allowed_origins";

export function httpUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new BridgeFailure({ code: "invalid_url" });
  }
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.port === "0") {
    throw new BridgeFailure({ code: "policy_denied", detail: "An HTTP(S) URL without embedded credentials is required" });
  }
  return url;
}

export function siteOrigin(raw: string): string {
  const url = httpUrl(raw);
  if (url.pathname !== "/" || url.search || url.hash) {
    throw new BridgeFailure({ code: "invalid_url", detail: "Enter an origin such as https://example.com" });
  }
  return url.origin;
}

export function permissionPattern(raw: string): string {
  const url = httpUrl(raw);
  return `${url.protocol}//${url.hostname}/*`;
}

export async function storedOrigins(): Promise<string[]> {
  const result: unknown = (await chrome.storage.local.get(GRANTS_KEY))[GRANTS_KEY];
  if (!Array.isArray(result)) return [];
  return result.filter((item): item is string => {
    if (typeof item !== "string") return false;
    try {
      return siteOrigin(item) === item;
    } catch {
      return false;
    }
  });
}

export async function grantedOrigins(): Promise<string[]> {
  const origins = await storedOrigins();
  const grants = await Promise.all(origins.map(async (origin) =>
    await chrome.permissions.contains({ origins: [permissionPattern(origin)] }) ? origin : null,
  ));
  return grants.filter((origin): origin is string => origin !== null);
}
