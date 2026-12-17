import { canonicalOrLegacyViewForPath, viewPaths } from "./paths";
import type { WorkspaceAccess } from "../api";

export function embeddedParent(access: WorkspaceAccess | undefined, search: string) {
  if (typeof window === "undefined" || window.parent === window) return undefined;
  const values = new URLSearchParams(search).getAll("embed");
  return values.length === 1 && values[0] === "1" ? access?.embeddedOrigin : undefined;
}

/** Keep internal navigation in the current frame. Never forward search fields or fragments to the parent. */
export function embeddedHref(href: string): string | undefined {
  const url = new URL(href, window.location.origin);
  if (url.origin !== window.location.origin) return undefined;
  const view = canonicalOrLegacyViewForPath(url.pathname);
  if (!view || viewPaths[view].startsWith("/settings") || url.searchParams.has("signIn")
    || url.searchParams.has("setup") || url.searchParams.has("view")) return undefined;
  url.searchParams.set("embed", "1");
  return url.pathname + url.search + url.hash;
}
