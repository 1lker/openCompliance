import { decodePublicTrustCenter } from "./transport";
import type { PublicTrustCenter } from "./types";

/** The data block the server writes into the page so the Trust Center renders without a second read. */
const PAYLOAD_ID = "oc-public-trust-center";
/** The meta tag the server writes on the Trust Center site, naming the workspace whose page `/` is. */
const SITE_META = "oc-trust-center-site";

let embedded: { slug: string; data: PublicTrustCenter; readAt: number } | null | undefined;

function readEmbedded() {
  if (embedded !== undefined) return embedded;
  embedded = null;
  const element = typeof document === "undefined" ? null : document.getElementById(PAYLOAD_ID);
  if (!element?.textContent) return embedded;
  try {
    const data = decodePublicTrustCenter(JSON.parse(element.textContent));
    embedded = { slug: data.slug, data, readAt: Date.now() };
  } catch {
    embedded = null;
  }
  return embedded;
}

/** The Trust Center the server wrote into this page, when it is the one for `slug`. */
export function embeddedPublicTrustCenter(slug: string): { data: PublicTrustCenter; readAt: number } | undefined {
  const found = readEmbedded();
  return found && found.slug === slug ? { data: found.data, readAt: found.readAt } : undefined;
}

/** The workspace whose Trust Center this page is, when the page is served on the Trust Center site. */
export function trustCenterSiteSlug(): string | null {
  if (typeof document === "undefined") return null;
  const content = document.querySelector(`meta[name="${SITE_META}"]`)?.getAttribute("content")?.trim();
  return content ? content : null;
}
