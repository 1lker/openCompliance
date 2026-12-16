import type { components } from "../generated/schema";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isRecord } from "../shared/decoders";

type Market = components["schemas"]["Market"];

/** What a company's website suggests for its workspace. Nothing here is saved until the administrator keeps it. */
export type WebsiteSuggestions = {
  name: string | null;
  description: string | null;
  markets: Market[];
  logo: File | null;
};

export type WebsiteRead = { suggestions: WebsiteSuggestions } | { problem: "refused" | "unreachable" };

const MARKETS: readonly Market[] = ["eu", "uk", "us", "tr"];
const LOGO_TYPES: Record<string, string> = { "image/png": "png", "image/jpeg": "jpg", "image/webp": "webp" };

/** A typed address as the server takes it: `example.com` becomes `https://example.com`. */
export function websiteAddress(value: string): string {
  const trimmed = value.trim();
  if (!trimmed) return "";
  return /^https?:\/\//i.test(trimmed) ? trimmed.replace(/^http:/i, "https:") : `https://${trimmed}`;
}

/** The website without its scheme, as the flow shows it. */
export function websiteHost(website: string): string {
  return website.replace(/^https:\/\//i, "").replace(/\/$/, "");
}

function logoFile(value: unknown): File | null {
  if (!isRecord(value) || typeof value.mediaType !== "string" || typeof value.data !== "string") return null;
  const extension = LOGO_TYPES[value.mediaType];
  if (!extension) return null;
  try {
    const bytes = Uint8Array.from(atob(value.data), (character) => character.charCodeAt(0));
    return new File([bytes], `logo.${extension}`, { type: value.mediaType });
  } catch {
    return null;
  }
}

/** Asks the server to read the website's home page once. A website that cannot be read is a result, not a failure. */
export async function readWebsiteProfile(website: string, signal: AbortSignal): Promise<WebsiteRead> {
  const response = await fetch("/api/workspace/website-profile", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ website }),
    cache: "no-store",
    signal,
  });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload, response.headers.get("x-request-id") ?? undefined);
  }
  if (!isRecord(payload)) throw new Error("Invalid website profile");
  const profile = payload.profile;
  if (!isRecord(profile)) return { problem: payload.problem === "refused" ? "refused" : "unreachable" };
  return {
    suggestions: {
      name: typeof profile.name === "string" && profile.name.trim() ? profile.name.trim() : null,
      description: typeof profile.description === "string" && profile.description.trim() ? profile.description.trim() : null,
      markets: Array.isArray(profile.markets) ? MARKETS.filter((market) => (profile.markets as unknown[]).includes(market)) : [],
      logo: logoFile(profile.logo),
    },
  };
}
