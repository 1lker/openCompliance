import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isRecord, isTimestamp } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";

/** The workspace's website and logo, as every member reads them. */
export type WorkspaceBrand = {
  website: string | null;
  logo: { mediaType: string; updatedAt: string } | null;
};

/** The logo types the server keeps; it decides from the file's leading bytes, so this only guides the picker. */
export const LOGO_ACCEPT = ".png,.jpg,.jpeg,.webp,image/png,image/jpeg,image/webp";
/** The largest logo the server keeps, in bytes (256 KiB). */
export const LOGO_MAX_BYTES = 256 * 1024;
export const LOGO_LIMIT_TEXT = "PNG, JPEG or WebP, up to 256 KB.";

function decodeBrand(value: unknown): WorkspaceBrand {
  if (!isRecord(value)) throw new Error("Invalid workspace brand");
  const { website, logo } = value;
  if (website !== null && typeof website !== "string") throw new Error("Invalid workspace website");
  if (logo !== null && !(isRecord(logo) && typeof logo.mediaType === "string" && isTimestamp(logo.updatedAt))) {
    throw new Error("Invalid workspace logo");
  }
  return {
    website,
    logo: logo === null ? null : { mediaType: logo.mediaType as string, updatedAt: logo.updatedAt as string },
  };
}

async function send(path: string, init: RequestInit): Promise<unknown> {
  const response = await fetch(path, { ...init, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload, response.headers.get("x-request-id") ?? undefined);
  }
  return payload;
}

function savedBrand(payload: unknown, access: WorkspaceAccess): WorkspaceBrand {
  if (!isRecord(payload) || !isRecord(payload.access) || payload.access.workspaceId !== access.workspaceId) {
    throw new Error("The workspace changed while the brand was saved");
  }
  return decodeBrand(payload.brand);
}

export async function readWorkspaceBrand(signal: AbortSignal): Promise<WorkspaceBrand> {
  return decodeBrand(await send("/api/workspace/brand", { signal }));
}

/** Saves the website, or removes it when `website` is empty. */
export async function saveWorkspaceWebsite(access: WorkspaceAccess, website: string, signal: AbortSignal) {
  const trimmed = website.trim();
  return savedBrand(await send("/api/workspace/website", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ website: trimmed || null }),
    signal,
  }), access);
}

export async function uploadWorkspaceLogo(access: WorkspaceAccess, file: File, signal: AbortSignal) {
  return savedBrand(await send("/api/workspace/logo", {
    method: "PUT",
    headers: { "Content-Type": "application/octet-stream" },
    body: file,
    signal,
  }), access);
}

export async function removeWorkspaceLogo(access: WorkspaceAccess, signal: AbortSignal) {
  return savedBrand(await send("/api/workspace/logo", { method: "DELETE", signal }), access);
}

/** Why a website cannot be saved, or null when it can (an empty value removes it). */
export function websiteProblem(website: string): string | null {
  const trimmed = website.trim();
  if (!trimmed) return null;
  if (!/^https:\/\/[^\s/?#@\\]+/i.test(trimmed) || /\s/.test(trimmed)) {
    return "Enter an address that starts with https://, such as https://example.com.";
  }
  return null;
}

/** The logo's address; the upload time makes a replaced logo load again instead of from the cache. */
export function logoSource(brand: WorkspaceBrand): string | undefined {
  return brand.logo ? `/api/workspace/logo?v=${encodeURIComponent(brand.logo.updatedAt)}` : undefined;
}

export const workspaceBrandKeys = {
  read: (access: WorkspaceAccess) => ["workspace-brand", ...sessionScopeKey(access)] as const,
};

export function workspaceBrandQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: workspaceBrandKeys.read(access),
    queryFn: ({ signal }) => readWorkspaceBrand(withRequestTimeout(signal)),
  });
}
