import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isRecord, isTimestamp } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { STALE_TIME } from "../shared/queryTiming";

/** The workspace's website and logo, as every member reads them. */
export type WorkspaceBrand = {
  productName?: string;
  brandAccent?: string;
  website: string | null;
  logo: { mediaType: string; updatedAt: string } | null;
  /** The areas this workspace does not use: they leave the navigation, and their pages and records stay. */
  hiddenAreas: readonly string[];
};

/** The logo types the server keeps; it decides from the file's leading bytes, so this only guides the picker. */
export const LOGO_ACCEPT = ".png,.jpg,.jpeg,.webp,image/png,image/jpeg,image/webp";
/** The largest logo the server keeps, in bytes (256 KiB). */
export const LOGO_MAX_BYTES = 256 * 1024;

function decodeBrand(value: unknown): WorkspaceBrand {
  if (!isRecord(value)) throw new Error("Invalid workspace brand");
  const { website, logo, productName, brandAccent, hiddenAreas } = value;
  if (hiddenAreas !== undefined && !(Array.isArray(hiddenAreas) && hiddenAreas.every((area) => typeof area === "string"))) {
    throw new Error("Invalid workspace areas");
  }
  if ((productName !== undefined && typeof productName !== "string")
    || (brandAccent !== undefined && typeof brandAccent !== "string")) throw new Error("Invalid workspace branding");
  if (website !== null && typeof website !== "string") throw new Error("Invalid workspace website");
  if (logo !== null && !(isRecord(logo) && typeof logo.mediaType === "string" && isTimestamp(logo.updatedAt))) {
    throw new Error("Invalid workspace logo");
  }
  return {
    website,
    hiddenAreas: (hiddenAreas as string[] | undefined) ?? [],
    ...(productName && { productName }),
    ...(brandAccent && { brandAccent }),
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

export async function saveWorkspaceBrand(access: WorkspaceAccess, productName: string, brandAccent: string) {
  return savedBrand(await send("/api/workspace/brand", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ productName: productName.trim(), brandAccent }),
    signal: withRequestTimeout(),
  }), access);
}

/**
 * Saves the areas the workspace leaves out of its navigation; an empty list shows every area. Refused with
 * `revision_changed` when `expectedHidden` is no longer what is saved.
 */
export async function saveWorkspaceAreas(access: WorkspaceAccess, hidden: readonly string[], expectedHidden: readonly string[]) {
  return savedBrand(await send("/api/workspace/areas", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ hidden, expectedHidden }),
    signal: withRequestTimeout(),
  }), access);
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
    return "settings.invalidSite";
  }
  return null;
}

/** The logo's address; the upload time makes a replaced logo load again instead of from the cache. */
export function logoSource(brand: WorkspaceBrand): string | undefined {
  return brand.logo ? `/api/workspace/logo?v=${encodeURIComponent(brand.logo.updatedAt)}` : undefined;
}

/** The browser tab icon the server makes from the logo; the upload time makes a replaced logo's icon load again. */
export function tabIconSource(brand: WorkspaceBrand): string | undefined {
  return brand.logo ? `/api/workspace/favicon?v=${encodeURIComponent(brand.logo.updatedAt)}` : undefined;
}

export const workspaceBrandKeys = {
  read: (access: WorkspaceAccess) => ["workspace-brand", ...sessionScopeKey(access)] as const,
  logoData: (access: WorkspaceAccess, updatedAt: string | undefined) =>
    ["workspace-brand", ...sessionScopeKey(access), "logo-data", updatedAt ?? null] as const,
};

const LOGO_MEDIA_TYPES = ["image/png", "image/jpeg", "image/webp"];

/**
 * The logo as a `data:` address, for a page that leaves the app (a print page or a downloaded file) and so cannot
 * load it from the server. Null when the workspace has no logo or the answer is not one of the image types the
 * server keeps.
 */
export async function readWorkspaceLogoData(signal: AbortSignal): Promise<string | null> {
  const response = await fetch("/api/workspace/logo", { cache: "no-store", signal });
  if (response.status === 404) return null;
  if (!response.ok) throw new ApiError(response.status);
  const mediaType = response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() ?? "";
  if (!LOGO_MEDIA_TYPES.includes(mediaType)) return null;
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes.byteLength === 0 || bytes.byteLength > LOGO_MAX_BYTES) return null;
  let binary = "";
  for (let index = 0; index < bytes.length; index += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000));
  }
  return `data:${mediaType};base64,${btoa(binary)}`;
}

export function workspaceBrandQuery(access: WorkspaceAccess | undefined) {
  return queryOptions({
    queryKey: access ? workspaceBrandKeys.read(access) : ["workspace-brand", "signed-out"] as const,
    enabled: Boolean(access && access.workspaceId !== "demo"),
    staleTime: STALE_TIME.sameScreen,
    queryFn: ({ signal }) => readWorkspaceBrand(withRequestTimeout(signal)),
  });
}

/** The logo for a page that leaves the app; it is read only while the workspace has a logo. */
export function workspaceLogoDataQuery(access: WorkspaceAccess, brand: WorkspaceBrand | undefined) {
  return queryOptions({
    queryKey: workspaceBrandKeys.logoData(access, brand?.logo?.updatedAt),
    queryFn: ({ signal }) => readWorkspaceLogoData(withRequestTimeout(signal)),
    enabled: Boolean(brand?.logo),
    staleTime: STALE_TIME.never,
  });
}
