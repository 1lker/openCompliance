import { isRecord, type WorkspaceAccess } from "../api";
import { fetchJson, parseErrorResponse } from "../audit-engagements/transport";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";

export type HandoffExport = components["schemas"]["HandoffExport"];
export type HandoffExports = Pick<components["schemas"]["HandoffExports"], "signingConfigured" | "signingFingerprint" | "exports" | "nextAfter">;
export type SigningKey = components["schemas"]["SigningKey"];
export type SigningKeys = Pick<components["schemas"]["SigningKeys"], "configured" | "keys" | "nextAfter">;
export type EngagementStateAtExport = "completed" | "revoked" | "open";

export const SIGNING_KEYS_PATH = "/api/handoff-signing-keys";
export const PACKAGE_FILE_NAME = "open-compliance-audit-handoff.zip";
/** Longest an export may take, from the request to the last byte of the package. */
export const PACKAGE_DOWNLOAD_TIMEOUT_MS = 15_000;

const states: readonly string[] = ["completed", "revoked", "open"];

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isExport(value: unknown): value is HandoffExport {
  return isRecord(value) && typeof value.id === "string" && isTime(value.exportedAt)
    && isRecord(value.exportedBy) && isPersonOf(value.exportedBy, typeof value.exportedBy.id === "string" ? value.exportedBy.id : null)
    && typeof value.packageDigest === "string" && Number.isSafeInteger(value.packageSize) && typeof value.keyFingerprint === "string"
    && typeof value.engagementState === "string" && states.includes(value.engagementState);
}

function isKey(value: unknown): value is SigningKey {
  return isRecord(value) && typeof value.id === "string" && typeof value.publicKey === "string" && typeof value.fingerprint === "string"
    && isTime(value.activatedAt) && (value.retiredAt === null || isTime(value.retiredAt))
    && (value.createdBy === null
      ? typeof value.createdForExportId === "string"
      : isRecord(value.createdBy) && isPersonOf(value.createdBy, typeof value.createdBy.id === "string" ? value.createdBy.id : null)
        && value.createdForExportId === null);
}

const exportsPath = (engagementId: string) => `/api/audit-engagements/${encodeURIComponent(engagementId)}/exports`;

/** One page of the packages exported for an engagement, newest first, and the key that signs the next one; `after` is the previous page's `nextAfter`. */
export async function loadHandoffExports(engagementId: string, signal: AbortSignal, after?: string): Promise<HandoffExports> {
  const path = after ? `${exportsPath(engagementId)}?${new URLSearchParams({ after })}` : exportsPath(engagementId);
  const payload = await fetchJson(path, { method: "GET", signal });
  if (!isRecord(payload) || typeof payload.signingConfigured !== "boolean"
    || (payload.signingFingerprint !== null && typeof payload.signingFingerprint !== "string")
    || !Array.isArray(payload.exports) || !payload.exports.every(isExport)
    || (payload.nextAfter !== null && typeof payload.nextAfter !== "string")) {
    throw new Error("Invalid export history");
  }
  return {
    signingConfigured: payload.signingConfigured,
    signingFingerprint: payload.signingFingerprint,
    exports: payload.exports,
    nextAfter: payload.nextAfter,
  };
}

/** Exports a new signed package; the server records it before the download starts. */
export async function exportHandoffPackage(
  engagementId: string,
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<Blob> {
  const response = await fetch(`/api/audit-engagements/${encodeURIComponent(engagementId)}/export`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId }),
    cache: "no-store",
    signal,
  });
  if (!response.ok) throw await parseErrorResponse(response);
  return response.blob();
}

function decodeKeys(payload: Record<string, unknown>): SigningKeys {
  if (typeof payload.configured !== "boolean" || !Array.isArray(payload.keys) || !payload.keys.every(isKey)
    || (payload.nextAfter !== null && typeof payload.nextAfter !== "string")) {
    throw new Error("Invalid signing keys");
  }
  return { configured: payload.configured, keys: payload.keys, nextAfter: payload.nextAfter };
}

/** One page of keys, newest first; `after` is the previous page's `nextAfter`. */
export async function loadSigningKeys(access: WorkspaceAccess, signal: AbortSignal, after?: string): Promise<SigningKeys> {
  const path = after ? `${SIGNING_KEYS_PATH}?${new URLSearchParams({ after })}` : SIGNING_KEYS_PATH;
  return decodeKeys(await requestControlPayload(path, access, { signal }));
}

export async function rotateSigningKey(access: WorkspaceAccess, requestId: string): Promise<SigningKeys> {
  return decodeKeys(await requestControlPayload(`${SIGNING_KEYS_PATH}/rotate`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId }),
  }));
}
