import { evidenceText } from "./messages";
import type { WorkspaceAccess } from "../api";
import {
  decodeRedactionListResponse,
  decodeRedactionResponse,
  type RedactionResponse,
} from "../evidence-retention/redactionCodec";
import type { components } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { EXPORT_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";

export type CheckRedactionListResponse = components["schemas"]["CheckRedactionListResponse"];

export const CHECK_REDACTION_PRESET_FIELDS = [
  { value: "observations.detail", get label() { return evidenceText("evidence.observationDetails"); } },
  { value: "observations.source", get label() { return evidenceText("evidence.observationSources"); } },
  { value: "observations.label", get label() { return evidenceText("evidence.observationLabels"); } },
  { value: "repository", get label() { return evidenceText("evidence.repositoryOrSubject"); } },
  { value: "description", get label() { return evidenceText("evidence.description"); } },
  { value: "title", get label() { return evidenceText("evidence.title"); } },
] as const;

export function redactedFieldLabel(path: string): string {
  return CHECK_REDACTION_PRESET_FIELDS.find((field) => field.value === path)?.label ?? path;
}

export function formatRedactedFieldList(paths: readonly string[]): string {
  return paths.map(redactedFieldLabel).join(", ");
}

export const checkRedactionKeys = {
  all: (access: WorkspaceAccess) =>
    ["check-redactions", ...sessionScopeKey(access)] as const,
  revision: (access: WorkspaceAccess, checkId: string, digest: string) =>
    ["check-redactions", ...sessionScopeKey(access), checkId, digest] as const,
  content: (access: WorkspaceAccess, checkId: string, digest: string, redactionId: string) =>
    ["check-redaction-content", ...sessionScopeKey(access), checkId, digest, redactionId] as const,
};

export function checkRedactionDownloadUrl(checkId: string, digest: string, redactionId: string): string {
  return `/api/checks/${encodeURIComponent(checkId)}/revisions/${encodeURIComponent(digest)}/redactions/${encodeURIComponent(redactionId)}/download`;
}

function fileNameFromDisposition(header: string | null, fallback: string): string {
  if (!header) return fallback;
  const match = /filename="([^"]+)"/i.exec(header);
  return match?.[1]?.trim() || fallback;
}

export type CheckRedactionContent = {
  text: string;
  parsed: Record<string, unknown> | null;
  fileName: string;
};

export async function readCheckRedactionContent(
  checkId: string,
  digest: string,
  redactionId: string,
  signal: AbortSignal,
): Promise<CheckRedactionContent> {
  const response = await fetch(checkRedactionDownloadUrl(checkId, digest, redactionId), {
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
    signal: withRequestTimeout(signal, EXPORT_TIMEOUT_MS),
  });
  if (!response.ok) throw await readApiError(response);
  const text = await response.text();
  let parsed: Record<string, unknown> | null = null;
  try {
    const raw: unknown = JSON.parse(text);
    if (isRecord(raw)) parsed = raw;
  } catch {
    parsed = null;
  }
  const fileName = fileNameFromDisposition(
    response.headers.get("content-disposition"),
    `check-redacted-${redactionId}.json`,
  );
  return { text, parsed, fileName };
}

export async function downloadCheckRedactionFile(
  checkId: string,
  digest: string,
  redactionId: string,
  signal: AbortSignal,
): Promise<void> {
  const response = await fetch(checkRedactionDownloadUrl(checkId, digest, redactionId), {
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
    signal: withRequestTimeout(signal, EXPORT_TIMEOUT_MS),
  });
  if (!response.ok) throw await readApiError(response);
  const blob = await response.blob();
  const fileName = fileNameFromDisposition(
    response.headers.get("content-disposition"),
    `check-redacted-${redactionId}.json`,
  );
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = fileName;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
}

export async function readCheckRevisionRedactions(
  access: WorkspaceAccess,
  checkId: string,
  digest: string,
  signal: AbortSignal,
  before?: string | null,
): Promise<CheckRedactionListResponse> {
  const params = new URLSearchParams();
  if (before) params.set("before", before);
  const query = params.size > 0 ? `?${params}` : "";
  const response = await fetch(
    `/api/checks/${encodeURIComponent(checkId)}/revisions/${encodeURIComponent(digest)}/redactions${query}`,
    { cache: "no-store", signal: withRequestTimeout(signal) },
  );
  if (!response.ok) throw await readApiError(response);
  const payload: unknown = await response.json();
  return decodeRedactionListResponse(
    payload,
    access,
    "Invalid check redactions response",
  );
}

export async function createCheckRevisionRedaction(
  access: WorkspaceAccess,
  checkId: string,
  digest: string,
  input: { redactedFields: string[]; reason: string },
  requestId: string,
  signal: AbortSignal,
): Promise<RedactionResponse> {
  const response = await fetch(
    `/api/checks/${encodeURIComponent(checkId)}/revisions/${encodeURIComponent(digest)}/redactions`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        requestId,
        redactedFields: input.redactedFields,
        reason: input.reason,
      }),
      cache: "no-store",
      signal: withRequestTimeout(signal),
    },
  );
  if (!response.ok) throw await readApiError(response);
  const payload: unknown = await response.json();
  return decodeRedactionResponse(payload, access, "Invalid check redaction response");
}
