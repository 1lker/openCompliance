import type { WorkspaceAccess } from "../api";
import { parseErrorResponse } from "../audit-engagements/http";
import { requestControlPayload } from "../controls/transport";
import type { PackKey } from "../framework-packs/transport";
import type { components } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { isNonNegativeSafeInteger, isRecord } from "../shared/decoders";
import { parseFilename } from "../shared/download";
import { withRequestTimeout } from "../shared/timeouts";
import { ARCHIVE_DOWNLOAD_TIMEOUT_MS, ARCHIVE_SUMMARY_TIMEOUT_MS } from "./constants";

/** What a ZIP of evidence is about, with the name the reader knows it by. */
export type ArchiveSubject = { name: string } & (
  | { kind: "framework"; pack: PackKey }
  | { kind: "control"; id: string }
);

/** Both days of a period, or neither for the evidence in use now. */
export type ArchivePeriod = { from: string; to: string } | null;

const SUMMARY_COUNTS = [
  "controls", "documents", "documentBytes", "checks", "policies", "statements", "records", "tests", "leftOut",
] as const;

export type ArchiveSummary = Pick<components["schemas"]["EvidenceArchiveSummary"], (typeof SUMMARY_COUNTS)[number]>;

const FALLBACK_FILE_NAME = "evidence.zip";

function archivePath(subject: ArchiveSubject): string {
  if (subject.kind === "control") return `/api/controls/${encodeURIComponent(subject.id)}/evidence-archive`;
  const { origin, framework, edition } = subject.pack;
  return `/api/framework-packs/${origin}/${encodeURIComponent(framework)}/${encodeURIComponent(edition)}/evidence-archive`;
}

export const archiveKeys = {
  summary: (access: WorkspaceAccess, subject: ArchiveSubject, period: ArchivePeriod) =>
    ["evidence-archive", ...sessionScopeKey(access), archivePath(subject), period] as const,
};

function isSummary(value: unknown): value is ArchiveSummary {
  return isRecord(value) && SUMMARY_COUNTS.every((count) => isNonNegativeSafeInteger(value[count]));
}

export async function readArchiveSummary(
  access: WorkspaceAccess, subject: ArchiveSubject, period: ArchivePeriod, signal: AbortSignal,
): Promise<ArchiveSummary> {
  const query = period ? `?${new URLSearchParams(period)}` : "";
  const payload = await requestControlPayload(`${archivePath(subject)}${query}`, access, {
    signal: withRequestTimeout(signal, ARCHIVE_SUMMARY_TIMEOUT_MS),
  });
  if (!isSummary(payload)) throw new Error("Invalid evidence archive summary");
  return payload;
}

/** Downloads the ZIP; the server records it in Activity before the first byte is sent. */
export async function downloadArchive(
  access: WorkspaceAccess, subject: ArchiveSubject, period: ArchivePeriod, signal: AbortSignal,
): Promise<{ blob: Blob; filename: string }> {
  const response = await fetch(archivePath(subject), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...period }),
    cache: "no-store",
    signal: withRequestTimeout(signal, ARCHIVE_DOWNLOAD_TIMEOUT_MS),
  });
  if (!response.ok) throw await parseErrorResponse(response);
  return {
    blob: await response.blob(),
    filename: parseFilename(response.headers.get("Content-Disposition"), FALLBACK_FILE_NAME),
  };
}
