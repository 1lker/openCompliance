import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isNonNegativeSafeInteger, isRecord } from "../shared/decoders";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { registerFormats, type ImportInput } from "./registers";

export type ImportPreview = components["schemas"]["RegisterImportPreview"];
export type ImportRow = components["schemas"]["RegisterImportRow"];
export type ImportIssue = components["schemas"]["ImportIssue"];
export type ImportFileProblem = components["schemas"]["ImportFileProblem"];
type ImportFile = components["schemas"]["RegisterImportFile"];
type ApplyBody = components["schemas"]["ApplyRegisterImport"];

/** A file of 1,000 rows is checked, or written, in one request. */
const IMPORT_TIMEOUT_MS = VERIFICATION_TIMEOUT_MS;

function fileBody({ access, csv, defaultOwnerMemberId, defaultReviewDueOn }: ImportInput): ImportFile {
  return { workspaceId: access.workspaceId, memberId: access.memberId, csv, defaultOwnerMemberId, defaultReviewDueOn };
}

function post(input: ImportInput, step: "preview" | "apply", body: ImportFile | ApplyBody) {
  return requestControlPayload(`${registerFormats[input.register].path}/${step}`, input.access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: withRequestTimeout(undefined, IMPORT_TIMEOUT_MS),
  });
}

function isRow(value: unknown): value is ImportRow {
  return isRecord(value)
    && isNonNegativeSafeInteger(value.line)
    && (value.name === null || typeof value.name === "string")
    && (value.outcome === "new" || value.outcome === "existing" || value.outcome === "problem")
    && Array.isArray(value.problems)
    && Array.isArray(value.notes);
}

/** What importing the file would do. Nothing is saved. */
export async function previewImport(input: ImportInput): Promise<ImportPreview> {
  const payload = await post(input, "preview", fileBody(input));
  if (!isRecord(payload) || typeof payload.digest !== "string" || !Array.isArray(payload.unusedColumns)
    || !Array.isArray(payload.rows) || !payload.rows.every(isRow)) {
    throw new Error("Unreadable import preview");
  }
  return payload as unknown as ImportPreview;
}

/** Adds the new rows of the preview `digest` names, and answers how many. `requestId` makes a retry safe. */
export async function applyImport(input: ImportInput, digest: string, requestId: string): Promise<number> {
  const payload = await post(input, "apply", { file: fileBody(input), requestId, previewDigest: digest });
  if (!isRecord(payload) || !isNonNegativeSafeInteger(payload.created)) throw new Error("Unreadable import result");
  return payload.created;
}
