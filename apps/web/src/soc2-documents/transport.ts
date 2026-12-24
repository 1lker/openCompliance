import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import { parseContentDispositionFilename } from "../policies/transport";
import { ApiError, apiErrorCode, errorCodeFromPayload, readErrorPayload } from "../shared/apiError";
import {
  isNonBlankString, isNonNegativeSafeInteger, isOneOf, isPositiveSafeInteger, isRecord, isStringArray, isTimestamp,
} from "../shared/decoders";

type Schemas = components["schemas"];
export type Soc2DocumentKind = Schemas["Soc2DocumentKind"];
export type Soc2ReportType = Schemas["Soc2ReportType"];
export type Soc2Details = Schemas["Soc2DocumentDetails"];
export type Soc2MissingDetail = Schemas["Soc2MissingDetail"];
export type Soc2Summary = Schemas["Soc2DocumentSummary"];
export type Soc2Section = Schemas["Soc2DocumentSection"];
export type Soc2Document = Schemas["Soc2DocumentDetail"];
export type Soc2Format = Schemas["Soc2DocumentFormat"];
export type NewSoc2Document = Pick<Schemas["CreateSoc2Document"], "kind" | "reportType" | "engagementId" | "details">;
export type Soc2Revision = Pick<Schemas["ReviseSoc2Document"], "expectedRevision" | "title" | "details" | "sections">;
export type Soc2Page = { items: Soc2Summary[]; nextBefore: string | null };

const documentsPath = "/api/soc2-documents";
export const KINDS = ["system_description", "management_assertion", "bridge_letter"] as const satisfies readonly Soc2DocumentKind[];
const REPORT_TYPES = ["type1", "type2"] as const satisfies readonly Soc2ReportType[];
const STATES = ["draft", "approved", "signed"] as const satisfies readonly Soc2Summary["state"][];
export const DATE_DETAILS = ["asOf", "periodFrom", "periodThrough", "reportDate", "bridgeThrough"] as const satisfies readonly (keyof Soc2Details)[];
export const TEXT_DETAILS = ["companyName", "auditorFirm", "signatoryName", "signatoryTitle"] as const satisfies readonly (keyof Soc2Details)[];
const MISSING_DETAILS = [
  "companyName", "auditorFirm", "asOf", "periodFrom", "periodThrough", "reportDate", "bridgeThrough", "signatoryName",
  "signatoryTitle",
] as const satisfies readonly Soc2MissingDetail[];

function isId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value);
}

function isPerson(value: unknown) {
  return isRecord(value) && typeof value.id === "string" && isPersonOf(value, value.id);
}

function isDetails(value: unknown): value is Soc2Details {
  return isRecord(value)
    && DATE_DETAILS.every((key) => value[key] === null || isControlDate(value[key]))
    && TEXT_DETAILS.every((key) => value[key] === null || isNonBlankString(value[key]));
}

function isApproval(value: unknown) {
  return value === null || (isRecord(value) && isPerson(value.approvedBy) && isTimestamp(value.approvedAt)
    && typeof value.singleOperator === "boolean");
}

function isSummary(value: unknown): value is Soc2Summary {
  return isRecord(value) && isId(value.id) && isOneOf(KINDS, value.kind) && isOneOf(REPORT_TYPES, value.reportType)
    && isNonBlankString(value.title) && isOneOf(STATES, value.state) && isDetails(value.details)
    && (value.engagement === null
      || (isRecord(value.engagement) && isNonBlankString(value.engagement.id) && isNonBlankString(value.engagement.title)))
    && isPositiveSafeInteger(value.revision) && isNonNegativeSafeInteger(value.gapCount)
    && isPerson(value.revisedBy) && isTimestamp(value.revisedAt) && isApproval(value.approval)
    && (value.state === "draft") === (value.approval === null);
}

function isSection(value: unknown): value is Soc2Section {
  return isRecord(value) && isNonBlankString(value.key) && isNonBlankString(value.heading) && typeof value.body === "string"
    && isStringArray(value.gaps) && typeof value.recordsChanged === "boolean" && (value.recorded === null || typeof value.recorded === "string");
}

function isSignedCopy(value: unknown) {
  return isRecord(value) && isId(value.id) && isPositiveSafeInteger(value.revision) && isNonBlankString(value.documentId)
    && isPositiveSafeInteger(value.documentVersion)
    && (value.title === undefined || isNonBlankString(value.title)) && (value.fileName === undefined || isNonBlankString(value.fileName))
    && isPerson(value.addedBy) && isTimestamp(value.addedAt);
}

function isRevision(value: unknown) {
  return isRecord(value) && isPositiveSafeInteger(value.revision) && isPerson(value.revisedBy)
    && isTimestamp(value.revisedAt) && isApproval(value.approval);
}

function decodeDocument({ document }: Record<string, unknown>): Soc2Document {
  if (!isRecord(document) || !isSummary(document)) throw new Error("Invalid SOC 2 document");
  const detail: Record<string, unknown> = document;
  const { currentRevision, sections, missingDetails, approvableFrom, editedByYou, signedCopies, revisions } = detail;
  if (!isPositiveSafeInteger(currentRevision) || !Array.isArray(sections) || !sections.every(isSection)
    || !Array.isArray(missingDetails) || !missingDetails.every((item) => isOneOf(MISSING_DETAILS, item))
    || (approvableFrom !== null && !isControlDate(approvableFrom))
    || typeof editedByYou !== "boolean" || !Array.isArray(signedCopies) || !signedCopies.every(isSignedCopy)
    || !Array.isArray(revisions) || !revisions.every(isRevision)) {
    throw new Error("Invalid SOC 2 document");
  }
  return document as Soc2Document;
}

function send(access: WorkspaceAccess, method: "POST" | "PUT", input: object, signal: AbortSignal): RequestInit {
  return {
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...input }),
    signal,
  };
}

function pathOf(id: string, action = ""): string {
  return `${documentsPath}/${encodeURIComponent(id)}${action}`;
}

export async function listSoc2Documents(access: WorkspaceAccess, before: string | null, signal: AbortSignal): Promise<Soc2Page> {
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const { documents, nextBefore } = await requestControlPayload(`${documentsPath}${query}`, access, { signal });
  if (!Array.isArray(documents) || !documents.every(isSummary) || (nextBefore !== null && !isId(nextBefore))) {
    throw new Error("Invalid SOC 2 document page");
  }
  return { items: documents, nextBefore };
}

/** The newest revision, or the one asked for. */
export async function readSoc2Document(access: WorkspaceAccess, id: string, revision: number | null,
  signal: AbortSignal): Promise<Soc2Document> {
  const query = revision ? `?${new URLSearchParams({ revision: String(revision) })}` : "";
  return decodeDocument(await requestControlPayload(`${pathOf(id)}${query}`, access, { signal }));
}

export async function createSoc2Document(access: WorkspaceAccess, input: NewSoc2Document, requestId: string,
  signal: AbortSignal): Promise<Soc2Document> {
  return decodeDocument(await requestControlPayload(documentsPath, access, send(access, "POST", { ...input, requestId }, signal)));
}

export async function reviseSoc2Document(access: WorkspaceAccess, id: string, input: Soc2Revision, requestId: string,
  signal: AbortSignal): Promise<Soc2Document> {
  return decodeDocument(await requestControlPayload(pathOf(id), access, send(access, "PUT", { ...input, requestId }, signal)));
}

/** The member wrote part of the text and did not say so. Not an `ApiError`: its 403 is no refusal of the member's session. */
export class OwnRevisionError extends Error {}

export async function approveSoc2Document(access: WorkspaceAccess, id: string,
  input: { expectedRevision: number; singleOperator: boolean }, signal: AbortSignal): Promise<Soc2Document> {
  try {
    return decodeDocument(await requestControlPayload(pathOf(id, "/approval"), access, send(access, "POST", input, signal)));
  } catch (failure) {
    if (apiErrorCode(failure) === "independent_approver_required") throw new OwnRevisionError();
    throw failure;
  }
}

export async function addSoc2SignedCopy(access: WorkspaceAccess, id: string,
  input: { revision: number; documentId: string; documentVersion: number }, signal: AbortSignal): Promise<Soc2Document> {
  return decodeDocument(await requestControlPayload(pathOf(id, "/signed-copies"), access, send(access, "POST", input, signal)));
}

/** Takes a wrongly chosen file off the document. The file itself stays in Evidence documents. */
export async function withdrawSoc2SignedCopy(access: WorkspaceAccess, id: string, copyId: string,
  signal: AbortSignal): Promise<Soc2Document> {
  return decodeDocument(await requestControlPayload(pathOf(id, `/signed-copies/${encodeURIComponent(copyId)}/withdraw`), access,
    send(access, "POST", {}, signal)));
}

export async function exportSoc2Document(access: WorkspaceAccess, id: string, revision: number, format: Soc2Format,
  signal: AbortSignal, allowMissingCharacters = false): Promise<{ blob: Blob; filename: string }> {
  if (access.role !== "operator") throw new ControlScopeError();
  const response = await fetch(pathOf(id, "/exports"), { ...send(access, "POST", { revision, format, allowMissingCharacters }, signal), cache: "no-store" });
  if (!response.ok) {
    const payload = await readErrorPayload(response);
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  }
  const blob = await response.blob();
  return {
    blob,
    filename: parseContentDispositionFilename(response.headers.get("Content-Disposition"), `soc2-document-${id}.${format}`),
  };
}
