import { translate } from "../i18n/incidents-actions-registers";
import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { isPersonOf } from "../people/personRecord";
import { isProgramRecordId, type ScopePage } from "../program-scope/transport";
import { ApiError, errorCodeFromPayload, readErrorPayload } from "../shared/apiError";
import { isNonNegativeSafeInteger, isOneOf, isPositiveSafeInteger, isRecord, isTimestamp, isValidId, isValidText } from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { LARGE_DOWNLOAD_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import type { PersonRecord } from "../ui/Person";
import { iso27001IsmsKeys } from "./queries";
import type { Kind } from "./registerApi";
import { Iso27001ScopeError, requestScopedJson, type DownloadedExport } from "./transport";

const path = "/api/iso-27001/registers/approvals";
const exportPath = "/api/iso-27001/registers/exports";

export const drifts = ["not_approved", "unchanged", "changed_since_approval"] as const;
export const changeKinds = ["added", "edited", "retired"] as const;
export const changeFields = ["title", "details", "response", "owner", "status", "review_on", "controls"] as const;

export type RegisterApproval = {
  id: string;
  kind: Kind;
  sequence: number;
  recordCount: number;
  contentDigest: string;
  note: string | null;
  approvedBy: PersonRecord;
  /** The approver made the latest edit to a record the approval froze: no independent approver signed it off. */
  singleOperator: boolean;
  approvedAt: string;
};

export type RegisterChange = {
  recordId: string;
  title: string;
  change: typeof changeKinds[number];
  fields: typeof changeFields[number][];
};

export type RegisterApprovalState = {
  state: typeof drifts[number];
  approval: RegisterApproval | null;
  /** The first page of changes since the approval, in record order. */
  changes: RegisterChange[];
  /** Every change since the approval, on every page. */
  changeCount: number;
  nextAfter: string | null;
  recordCount: number;
  /** The member made the latest edit to a record the register holds: their approval is a single-operator one. */
  editedByYou: boolean;
  currentDigest: string;
};

/** A change as a row of a paged list. */
export type ListedChange = RegisterChange & { id: string };

const DIGEST = /^[0-9a-f]{64}$/;

function isDigest(value: unknown): value is string {
  return typeof value === "string" && DIGEST.test(value);
}

function person(value: unknown): value is PersonRecord {
  return isRecord(value) && isValidId(value.id) && isPersonOf(value, value.id);
}

function validApproval(value: unknown, kind: Kind): value is RegisterApproval {
  return isRecord(value) && value.kind === kind && isProgramRecordId(value.id)
    && isPositiveSafeInteger(value.sequence) && isPositiveSafeInteger(value.recordCount)
    && isDigest(value.contentDigest) && (value.note === null || isValidText(value.note, TEXT_MAX))
    && person(value.approvedBy) && typeof value.singleOperator === "boolean"
    && isTimestamp(value.approvedAt);
}

function validChange(value: unknown): value is RegisterChange {
  return isRecord(value) && isProgramRecordId(value.recordId) && isValidText(value.title, TITLE_MAX)
    && isOneOf(changeKinds, value.change) && Array.isArray(value.fields)
    && value.fields.every(field => isOneOf(changeFields, field))
    && (value.change === "edited") === (value.fields.length > 0);
}

export function approvalKey(access: WorkspaceAccess, kind: Kind) {
  return [...iso27001IsmsKeys.all(access), "registers", kind, "approval"] as const;
}

export function changesKey(access: WorkspaceAccess, kind: Kind) {
  return [...approvalKey(access, kind), "changes"] as const;
}

/** The register's approval, with the page of changes after the record `after`. */
async function readApproval(access: WorkspaceAccess, kind: Kind, after: string | null,
  signal: AbortSignal): Promise<RegisterApprovalState> {
  const query = new URLSearchParams({ kind, ...(after ? { after } : {}) });
  const { record } = await requestScopedJson(path + "?" + query.toString(), access, {}, signal);
  const { state, approval, changes, changeCount, nextAfter, recordCount, editedByYou, currentDigest } = record;
  if (record.kind !== kind || !isOneOf(drifts, state) || !isNonNegativeSafeInteger(recordCount)
    || !isDigest(currentDigest) || !Array.isArray(changes) || !changes.every(validChange)
    || !isNonNegativeSafeInteger(changeCount) || changes.length > changeCount
    || (nextAfter !== null && !isProgramRecordId(nextAfter)) || typeof editedByYou !== "boolean"
    || (approval === null) !== (state === "not_approved")
    || (approval !== null && !validApproval(approval, kind))
    || (state === "changed_since_approval") !== (changeCount > 0)) {
    throw new Iso27001ScopeError(translate("invalidRegisterApproval"));
  }
  return {
    state, approval: approval as RegisterApproval | null, changes, changeCount, nextAfter, recordCount, editedByYou,
    currentDigest,
  };
}

export function registerApproval(access: WorkspaceAccess, kind: Kind) {
  return queryOptions({
    queryKey: approvalKey(access, kind),
    queryFn: ({ signal }) => readApproval(access, kind, null, signal),
  });
}

/** One page of the changes since the register's approval, read after the record `after`. */
export async function registerChanges(access: WorkspaceAccess, kind: Kind, after: string | null,
  signal: AbortSignal): Promise<ScopePage<ListedChange>> {
  const { changes, nextAfter } = await readApproval(access, kind, after, signal);
  return { items: changes.map(change => ({ ...change, id: change.recordId })), nextBefore: nextAfter };
}

export async function approveRegister(access: WorkspaceAccess, kind: Kind, expectedDigest: string, note: string,
  singleOperator: boolean, requestId: string, signal: AbortSignal): Promise<RegisterApproval> {
  const { record } = await requestScopedJson(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      workspaceId: access.workspaceId, memberId: access.memberId, requestId, kind, expectedDigest,
      note: note || undefined, ...(singleOperator ? { singleOperator: true } : {}),
    }),
  }, signal);
  const approval = record.approval;
  if (!validApproval(approval, kind) || approval.contentDigest !== expectedDigest
    || approval.singleOperator !== singleOperator) {
    throw new Iso27001ScopeError(translate("invalidRegisterApprovalReceipt"));
  }
  return approval;
}

export type RegisterFormat = "pdf" | "docx";

/** The register as a document: as approved when `approvalId` is given, otherwise as its records are now. */
export async function downloadRegister(access: WorkspaceAccess, kind: Kind, format: RegisterFormat,
  approvalId: string | null, signal: AbortSignal, allowMissingCharacters = false): Promise<DownloadedExport> {
  const response = await fetch(exportPath, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, kind, format, approvalId, allowMissingCharacters }),
    cache: "no-store",
    signal: withRequestTimeout(signal, LARGE_DOWNLOAD_TIMEOUT_MS),
  });
  signal.throwIfAborted();
  if (!response.ok) {
    const payload = await readErrorPayload(response);
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  }
  const blob = await response.blob();
  signal.throwIfAborted();
  const fallback = `isms-register-${kind}.${format}`;
  const match = /filename="?([A-Za-z0-9._-]+)"?/i.exec(response.headers.get("content-disposition") ?? "");
  return { blob, filename: match?.[1] || fallback, digest: response.headers.get("x-content-digest") };
}
