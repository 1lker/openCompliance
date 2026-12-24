import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { isCheckId } from "../evidence/exceptionRoute";
import type { components } from "../generated/schema";
import { personOf } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import { sameAccess, sessionScopeKey } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { isNonBlankString, isRecord, isTimestamp } from "../shared/decoders";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import type { PersonRecord } from "../ui/Person";
import type { ExceptionListScope } from "./readinessRoute";
import { ExceptionScopeError, type ExceptionState } from "./transport";

export type ExceptionCounts = components["schemas"]["ExceptionReadinessCounts"];
export type ExceptionCursor = components["schemas"]["ExceptionReadinessCursor"];

/** One exception of the workspace, with the check and the evidence revision it was proposed on. */
export type ExceptionListRow = {
  /** Unique in the list: an exception is recorded on one check. */
  id: string;
  exceptionId: string;
  checkId: string;
  checkTitle: string;
  evidenceRevisionDigest: string;
  owner: PersonRecord;
  /** Whether the owner may still own exceptions (is still an operator). */
  ownerActive: boolean;
  expiresAt: string;
  state: ExceptionState;
  /** The proposer or an owner approved it without an independent approver. */
  singleOperator: boolean;
  hasVerifiedRetest: boolean;
  /** When the test of an approved exception first passed again, which ends what it covers. */
  passedAt: string | null;
};

export type ExceptionListPage = {
  asOf: string;
  /** Totals by state across both scopes and every page. */
  counts: ExceptionCounts;
  exceptions: ExceptionListRow[];
  nextAfter: ExceptionCursor | null;
};

export const exceptionListKeys = {
  scope: (access: WorkspaceAccess, scope: ExceptionListScope) =>
    ["check-exception-list", ...sessionScopeKey(access), scope] as const,
};

const STATES: readonly ExceptionState[] = ["pending", "approved", "rejected", "expired", "lapsed", "withdrawn", "undecidable"];

function invalid(): Error {
  return new Error("Invalid exception list response");
}

function decodeCounts(raw: unknown): ExceptionCounts {
  if (!isRecord(raw)) throw invalid();
  const counts = {} as ExceptionCounts;
  for (const state of [...STATES, "passed"] as const) {
    const value = raw[state];
    if (!Number.isSafeInteger(value) || (value as number) < 0) throw invalid();
    counts[state] = value as number;
  }
  return counts;
}

function decodeRow(raw: unknown): ExceptionListRow {
  if (
    !isRecord(raw)
    || !isProgramRecordId(raw.exceptionId)
    || !isCheckId(raw.checkId)
    || !isNonBlankString(raw.checkTitle)
    || typeof raw.evidenceRevisionDigest !== "string"
    || !/^sha256:[a-f0-9]{64}$/.test(raw.evidenceRevisionDigest)
    || typeof raw.ownerMemberId !== "string"
    || typeof raw.ownerActive !== "boolean"
    || !isTimestamp(raw.expiresAt)
    || !STATES.includes(raw.state as ExceptionState)
    || typeof raw.singleOperator !== "boolean"
    || typeof raw.hasVerifiedRetest !== "boolean"
    || (raw.passedAt !== null && !isTimestamp(raw.passedAt))
  ) {
    throw invalid();
  }
  const owner = personOf(raw.owner, raw.ownerMemberId);
  if (!owner) throw invalid();
  return {
    id: `${raw.exceptionId}:${raw.checkId}`,
    exceptionId: raw.exceptionId,
    checkId: raw.checkId,
    checkTitle: raw.checkTitle,
    evidenceRevisionDigest: raw.evidenceRevisionDigest,
    owner,
    ownerActive: raw.ownerActive,
    expiresAt: raw.expiresAt,
    state: raw.state as ExceptionState,
    singleOperator: raw.singleOperator,
    hasVerifiedRetest: raw.hasVerifiedRetest,
    passedAt: raw.passedAt as string | null,
  };
}

function decodeCursor(raw: unknown): ExceptionCursor | null {
  if (raw === null) return null;
  if (!isRecord(raw) || !isTimestamp(raw.expiresAt) || !isProgramRecordId(raw.exceptionId) || !isCheckId(raw.checkId)) {
    throw invalid();
  }
  return { expiresAt: raw.expiresAt, exceptionId: raw.exceptionId, checkId: raw.checkId };
}

/** One page (30) of the workspace's check exceptions in `scope`, soonest expiry first. */
export async function listWorkspaceExceptions(
  access: WorkspaceAccess,
  scope: ExceptionListScope,
  after: ExceptionCursor | null,
  signal: AbortSignal,
): Promise<ExceptionListPage> {
  const params = new URLSearchParams({ scope });
  if (after) {
    params.set("afterExpiresAt", after.expiresAt);
    params.set("afterExceptionId", after.exceptionId);
    params.set("afterCheckId", after.checkId);
  }
  const response = await fetch(`/api/workspace/readiness/exceptions?${params}`, {
    cache: "no-store",
    signal: withRequestTimeout(signal),
  });
  if (!response.ok) throw await readApiError(response);
  const payload: unknown = await response.json();
  if (!isRecord(payload)) throw invalid();
  let responseAccess: WorkspaceAccess;
  try {
    responseAccess = decodeWorkspaceAccess(payload.access);
  } catch {
    throw new ExceptionScopeError();
  }
  if (!sameAccess(access, responseAccess)) throw new ExceptionScopeError();
  if (payload.scope !== scope || !isTimestamp(payload.asOf) || !Array.isArray(payload.exceptions)
    || payload.exceptions.length > REGISTER_PAGE_SIZE) {
    throw invalid();
  }
  return {
    asOf: payload.asOf,
    counts: decodeCounts(payload.counts),
    exceptions: payload.exceptions.map(decodeRow),
    nextAfter: decodeCursor(payload.nextAfter),
  };
}
