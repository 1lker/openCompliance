import { translate } from "../i18n/workspaceAdmin";
import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { sameAccess } from "../shared/access";
import { ApiError, errorCodeFromPayload, isAuthError } from "../shared/apiError";
import {
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isNullableString,
  isNullableTimestamp,
  isPositiveSafeInteger,
  isRecord,
  isTimestamp,
} from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import type { PersonRecord } from "../ui/Person";
import {
  isEvidenceRetentionClass,
  MAX_RETENTION_DAYS,
  MIN_RETENTION_DAYS,
  type BlockerKind,
  type DeletionTrigger,
  type EvidenceRetentionClass,
  type KeptRecordsKind,
  type LegalHold,
  type LegalHoldPage,
  type LegalHoldResponse,
  type LegalHoldStatusFilter,
  type RecordRetentionStatusResponse,
  type RetentionBlocker,
  type RetentionHeldItem,
  type RetentionOverviewResponse,
  type RetentionPreviewItem,
  type RetentionPreviewResponse,
  type RetentionRuleResponse,
  type RetentionRuleSummary,
  type RetentionSubject,
  type RetentionRunResponse,
  type RetentionRunSummary,
  type RetentionTombstone,
  type RetentionTombstonePage,
} from "./types";

type UpdateRetentionRuleBody = components["schemas"]["UpdateRetentionRuleRequest"];
type RunRetentionBody = components["schemas"]["RunRetentionRequest"];
type PlaceLegalHoldBody = components["schemas"]["PlaceLegalHoldRequest"];
type ReleaseLegalHoldBody = components["schemas"]["ReleaseLegalHoldRequest"];

const VALID_TRIGGERS: ReadonlySet<string> = new Set<DeletionTrigger>(["schedule", "manual", "dsr_erasure"]);
const VALID_BLOCKER_KINDS: ReadonlySet<string> = new Set<BlockerKind>([
  "control_pin",
  "open_engagement",
  "open_remediation",
  "trust_center_publication",
  "soc2_signed_copy",
  "audit_figure",
  "legal_hold",
  "active_member",
]);

export class RetentionScopeError extends Error {
  constructor() {
    super("The workspace session changed while reading evidence retention");
    this.name = "RetentionScopeError";
  }
}

/**
 * Per-class read-scope refusal (`403 role_not_allowed`) returned when configuring or running
 * retention on a class the member cannot read. Intentionally does not extend `ApiError` so
 * `useQuerySessionScope` does not mistake a per-class refusal for a full-view session loss.
 */
export class RetentionClassDeniedError extends Error {
  readonly status = 403;
  readonly code = "role_not_allowed" as const;

  constructor() {
    super(translate("retention.error.denied"));
    this.name = "RetentionClassDeniedError";
  }
}

export function isRetentionScopeFailure(error: unknown): boolean {
  return error instanceof RetentionScopeError || isAuthError(error);
}

export function retentionErrorKey(error: unknown, fallback: string): string {
  if (error instanceof RetentionScopeError) {
    return "retention.error.stale";
  }
  if (error instanceof RetentionClassDeniedError) {
    return "retention.error.denied";
  }
  if (error instanceof ApiError) {
    switch (error.code) {
      case "role_not_allowed":
        return "retention.error.denied";
      case "retention_run_in_progress":
        return "retention.error.busy";
      case "audit_figure_not_stored":
        return "retention.error.figure";
      case "audit_ended_during_run":
        return "retention.error.auditEnded";
      case "legal_hold_already_released":
        return "retention.error.released";
      case "evidence_tombstoned":
        return "retention.error.deleted";
      case "not_found":
        return "retention.error.missing";
      case "invalid_request":
        return "retention.error.invalid";
      case "request_id_reused":
      case "conflict":
        return "retention.error.conflict";
      default:
        return fallback;
    }
  }
  return fallback;
}

function decodePersonRef(value: unknown): PersonRecord {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || typeof value.displayName !== "string"
    || (value.active !== undefined && typeof value.active !== "boolean")
  ) {
    throw new Error("Invalid person reference in retention payload");
  }
  return value.active === undefined
    ? { id: value.id, displayName: value.displayName }
    : { id: value.id, displayName: value.displayName, active: value.active };
}

function decodeNullablePersonRef(value: unknown): PersonRecord | null {
  if (value === null) return null;
  return decodePersonRef(value);
}

function decodeTrigger(value: unknown): DeletionTrigger {
  if (typeof value !== "string" || !VALID_TRIGGERS.has(value)) {
    throw new Error("Invalid deletion trigger in retention payload");
  }
  return value as DeletionTrigger;
}

export function decodeBlocker(value: unknown): RetentionBlocker {
  if (
    !isRecord(value)
    || typeof value.kind !== "string"
    || !VALID_BLOCKER_KINDS.has(value.kind)
    || typeof value.id !== "string"
    || typeof value.label !== "string"
    || !isNullableString(value.reason)
  ) {
    throw new Error("Invalid retention blocker payload");
  }
  return {
    kind: value.kind,
    id: value.id,
    label: value.label,
    reason: value.reason ?? "",
  };
}

function decodeRuleSummary(value: unknown): RetentionRuleSummary {
  if (
    !isRecord(value)
    || !isEvidenceRetentionClass(value.evidenceClass)
    || (value.retentionDays !== null
      && (!isPositiveSafeInteger(value.retentionDays)
        || value.retentionDays < MIN_RETENTION_DAYS
        || value.retentionDays > MAX_RETENTION_DAYS))
    || !isNonNegativeSafeInteger(value.recordCount)
    || !isNullableTimestamp(value.nextDueAt)
    || !isNullableTimestamp(value.updatedAt)
  ) {
    throw new Error("Invalid retention rule payload");
  }
  return {
    evidenceClass: value.evidenceClass,
    retentionDays: value.retentionDays,
    recordCount: value.recordCount,
    nextDueAt: value.nextDueAt,
    updatedBy: decodeNullablePersonRef(value.updatedBy),
    updatedAt: value.updatedAt,
  };
}

function decodeKeptRecords(value: unknown, kind: KeptRecordsKind): RetentionSubject {
  if (!isRecord(value)) throw new Error("Invalid retention period payload");
  // The same facts as an evidence class; these records have no scheduled date of their own.
  const rule = decodeRuleSummary({ ...value, evidenceClass: "activity_log", nextDueAt: null });
  return { ...rule, evidenceClass: kind };
}

function decodeRunSummary(value: unknown): RetentionRunSummary {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || !isNullableString(value.reason)
    || !isTimestamp(value.startedAt)
    || !isTimestamp(value.completedAt)
    || !isNonNegativeSafeInteger(value.deletedCount)
    || !isNonNegativeSafeInteger(value.heldCount)
  ) {
    throw new Error("Invalid retention run summary payload");
  }
  return {
    id: value.id,
    trigger: decodeTrigger(value.trigger),
    actor: decodePersonRef(value.actor),
    reason: value.reason,
    startedAt: value.startedAt,
    completedAt: value.completedAt,
    deletedCount: value.deletedCount,
    heldCount: value.heldCount,
    summary: isRecord(value.summary) ? value.summary : {},
  };
}

function decodePreviewItem(value: unknown): RetentionPreviewItem {
  if (
    !isRecord(value)
    || !isEvidenceRetentionClass(value.evidenceClass)
    || typeof value.recordId !== "string"
    || typeof value.label !== "string"
    || typeof value.originalDigest !== "string"
    || !isTimestamp(value.recordedAt)
    || !isTimestamp(value.retentionDueAt)
  ) {
    throw new Error("Invalid retention preview item payload");
  }
  return {
    evidenceClass: value.evidenceClass,
    recordId: value.recordId,
    label: value.label,
    originalDigest: value.originalDigest,
    recordedAt: value.recordedAt,
    retentionDueAt: value.retentionDueAt,
  };
}

function decodeHeldItem(value: unknown): RetentionHeldItem {
  if (
    !isRecord(value)
    || !isEvidenceRetentionClass(value.evidenceClass)
    || typeof value.recordId !== "string"
    || typeof value.label !== "string"
    || !isTimestamp(value.recordedAt)
    || !isTimestamp(value.retentionDueAt)
    || !Array.isArray(value.blockers)
  ) {
    throw new Error("Invalid retention held item payload");
  }
  return {
    evidenceClass: value.evidenceClass,
    recordId: value.recordId,
    label: value.label,
    recordedAt: value.recordedAt,
    retentionDueAt: value.retentionDueAt,
    blockers: value.blockers.map(decodeBlocker),
  };
}

function decodeTombstone(value: unknown): RetentionTombstone {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || !isEvidenceRetentionClass(value.evidenceClass)
    || typeof value.recordId !== "string"
    || typeof value.originalDigest !== "string"
    || !isTimestamp(value.recordedAt)
    || !isNullableTimestamp(value.retentionDueAt)
    || !isTimestamp(value.deletedAt)
    || typeof value.deletionReason !== "string"
    || !isNullableString(value.dsrRequestId)
  ) {
    throw new Error("Invalid retention tombstone payload");
  }
  return {
    id: value.id,
    evidenceClass: value.evidenceClass,
    recordId: value.recordId,
    originalDigest: value.originalDigest,
    recordedAt: value.recordedAt,
    retentionDueAt: value.retentionDueAt,
    deletedAt: value.deletedAt,
    deletedBy: decodePersonRef(value.deletedBy),
    deletionTrigger: decodeTrigger(value.deletionTrigger),
    deletionReason: value.deletionReason,
    dsrRequestId: value.dsrRequestId,
  };
}

function decodeLegalHold(value: unknown): LegalHold {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || !isEvidenceRetentionClass(value.evidenceClass)
    || !isNullableString(value.recordId)
    || !isNullableString(value.documentTitle)
    || typeof value.title !== "string"
    || typeof value.reason !== "string"
    || !isTimestamp(value.placedAt)
    || !isNullableTimestamp(value.releasedAt)
    || !isNullableString(value.releaseReason)
  ) {
    throw new Error("Invalid legal hold payload");
  }
  return {
    id: value.id,
    evidenceClass: value.evidenceClass,
    recordId: value.recordId,
    documentTitle: value.documentTitle,
    title: value.title,
    reason: value.reason,
    placedBy: decodePersonRef(value.placedBy),
    placedAt: value.placedAt,
    releasedBy: decodeNullablePersonRef(value.releasedBy),
    releasedAt: value.releasedAt,
    releaseReason: value.releaseReason,
  };
}

async function requestRetentionJson(
  path: string,
  expectedAccess: WorkspaceAccess | null,
  init: RequestInit = {},
): Promise<{ access: WorkspaceAccess; payload: Record<string, unknown> }> {
  const callerSignal = init.signal ?? undefined;
  const response = await fetch(path, {
    ...init,
    cache: "no-store",
    signal: withRequestTimeout(callerSignal),
  });
  callerSignal?.throwIfAborted();
  const body = await response.text();
  callerSignal?.throwIfAborted();

  let parsed: unknown = null;
  if (body.length > 0) {
    try {
      parsed = JSON.parse(body);
    } catch {
      if (!response.ok) throw new ApiError(response.status);
      throw new Error("Invalid retention response JSON");
    }
  }

  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(parsed));
  }

  if (!isRecord(parsed)) throw new RetentionScopeError();
  let access: WorkspaceAccess;
  try {
    access = decodeWorkspaceAccess(parsed.access);
  } catch {
    throw new RetentionScopeError();
  }
  if (expectedAccess && !sameAccess(expectedAccess, access)) {
    throw new RetentionScopeError();
  }
  return { access, payload: parsed };
}

export async function readRetentionOverview(
  access: WorkspaceAccess,
  signal?: AbortSignal,
): Promise<RetentionOverviewResponse> {
  const { access: responseAccess, payload } = await requestRetentionJson(
    "/api/retention/overview",
    access,
    { signal },
  );
  if (
    typeof payload.canConfigureRetention !== "boolean"
    || typeof payload.canManageLegalHolds !== "boolean"
    || !Array.isArray(payload.rules)
    || !isNonNegativeSafeInteger(payload.activeHoldCount)
    || !isNonNegativeSafeInteger(payload.tombstoneCount)
    || typeof payload.auditFigureNotStored !== "boolean"
  ) {
    throw new Error("Invalid retention overview payload");
  }
  return {
    access: responseAccess,
    canConfigureRetention: payload.canConfigureRetention,
    canManageLegalHolds: payload.canManageLegalHolds,
    rules: payload.rules.map(decodeRuleSummary),
    notices: decodeKeptRecords(payload.notices, "notices"),
    cookieConsents: decodeKeptRecords(payload.cookieConsents, "cookie_consents"),
    activeHoldCount: payload.activeHoldCount,
    tombstoneCount: payload.tombstoneCount,
    lastRun: payload.lastRun === null ? null : decodeRunSummary(payload.lastRun),
    auditFigureNotStored: payload.auditFigureNotStored,
  };
}

export async function updateKeptRecords(
  access: WorkspaceAccess,
  kind: KeptRecordsKind,
  input: { retentionDays: number | null; reason?: string | null },
): Promise<RetentionSubject> {
  const { payload } = await requestRetentionJson(kind === "notices" ? "/api/retention/notices" : "/api/retention/cookie-consents", access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      retentionDays: input.retentionDays,
      ...(input.reason?.trim() ? { reason: input.reason.trim() } : {}),
    }),
  });
  return decodeKeptRecords(kind === "notices" ? payload.notices : payload.cookieConsents, kind);
}

export async function updateRetentionRule(
  access: WorkspaceAccess,
  evidenceClass: EvidenceRetentionClass,
  input: { retentionDays: number | null; reason?: string | null },
  signal?: AbortSignal,
): Promise<RetentionRuleResponse> {
  const body: UpdateRetentionRuleBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    retentionDays: input.retentionDays,
    ...(input.reason?.trim() ? { reason: input.reason.trim() } : {}),
  };
  let responseAccess: WorkspaceAccess;
  let payload: Record<string, unknown>;
  try {
    ({ access: responseAccess, payload } = await requestRetentionJson(
      `/api/retention/rules/${encodeURIComponent(evidenceClass)}`,
      access,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal,
      },
    ));
  } catch (failure) {
    if (failure instanceof ApiError && failure.status === 403 && failure.code === "role_not_allowed") {
      throw new RetentionClassDeniedError();
    }
    throw failure;
  }
  if (!isNonNegativeSafeInteger(payload.updatedRecordCount)) {
    throw new Error("Invalid retention rule update payload");
  }
  return {
    access: responseAccess,
    rule: decodeRuleSummary(payload.rule),
    updatedRecordCount: payload.updatedRecordCount,
  };
}

export async function readRetentionPreview(
  access: WorkspaceAccess,
  options: { evidenceClass?: EvidenceRetentionClass | "all"; limit?: number } = {},
  signal?: AbortSignal,
): Promise<RetentionPreviewResponse> {
  const params = new URLSearchParams();
  if (options.evidenceClass && options.evidenceClass !== "all") {
    params.set("evidenceClass", options.evidenceClass);
  }
  if (options.limit !== undefined) {
    params.set("limit", String(options.limit));
  }
  const query = params.size > 0 ? `?${params}` : "";
  const { access: responseAccess, payload } = await requestRetentionJson(
    `/api/retention/preview${query}`,
    access,
    { signal },
  );
  if (
    !isTimestamp(payload.evaluatedAt)
    || !isNonNegativeSafeInteger(payload.eligibleCount)
    || !isNonNegativeSafeInteger(payload.heldCount)
    || !Array.isArray(payload.eligible)
    || !Array.isArray(payload.held)
  ) {
    throw new Error("Invalid retention preview payload");
  }
  return {
    access: responseAccess,
    evaluatedAt: payload.evaluatedAt,
    eligibleCount: payload.eligibleCount,
    heldCount: payload.heldCount,
    eligible: payload.eligible.map(decodePreviewItem),
    held: payload.held.map(decodeHeldItem),
  };
}

export async function runRetention(
  access: WorkspaceAccess,
  input: { requestId: string; evidenceClass?: EvidenceRetentionClass | "all"; reason?: string | null },
  signal?: AbortSignal,
): Promise<RetentionRunResponse> {
  const body: RunRetentionBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId: input.requestId,
    ...(input.evidenceClass && input.evidenceClass !== "all" ? { evidenceClass: input.evidenceClass } : {}),
    ...(input.reason?.trim() ? { reason: input.reason.trim() } : {}),
  };
  let responseAccess: WorkspaceAccess;
  let payload: Record<string, unknown>;
  try {
    ({ access: responseAccess, payload } = await requestRetentionJson(
      "/api/retention/run",
      access,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal,
      },
    ));
  } catch (failure) {
    if (failure instanceof ApiError && failure.status === 403 && failure.code === "role_not_allowed") {
      throw new RetentionClassDeniedError();
    }
    throw failure;
  }
  if (
    !isNonNegativeSafeInteger(payload.deletedCount)
    || !isNonNegativeSafeInteger(payload.heldCount)
    || !Array.isArray(payload.tombstones)
  ) {
    throw new Error("Invalid retention run payload");
  }
  return {
    access: responseAccess,
    run: decodeRunSummary(payload.run),
    deletedCount: payload.deletedCount,
    heldCount: payload.heldCount,
    tombstones: payload.tombstones.map(decodeTombstone),
  };
}

export async function readRetentionTombstones(
  access: WorkspaceAccess,
  options: { evidenceClass?: EvidenceRetentionClass | "all"; before?: string | null } = {},
  signal?: AbortSignal,
): Promise<RetentionTombstonePage> {
  const params = new URLSearchParams();
  if (options.evidenceClass && options.evidenceClass !== "all") {
    params.set("evidenceClass", options.evidenceClass);
  }
  if (options.before) {
    params.set("before", options.before);
  }
  const query = params.size > 0 ? `?${params}` : "";
  const { access: responseAccess, payload } = await requestRetentionJson(
    `/api/retention/tombstones${query}`,
    access,
    { signal },
  );
  if (!Array.isArray(payload.tombstones) || !isNullableString(payload.nextBefore)) {
    throw new Error("Invalid retention tombstones payload");
  }
  return {
    access: responseAccess,
    tombstones: payload.tombstones.map(decodeTombstone),
    nextBefore: payload.nextBefore,
  };
}

export async function readLegalHolds(
  access: WorkspaceAccess,
  options: { status?: LegalHoldStatusFilter; evidenceClass?: EvidenceRetentionClass | "all"; before?: string | null } = {},
  signal?: AbortSignal,
): Promise<LegalHoldPage> {
  const params = new URLSearchParams();
  if (options.status) {
    params.set("status", options.status);
  }
  if (options.evidenceClass && options.evidenceClass !== "all") {
    params.set("evidenceClass", options.evidenceClass);
  }
  if (options.before) {
    params.set("before", options.before);
  }
  const query = params.size > 0 ? `?${params}` : "";
  const { access: responseAccess, payload } = await requestRetentionJson(
    `/api/retention/legal-holds${query}`,
    access,
    { signal },
  );
  if (
    typeof payload.canManageLegalHolds !== "boolean"
    || !Array.isArray(payload.holds)
    || !isNullableString(payload.nextBefore)
  ) {
    throw new Error("Invalid legal holds payload");
  }
  return {
    access: responseAccess,
    canManageLegalHolds: payload.canManageLegalHolds,
    holds: payload.holds.map(decodeLegalHold),
    nextBefore: payload.nextBefore,
  };
}

export async function placeLegalHold(
  access: WorkspaceAccess,
  input: {
    requestId: string;
    evidenceClass: EvidenceRetentionClass;
    recordId?: string | null;
    title: string;
    reason: string;
  },
  signal?: AbortSignal,
): Promise<LegalHoldResponse> {
  const body: PlaceLegalHoldBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId: input.requestId,
    evidenceClass: input.evidenceClass,
    ...(input.recordId?.trim() ? { recordId: input.recordId.trim() } : {}),
    title: input.title.trim(),
    reason: input.reason.trim(),
  };
  const { access: responseAccess, payload } = await requestRetentionJson(
    "/api/retention/legal-holds",
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  return {
    access: responseAccess,
    hold: decodeLegalHold(payload.hold),
  };
}

export async function releaseLegalHold(
  access: WorkspaceAccess,
  holdId: string,
  reason: string,
  requestId: string,
  signal?: AbortSignal,
): Promise<LegalHoldResponse> {
  const body: ReleaseLegalHoldBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    reason: reason.trim(),
  };
  const { access: responseAccess, payload } = await requestRetentionJson(
    `/api/retention/legal-holds/${encodeURIComponent(holdId)}/release`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  return {
    access: responseAccess,
    hold: decodeLegalHold(payload.hold),
  };
}

export async function readRecordRetentionStatus(
  evidenceClass: EvidenceRetentionClass,
  recordId: string,
  signal?: AbortSignal,
  expectedAccess: WorkspaceAccess | null = null,
): Promise<RecordRetentionStatusResponse> {
  const { access, payload } = await requestRetentionJson(
    `/api/retention/records/${encodeURIComponent(evidenceClass)}/${encodeURIComponent(recordId)}/status`,
    expectedAccess,
    { signal },
  );
  if (
    !isEvidenceRetentionClass(payload.evidenceClass)
    || typeof payload.recordId !== "string"
    || !isNullableTimestamp(payload.retentionDueAt)
    || !isNullableTimestamp(payload.tombstonedAt)
    || !Array.isArray(payload.blockers)
  ) {
    throw new Error("Invalid record retention status payload");
  }
  return {
    access,
    evidenceClass: payload.evidenceClass,
    recordId: payload.recordId,
    retentionDueAt: payload.retentionDueAt,
    tombstonedAt: payload.tombstonedAt,
    blockers: payload.blockers.map(decodeBlocker),
  };
}
