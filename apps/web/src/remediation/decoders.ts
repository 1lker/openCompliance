import { isPersonOf, optionalPersonOf } from "../people/personRecord";
import type {
  RemediationHistoryEntry,
  RemediationPage,
  RemediationTask,
  ScheduleRun,
  ScheduleSummary,
  ScheduledSourceScope,
  VerifiedProof,
} from "./types";

export function isRecord(input: unknown): input is Record<string, unknown> {
  return typeof input === "object" && input !== null && !Array.isArray(input);
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function isOptionalNonEmptyString(value: unknown): value is string | null | undefined {
  return value === undefined || value === null || isNonEmptyString(value);
}

function isVerifiedProof(value: unknown): value is VerifiedProof {
  return (
    isRecord(value)
    && isNonEmptyString(value.runId)
    && isNonEmptyString(value.checkId)
    && isTimestamp(value.observedAt)
    && isTimestamp(value.verifiedAt)
    && isNonEmptyString(value.verifiedBy)
    && isPersonOf(value.verifiedByPerson, value.verifiedBy)
  );
}

function isHistoryEntry(value: unknown): value is RemediationHistoryEntry {
  if (!isRecord(value)) return false;
  if (value.kind !== "assigned" && value.kind !== "verified") return false;
  if (!isNonEmptyString(value.taskId) || !isNonEmptyString(value.actorMemberId) || !isTimestamp(value.recordedAt)) {
    return false;
  }
  if (!isOptionalNonEmptyString(value.ownerMemberId)) return false;
  if (!isPersonOf(value.actor, value.actorMemberId) || optionalPersonOf(value.owner, value.ownerMemberId) === undefined) return false;
  if (!isOptionalNonEmptyString(value.proofRunId) || !isOptionalNonEmptyString(value.proofCheckId)) {
    return false;
  }
  if (value.kind === "assigned" && !isNonEmptyString(value.ownerMemberId)) return false;
  if (value.kind === "verified" && (!isNonEmptyString(value.proofRunId) || !isNonEmptyString(value.proofCheckId))) {
    return false;
  }
  return true;
}

export function normalizeRemediationTask(value: unknown): RemediationTask | null {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || !isNonEmptyString(value.failureRunId)
    || !isNonEmptyString(value.failureCheckId)
    || !isTimestamp(value.observedAt)
    || !isTimestamp(value.openedAt)
    || !isTimestamp(value.assignedAt)
    || !isOptionalNonEmptyString(value.ownerMemberId)
    || optionalPersonOf(value.owner, value.ownerMemberId) === undefined
    || (value.proof !== undefined && value.proof !== null && !isVerifiedProof(value.proof))
    || !Array.isArray(value.history)
    || !value.history.every(isHistoryEntry)
    || (value.historyTruncated !== undefined && typeof value.historyTruncated !== "boolean")
  ) {
    return null;
  }

  return {
    id: value.id,
    failureRunId: value.failureRunId,
    failureCheckId: value.failureCheckId,
    observedAt: value.observedAt,
    openedAt: value.openedAt,
    assignedAt: value.assignedAt,
    ownerMemberId: value.ownerMemberId ?? null,
    owner: optionalPersonOf(value.owner, value.ownerMemberId) ?? null,
    proof: value.proof ?? null,
    history: value.history,
    historyTruncated: value.historyTruncated === true,
  };
}

export function parseRemediationPage(value: unknown): RemediationPage | null {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.workspaceId)
    || !isNonEmptyString(value.memberId)
    || !Array.isArray(value.tasks)
    || !isOptionalNonEmptyString(value.nextBefore)
  ) {
    return null;
  }

  const normalizedTasks: RemediationTask[] = [];
  for (const entry of value.tasks) {
    const task = normalizeRemediationTask(entry);
    if (!task) return null;
    normalizedTasks.push(task);
  }

  return {
    workspaceId: value.workspaceId,
    memberId: value.memberId,
    tasks: normalizedTasks,
    nextBefore: value.nextBefore ?? null,
  };
}

function isScheduledSourceScope(value: unknown): value is ScheduledSourceScope {
  return (
    isRecord(value)
    && isNonEmptyString(value.installationId)
    && isNonEmptyString(value.repositoryId)
  );
}

function hasScopedCheckMetadata(value: unknown, checkIds: string[]): boolean {
  if (value === undefined) return true;
  if (!Array.isArray(value) || value.length > checkIds.length) return false;
  const remaining = new Set(checkIds);
  return value.every((check: unknown) => isRecord(check)
    && typeof check.id === "string" && remaining.delete(check.id)
    && typeof check.title === "string" && typeof check.repository === "string"
    && isTimestamp(check.checkedAt)
    && (check.status === "passed" || check.status === "failed" || check.status === "insufficient_evidence"));
}

function isScheduleRun(value: unknown): value is ScheduleRun {
  return (
    isRecord(value)
    && isNonEmptyString(value.id)
    && isTimestamp(value.dueAt)
    && isTimestamp(value.observedAt)
    && isTimestamp(value.windowFrom)
    && isTimestamp(value.windowUntil)
    && isNonEmptyString(value.ruleVersion)
    && typeof value.complete === "boolean"
    && (value.result === "passed" || value.result === "failed" || value.result === "insufficient_evidence")
    && (value.reason === undefined || value.reason === null || typeof value.reason === "string")
    && (value.sourceScope === undefined || value.sourceScope === null || isScheduledSourceScope(value.sourceScope))
    && Array.isArray(value.checkIds)
    && value.checkIds.every(isNonEmptyString)
    && hasScopedCheckMetadata(value.checks, value.checkIds)
  );
}

export function isScheduleSummary(value: unknown): value is ScheduleSummary {
  return (
    isRecord(value)
    && typeof value.configured === "boolean"
    && typeof value.requiresScopeRefresh === "boolean"
    && isNonEmptyString(value.workspaceId)
    && isNonEmptyString(value.memberId)
    && Array.isArray(value.runs)
    && value.runs.every(isScheduleRun)
    && isOptionalNonEmptyString(value.nextBefore)
  );
}
