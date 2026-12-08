import { isPersonOf, optionalPersonOf } from "../people/personRecord";
import { isNonBlankString, isRecord, isTimestamp } from "../shared/decoders";
import type {
  RemediationHistoryEntry,
  RemediationPage,
  RemediationTask,
  ScheduleRun,
  ScheduleSummary,
  ScheduledSourceScope,
  VerifiedProof,
} from "./types";

function isOptionalNonEmptyString(value: unknown): value is string | null | undefined {
  return value === undefined || value === null || isNonBlankString(value);
}

function isVerifiedProof(value: unknown): value is VerifiedProof {
  return (
    isRecord(value)
    && isNonBlankString(value.runId)
    && isNonBlankString(value.checkId)
    && isTimestamp(value.observedAt)
    && isTimestamp(value.verifiedAt)
    && isNonBlankString(value.verifiedBy)
    && isPersonOf(value.verifiedByPerson, value.verifiedBy)
  );
}

function isHistoryEntry(value: unknown): value is RemediationHistoryEntry {
  if (!isRecord(value)) return false;
  if (value.kind !== "assigned" && value.kind !== "verified") return false;
  if (!isNonBlankString(value.taskId) || !isNonBlankString(value.actorMemberId) || !isTimestamp(value.recordedAt)) {
    return false;
  }
  if (!isOptionalNonEmptyString(value.ownerMemberId)) return false;
  if (!isPersonOf(value.actor, value.actorMemberId) || optionalPersonOf(value.owner, value.ownerMemberId) === undefined) return false;
  if (!isOptionalNonEmptyString(value.proofRunId) || !isOptionalNonEmptyString(value.proofCheckId)) {
    return false;
  }
  if (value.kind === "assigned" && !isNonBlankString(value.ownerMemberId)) return false;
  if (value.kind === "verified" && (!isNonBlankString(value.proofRunId) || !isNonBlankString(value.proofCheckId))) {
    return false;
  }
  return true;
}

export function normalizeRemediationTask(value: unknown): RemediationTask | null {
  if (
    !isRecord(value)
    || !isNonBlankString(value.id)
    || !isNonBlankString(value.failureRunId)
    || !isNonBlankString(value.failureCheckId)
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
    || !isNonBlankString(value.workspaceId)
    || !isNonBlankString(value.memberId)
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
    && isNonBlankString(value.installationId)
    && isNonBlankString(value.repositoryId)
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
    && isNonBlankString(value.id)
    && isTimestamp(value.dueAt)
    && isTimestamp(value.observedAt)
    && isTimestamp(value.windowFrom)
    && isTimestamp(value.windowUntil)
    && isNonBlankString(value.ruleVersion)
    && typeof value.complete === "boolean"
    && (value.result === "passed" || value.result === "failed" || value.result === "insufficient_evidence")
    && (value.reason === undefined || value.reason === null || typeof value.reason === "string")
    && (value.sourceScope === undefined || value.sourceScope === null || isScheduledSourceScope(value.sourceScope))
    && Array.isArray(value.checkIds)
    && value.checkIds.every(isNonBlankString)
    && hasScopedCheckMetadata(value.checks, value.checkIds)
  );
}

export function isScheduleSummary(value: unknown): value is ScheduleSummary {
  return (
    isRecord(value)
    && typeof value.configured === "boolean"
    && typeof value.requiresScopeRefresh === "boolean"
    && isNonBlankString(value.workspaceId)
    && isNonBlankString(value.memberId)
    && Array.isArray(value.runs)
    && value.runs.every(isScheduleRun)
    && isOptionalNonEmptyString(value.nextBefore)
  );
}
