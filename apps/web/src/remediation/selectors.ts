import { translate } from "../i18n/securityOperations";
import { ApiError } from "../shared/apiError";
import type {
  EligibleFailureCandidate,
  EligibleProofCandidate,
  RemediationCheckRef,
  RemediationTask,
  ScheduleRun,
  ScheduledSourceScope,
  TimelineEntry,
  VerifiedProof,
} from "./types";

const apiErrorKeys = new Map<string, string>([
  [
    "invalid_remediation_owner",
    "remediation.activeOperator",
  ],
  [
    "invalid_remediation_proof",
    "remediation.sameRepository",
  ],
  [
    "remediation_conflict",
    "remediation.conflict",
  ],
  [
    "not_found",
    "remediation.noLongerAvailable",
  ],
]);

export function remediationErrorKey(error: unknown, fallback: string): string {
  const key = error instanceof ApiError && error.code ? apiErrorKeys.get(error.code) : undefined;
  return key ?? fallback;
}

export function assignmentTargetKey(
  failureRunId: string,
  failureCheckId: string,
  ownerMemberId: string,
): string {
  return `${failureRunId}:${failureCheckId}:${ownerMemberId}`;
}

export function sameSourceScope(
  left: ScheduledSourceScope | null | undefined,
  right: ScheduledSourceScope | null | undefined,
): boolean {
  return Boolean(
    left
    && right
    && left.installationId === right.installationId
    && left.repositoryId === right.repositoryId,
  );
}

export function mergeScheduleRuns(
  existing: readonly ScheduleRun[],
  incoming: readonly ScheduleRun[],
): ScheduleRun[] {
  const seen = new Set<string>();
  const merged: ScheduleRun[] = [];
  for (const run of [...existing, ...incoming]) {
    if (!seen.has(run.id)) {
      seen.add(run.id);
      merged.push(run);
    }
  }
  return merged;
}

function linkedChecks(run: ScheduleRun, legacyChecksById: ReadonlyMap<string, RemediationCheckRef>): RemediationCheckRef[] {
  return run.checks ?? run.checkIds.map((id) => legacyChecksById.get(id)).filter((check) => check !== undefined);
}

/**
 * Selects eligible later passing scheduled run checks satisfying backend
 * verification invariants (`sourceScope.installationId` + `repositoryId`,
 * strictly later `observedAt` and `dueAt`, matching `ruleVersion`, `passed`).
 */
export function selectEligibleProofCandidates(
  task: Pick<RemediationTask, "failureCheckId" | "failureRunId" | "observedAt">,
  failureRun: ScheduleRun | null,
  runs: readonly ScheduleRun[],
  checks: readonly RemediationCheckRef[],
): EligibleProofCandidate[] {
  if (!failureRun?.sourceScope) return [];
  const failedObservedMs = Date.parse(task.observedAt);
  const failedDueMs = Date.parse(failureRun.dueAt);
  if (!Number.isFinite(failedObservedMs) || !Number.isFinite(failedDueMs)) return [];

  const checksById = new Map(checks.map((entry) => [entry.id, entry]));
  const candidates = new Map<string, EligibleProofCandidate>();

  for (const run of runs) {
    if (run.result !== "passed" || !run.complete) continue;
    if (!run.sourceScope || !sameSourceScope(failureRun.sourceScope, run.sourceScope)) continue;
    if (Date.parse(run.observedAt) <= failedObservedMs) continue;
    if (Date.parse(run.dueAt) <= failedDueMs) continue;
    if (run.ruleVersion !== failureRun.ruleVersion) continue;

    for (const check of linkedChecks(run, checksById)) {
      const checkId = check.id;
      if (checkId === task.failureCheckId || check.status !== "passed") continue;
      const key = `${run.id}:${checkId}`;
      if (!candidates.has(key)) {
        candidates.set(key, {
          runId: run.id,
          checkId,
          observedAt: run.observedAt,
          dueAt: run.dueAt,
          windowFrom: run.windowFrom,
          windowUntil: run.windowUntil,
          ruleVersion: run.ruleVersion,
          sourceScope: run.sourceScope,
          title: check.title,
          repository: check.repository,
        });
      }
    }
  }

  return [...candidates.values()].sort(
    (left, right) => Date.parse(right.observedAt) - Date.parse(left.observedAt),
  );
}

export function selectAssignableFailures(
  runs: readonly ScheduleRun[],
  tasks: readonly RemediationTask[],
  checks: readonly RemediationCheckRef[],
): EligibleFailureCandidate[] {
  const verifiedChecks = new Set(
    tasks.filter((task) => task.proof != null).map((task) => task.failureCheckId),
  );
  const checksById = new Map(checks.map((entry) => [entry.id, entry]));
  const candidates = new Map<string, EligibleFailureCandidate>();

  for (const run of runs) {
    if (run.result !== "failed") continue;
    for (const check of linkedChecks(run, checksById)) {
      const checkId = check.id;
      if (verifiedChecks.has(checkId) || check.status !== "failed") continue;
      const key = `${run.id}:${checkId}`;
      if (!candidates.has(key)) {
        candidates.set(key, {
          runId: run.id,
          checkId,
          observedAt: run.observedAt,
          dueAt: run.dueAt,
          windowFrom: run.windowFrom,
          windowUntil: run.windowUntil,
          ruleVersion: run.ruleVersion,
          title: check.title,
          repository: check.repository,
        });
      }
    }
  }

  return [...candidates.values()].sort(
    (left, right) => Date.parse(right.observedAt) - Date.parse(left.observedAt),
  );
}

/**
 * Builds the remediation timeline newest first from server history (`ORDER BY entry.id DESC`),
 * placing the originating failed scheduled run last.
 */
export function buildTimelineFromHistory(
  failureCheckId: string,
  failureRunId: string | null,
  observedAt: string,
  task: RemediationTask | null,
  failureDetail?: string,
): TimelineEntry[] {
  const origin: TimelineEntry = {
    id: `origin-${failureRunId ?? failureCheckId}`,
    kind: "failed_observation",
    occurredAt: observedAt,
    summary: translate("remediation.failureRecorded"),
    failureCheckId,
    failureRunId: failureRunId ?? undefined,
    detail: failureDetail,
  };

  if (!task) return [origin];

  const entries: TimelineEntry[] = [];
  const proof: VerifiedProof | null = task.proof ?? null;

  task.history.forEach((item, index) => {
    const chronologicalIndex = task.history.length - 1 - index;
    if (item.kind === "assigned") {
      const isInitialOpen = !task.historyTruncated && chronologicalIndex === 0;
      entries.push({
        id: `history-${chronologicalIndex}-${item.recordedAt}-${item.actorMemberId}`,
        kind: "assigned",
        occurredAt: item.recordedAt,
        summary: isInitialOpen
          ? translate("remediation.openedAndAssigned")
          : translate("remediation.ownerAssigned"),
        actor: item.actor,
        owner: item.owner,
        taskId: item.taskId,
      });
    } else {
      const matchesAttachedProof = proof && proof.checkId === item.proofCheckId && proof.runId === item.proofRunId;
      entries.push({
        id: `history-${chronologicalIndex}-${item.recordedAt}-${item.actorMemberId}`,
        kind: "verified",
        occurredAt: item.recordedAt,
        summary: translate("remediation.proofAttached"),
        actor: item.actor,
        taskId: item.taskId,
        proofRunId: item.proofRunId ?? null,
        proofCheckId: item.proofCheckId ?? null,
        proofObservedAt: matchesAttachedProof ? proof.observedAt : null,
      });
    }
  });

  entries.push(origin);
  return entries;
}
