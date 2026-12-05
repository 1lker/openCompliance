import type { PersonRecord } from "../ui/Person";
import { RemediationApiError } from "./transport";
import type {
  EligibleFailureCandidate,
  EligibleProofCandidate,
  RemediationCheckRef,
  RemediationHistoryEntry,
  RemediationTask,
  ScheduleRun,
  ScheduledSourceScope,
  TimelineEntry,
  VerifiedProof,
} from "./types";

const apiErrorMessages = new Map<string, string>([
  [
    "invalid_remediation_owner",
    "Select an active workspace operator to assign remediation ownership.",
  ],
  [
    "invalid_remediation_proof",
    "Proof must come from a later complete passing scheduled run with the same GitHub installation, repository ID, rule version, and a later merged pull request.",
  ],
  [
    "remediation_conflict",
    "This remediation task was already updated or verified, or the assignment request ID belongs to a different payload. Refresh to inspect the current state.",
  ],
  [
    "not_found",
    "The failed scheduled run, task, or passing proof is unavailable in this workspace.",
  ],
]);

export function describeRemediationError(error: unknown, fallback: string): string {
  if (error instanceof RemediationApiError && error.code && apiErrorMessages.has(error.code)) {
    return apiErrorMessages.get(error.code) ?? fallback;
  }
  return fallback;
}

/**
 * Generates a fresh client request identifier satisfying `crate::valid_id`
 * (`1..=64` chars of `[a-z0-9_-]`).
 */
export function createAssignmentRequestId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `rem-${crypto.randomUUID().toLowerCase()}`;
  }
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `rem-${hex}`;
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
 * The person who owns the task. When the owner left the workspace the task no longer names
 * them, so this is the owner of the latest assignment in the retained history (newest first),
 * marked as having left: a member who joined again does not own the task again.
 */
export function taskOwner(task: RemediationTask): PersonRecord | null {
  if (task.owner) return task.owner;
  const former = task.history.find((entry) => entry.kind === "assigned" && entry.owner)?.owner;
  return former ? { ...former, active: false } : null;
}

export function buildTimelineFromHistory(
  failureCheckId: string,
  failureRunId: string | null,
  observedAt: string,
  task: RemediationTask | null,
  failureDetail?: string,
): TimelineEntry[] {
  const entries: TimelineEntry[] = [
    {
      id: `origin-${failureRunId ?? failureCheckId}`,
      kind: "failed_observation",
      occurredAt: observedAt,
      summary: "Failed scheduled run recorded",
      failureCheckId,
      failureRunId: failureRunId ?? undefined,
      detail: failureDetail,
    },
  ];

  if (!task) return entries;

  const chronologicalHistory: RemediationHistoryEntry[] = [...task.history].reverse();
  const proof: VerifiedProof | null = task.proof ?? null;
  let lastAssignedIndex = -1;
  for (let index = 0; index < chronologicalHistory.length; index += 1) {
    if (chronologicalHistory[index]?.kind === "assigned") lastAssignedIndex = index;
  }

  chronologicalHistory.forEach((item, index) => {
    if (item.kind === "assigned") {
      const isInitialOpen = !task.historyTruncated && index === 0;
      const isLatestAssignmentWithRemovedOwner = index === lastAssignedIndex && !task.ownerMemberId;
      entries.push({
        id: `history-${index}-${item.recordedAt}-${item.actorMemberId}`,
        kind: "assigned",
        occurredAt: item.recordedAt,
        summary: isInitialOpen
          ? "Remediation opened and owner assigned"
          : "Remediation owner assigned",
        actor: item.actor,
        owner: item.owner,
        currentOwnerRemoved: isLatestAssignmentWithRemovedOwner,
        taskId: item.taskId,
        detail: isLatestAssignmentWithRemovedOwner
          ? "This operator was subsequently removed from the workspace. Assignment history remains preserved."
          : undefined,
      });
    } else {
      const matchesAttachedProof = proof && proof.checkId === item.proofCheckId && proof.runId === item.proofRunId;
      entries.push({
        id: `history-${index}-${item.recordedAt}-${item.actorMemberId}`,
        kind: "verified",
        occurredAt: item.recordedAt,
        summary: "Later passing verification proof attached",
        actor: item.actor,
        taskId: item.taskId,
        proofRunId: item.proofRunId ?? null,
        proofCheckId: item.proofCheckId ?? null,
        proofObservedAt: matchesAttachedProof ? proof.observedAt : null,
      });
    }
  });

  return entries;
}
