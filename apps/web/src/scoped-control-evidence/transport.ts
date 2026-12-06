import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { decodeScopeEntrySummary, isProgramRecordId, trimProgramText } from "../program-scope/transport";
import type { PersonRecord } from "../ui/Person";
import { controlHref } from "../controls/links";

type WithOptionalCheckOutcomes<T> = Omit<T, "currentCheckOutcomes"> & {
  currentCheckOutcomes?: ScopeCheckOutcomes;
};
// Older self-hosted releases return no freshness; the view then shows evidence presence only.
type WithOptionalFreshness<T, K extends keyof T> = Omit<T, K> & Partial<Pick<T, K>>;
// Older self-hosted releases do not count pinned checks that were not applicable, nor passed
// checks whose custom rule is not reported.
export type ScopeCheckOutcomes = Omit<components["schemas"]["ScopeCheckOutcomes"], "notApplicable" | "notReported"> & {
  notApplicable?: number;
  notReported?: number;
};
export type Freshness = components["schemas"]["Freshness"];
export type FreshnessCounts = components["schemas"]["FreshnessCounts"];
export type ScopeEvidenceControl = WithOptionalFreshness<
  WithOptionalCheckOutcomes<components["schemas"]["ScopeEvidenceControl"]>, "freshness" | "evidenced" | "owner">;
export type ScopeEvidenceCounts = WithOptionalFreshness<
  WithOptionalCheckOutcomes<components["schemas"]["ScopeEvidenceCounts"]>, "freshness" | "staleEvidence">;
export type ControlEvidenceReadiness = Omit<components["schemas"]["ControlEvidenceReadiness"], "controls" | "counts"> & {
  controls: ScopeEvidenceControl[];
  counts: ScopeEvidenceCounts;
};
export type RecordedEvidenceStatus = components["schemas"]["RecordedEvidenceStatus"];
type Query = paths["/api/workspace/readiness/control-evidence"]["get"]["parameters"]["query"];

const readinessPath = "/api/workspace/readiness/control-evidence";
const isoTimestampPattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const validEvidenceStatuses = new Set<RecordedEvidenceStatus>(["current", "stale", "earlier_only", "none"]);

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new ControlScopeError();
  }
  return value as Record<string, unknown>;
}

function isNonNegativeSafeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isIsoTimestamp(value: unknown): value is string {
  return typeof value === "string" && isoTimestampPattern.test(value) && Number.isFinite(Date.parse(value));
}

function isValidTitle(value: unknown): value is string {
  return typeof value === "string"
    && trimProgramText(value) === value
    && value.length > 0
    && [...value].length <= 160
    && !value.includes("\0");
}

function isValidRevision(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 2147483647;
}

function isRecordedEvidenceStatus(value: unknown): value is RecordedEvidenceStatus {
  return typeof value === "string" && validEvidenceStatuses.has(value as RecordedEvidenceStatus);
}

function decodeCheckOutcomes(value: unknown): ScopeCheckOutcomes | undefined {
  // Older self-hosted releases return only evidence presence.
  if (value === undefined) return undefined;
  const { passed, failed, insufficientEvidence, notApplicable, notReported } = record(value);
  if (
    !isNonNegativeSafeInteger(passed)
    || !isNonNegativeSafeInteger(failed)
    || !isNonNegativeSafeInteger(insufficientEvidence)
    || !(notApplicable === undefined || isNonNegativeSafeInteger(notApplicable))
    || !(notReported === undefined || isNonNegativeSafeInteger(notReported))
    || !Number.isSafeInteger(passed + failed + insufficientEvidence + (notApplicable ?? 0) + (notReported ?? 0))
  ) {
    throw new ControlScopeError();
  }
  return {
    passed, failed, insufficientEvidence,
    ...(notApplicable === undefined ? {} : { notApplicable }),
    ...(notReported === undefined ? {} : { notReported }),
  };
}

/**
 * Pinned checks that are evidence: a check that was not applicable is counted, but is not
 * evidence. A passed check whose custom rule is not reported is evidence that does not pass.
 */
export function evidencingChecks({ passed, failed, insufficientEvidence, notReported }: ScopeCheckOutcomes): number {
  return passed + failed + insufficientEvidence + (notReported ?? 0);
}

const freshnessStates = new Set<Freshness["state"]>(["current", "due_soon", "stale", "never_provided"]);

function decodeFreshness(value: unknown): Freshness | undefined {
  if (value === undefined) return undefined;
  const { state, date } = record(value);
  if (!freshnessStates.has(state as Freshness["state"])
    || !(date === null || (typeof date === "string" && /^\d{4}-\d{2}-\d{2}$/.test(date)))
    || (state === "never_provided") !== (date === null)) {
    throw new ControlScopeError();
  }
  return { state: state as Freshness["state"], date };
}

function decodeFreshnessCounts(value: unknown): FreshnessCounts | undefined {
  if (value === undefined) return undefined;
  const counts = record(value);
  const keys = ["current", "dueSoon", "stale", "neverProvided", "evidenced", "checkNotPassing"] as const;
  if (!keys.every((key) => isNonNegativeSafeInteger(counts[key]))) throw new ControlScopeError();
  return Object.fromEntries(keys.map((key) => [key, counts[key]])) as FreshnessCounts;
}

/** Every current applicable control in the scope, whatever its evidence. */
export function scopedTotal(counts: ScopeEvidenceCounts): number {
  return counts.currentEvidence + (counts.staleEvidence ?? 0) + counts.earlierEvidenceOnly + counts.noEvidence;
}

function decodeCounts(value: unknown): ScopeEvidenceCounts {
  const {
    currentEvidence, staleEvidence: rawStale, earlierEvidenceOnly, noEvidence, earlierScopeOnly,
    currentCheckOutcomes: rawOutcomes, freshness: rawFreshness,
  } = record(value);
  // Older self-hosted releases do not separate stale evidence.
  const staleEvidence = rawStale === undefined ? 0 : rawStale;
  if (
    !isNonNegativeSafeInteger(staleEvidence)
    || !isNonNegativeSafeInteger(currentEvidence)
    || !isNonNegativeSafeInteger(earlierEvidenceOnly)
    || !isNonNegativeSafeInteger(noEvidence)
    || !isNonNegativeSafeInteger(earlierScopeOnly)
  ) {
    throw new ControlScopeError();
  }
  const totalScoped = currentEvidence + staleEvidence + earlierEvidenceOnly + noEvidence;
  if (!Number.isSafeInteger(totalScoped)) {
    throw new ControlScopeError();
  }
  const currentCheckOutcomes = decodeCheckOutcomes(rawOutcomes);
  if (currentCheckOutcomes && currentEvidence + staleEvidence === 0 && evidencingChecks(currentCheckOutcomes) > 0) {
    throw new ControlScopeError();
  }
  const freshness = decodeFreshnessCounts(rawFreshness);
  return {
    currentEvidence, staleEvidence, earlierEvidenceOnly, noEvidence, earlierScopeOnly, currentCheckOutcomes, freshness,
  };
}

function decodeOwner(value: unknown, ownerMemberId: unknown): PersonRecord {
  const { id, displayName, active } = record(value);
  if (typeof id !== "string" || id !== ownerMemberId || typeof displayName !== "string" || typeof active !== "boolean") {
    throw new ControlScopeError();
  }
  return { id, displayName, active };
}

function decodeControl(value: unknown): ScopeEvidenceControl {
  const {
    id,
    title,
    revision,
    ownerMemberId,
    ownerActive,
    owner: rawOwner,
    evidenceStatus,
    hasCurrentManualEvidence,
    hasCurrentCheckEvidence,
    currentCheckOutcomes: rawOutcomes,
    freshness: rawFreshness,
    evidenced,
  } = record(value);
  const owner = rawOwner === undefined ? undefined : decodeOwner(rawOwner, ownerMemberId);

  if (
    !isProgramRecordId(id)
    || !isValidTitle(title)
    || !isValidRevision(revision)
    || !isValidMemberId(ownerMemberId)
    || typeof ownerActive !== "boolean"
    || !isRecordedEvidenceStatus(evidenceStatus)
    || typeof hasCurrentManualEvidence !== "boolean"
    || typeof hasCurrentCheckEvidence !== "boolean"
  ) {
    throw new ControlScopeError();
  }

  const onCurrentRevision = evidenceStatus === "current" || evidenceStatus === "stale";
  if (onCurrentRevision !== (hasCurrentManualEvidence || hasCurrentCheckEvidence)) {
    throw new ControlScopeError();
  }
  if (evidenceStatus === "earlier_only" && revision < 2) {
    throw new ControlScopeError();
  }
  const currentCheckOutcomes = decodeCheckOutcomes(rawOutcomes);
  if (currentCheckOutcomes && hasCurrentCheckEvidence !== evidencingChecks(currentCheckOutcomes) > 0) {
    throw new ControlScopeError();
  }

  return {
    id,
    title,
    revision,
    ownerMemberId,
    ownerActive,
    owner,
    evidenceStatus,
    hasCurrentManualEvidence,
    hasCurrentCheckEvidence,
    currentCheckOutcomes,
    freshness: decodeFreshness(rawFreshness),
    evidenced: typeof evidenced === "boolean" ? evidenced : undefined,
  };
}

/** Counts controls on a page grouped by `RecordedEvidenceStatus`. */
export function countEvidenceStatuses(controls: readonly ScopeEvidenceControl[]) {
  let current = 0;
  let stale = 0;
  let earlierOnly = 0;
  let none = 0;
  for (const control of controls) {
    if (control.evidenceStatus === "current") current += 1;
    else if (control.evidenceStatus === "stale") stale += 1;
    else if (control.evidenceStatus === "earlier_only") earlierOnly += 1;
    else none += 1;
  }
  return { current, stale, earlierOnly, none };
}

/** Compare the loaded rows with the scope totals, including after pagination. */
export function checkOutcomesMatchScope(
  controls: readonly ScopeEvidenceControl[],
  expected: ScopeCheckOutcomes | undefined,
  complete: boolean,
): boolean {
  if (!expected) return controls.every((control) => control.currentCheckOutcomes === undefined);
  const outcomes = ["passed", "failed", "insufficientEvidence", "notApplicable", "notReported"] as const;
  const total = { passed: 0, failed: 0, insufficientEvidence: 0, notApplicable: 0, notReported: 0 };
  for (const { currentCheckOutcomes } of controls) {
    if (!currentCheckOutcomes
      || (currentCheckOutcomes.notApplicable === undefined) !== (expected.notApplicable === undefined)
      || (currentCheckOutcomes.notReported === undefined) !== (expected.notReported === undefined)) return false;
    for (const outcome of outcomes) total[outcome] += currentCheckOutcomes[outcome] ?? 0;
  }
  return outcomes.every((outcome) => {
    const scope = expected[outcome] ?? 0;
    return complete ? total[outcome] === scope : total[outcome] <= scope;
  });
}

/** Returns the Controls workspace URL for a scoped control revision. */
export function scopedControlHref(controlId: string, revision: number): string {
  return controlHref(controlId, revision);
}

/** Fetches and validates one page of scoped control evidence readiness. */
export async function listScopedControlEvidence(
  access: WorkspaceAccess,
  scopeEntryId: string,
  before: string | null,
  signal: AbortSignal,
): Promise<ControlEvidenceReadiness> {
  if (
    access.role !== "operator"
    || access.workspaceId === "demo"
    || !isProgramRecordId(scopeEntryId)
    || (before !== null && !isProgramRecordId(before))
  ) {
    throw new ControlScopeError();
  }

  const query: Query = before ? { scopeEntryId, before } : { scopeEntryId };
  const { payload, status } = await requestControlResponse(
    `${readinessPath}?${new URLSearchParams(query)}`,
    access,
    { signal },
  );
  if (status !== 200) {
    throw new ControlScopeError();
  }

  const scopeEntry = decodeScopeEntrySummary(payload.scopeEntry);
  if (scopeEntry.id !== scopeEntryId) {
    throw new ControlScopeError();
  }

  const { asOf, counts: rawCounts, controls: rawControls, nextBefore } = payload;
  if (!isIsoTimestamp(asOf) || !Array.isArray(rawControls) || rawControls.length > 30) {
    throw new ControlScopeError();
  }

  const counts = decodeCounts(rawCounts);
  const totalScoped = scopedTotal(counts);
  const rows = rawControls.map(decodeControl);

  let bound = before === null ? null : BigInt(before);
  for (const row of rows) {
    const id = BigInt(row.id);
    if (bound !== null && id >= bound) {
      throw new ControlScopeError();
    }
    bound = id;
  }

  if (nextBefore !== null && (!isProgramRecordId(nextBefore) || nextBefore !== rows.at(-1)?.id)) {
    throw new ControlScopeError();
  }
  if (!checkOutcomesMatchScope(rows, counts.currentCheckOutcomes, before === null && nextBefore === null)) {
    throw new ControlScopeError();
  }

  const pageCounts = countEvidenceStatuses(rows);
  if (
    pageCounts.current > counts.currentEvidence
    || pageCounts.stale > (counts.staleEvidence ?? 0)
    || pageCounts.earlierOnly > counts.earlierEvidenceOnly
    || pageCounts.none > counts.noEvidence
  ) {
    throw new ControlScopeError();
  }

  if (before === null) {
    if (nextBefore !== null && (rows.length === 0 || rows.length >= totalScoped)) {
      throw new ControlScopeError();
    }
    if (
      nextBefore === null
      && (
        rows.length !== totalScoped
        || pageCounts.current !== counts.currentEvidence
        || pageCounts.stale !== (counts.staleEvidence ?? 0)
        || pageCounts.earlierOnly !== counts.earlierEvidenceOnly
        || pageCounts.none !== counts.noEvidence
      )
    ) {
      throw new ControlScopeError();
    }
  }

  return {
    access: { workspaceId: access.workspaceId, memberId: access.memberId, role: access.role },
    scopeEntry,
    asOf,
    counts,
    controls: rows,
    nextBefore,
  };
}
