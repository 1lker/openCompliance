import { isCheckStatus, isConnectorProvider, type ConnectorHealth, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import {
  isNonNegativeSafeInteger,
  isNullableString,
  isOneOf,
  isRecord,
  isTimestamp,
} from "../shared/decoders";

type PeopleJoinsStatusResponse =
  paths["/api/people-joins"]["get"]["responses"][200]["content"]["application/json"];

export type PeopleJoinsStatus = PeopleJoinsStatusResponse;
export type PeopleJoinsHrRosterSourcesSummary = components["schemas"]["PeopleJoinsHrRosterSourcesSummary"];
export type PeopleJoinsScreeningImportSummary = components["schemas"]["PeopleJoinsScreeningImportSummary"];
export type PeopleJoinsTrainingImportSummary = components["schemas"]["PeopleJoinsTrainingImportSummary"];
export type PeopleJoinsApiTrainingSnapshotSummary = components["schemas"]["PeopleJoinsApiTrainingSnapshotSummary"];
export type PeopleJoinsRunSummary = components["schemas"]["PeopleJoinsRunSummary"];
export type PeopleJoinsRunOutcomes = components["schemas"]["PeopleJoinsRunOutcomes"];

export const PEOPLE_JOINS_PATH = "/api/people-joins";

const HEALTH_STATES = [
  "not_configured",
  "configured",
  "verified",
  "degraded",
  "revoked",
] as const satisfies readonly ConnectorHealth[];

const SCREENING_SOURCE_KINDS = [
  "screening_csv",
  "hris_fields",
] as const satisfies readonly components["schemas"]["PeopleJoinsScreeningSourceKind"][];

const TRAINING_SOURCE_KINDS = [
  "knowbe4_csv",
  "hris_training_csv",
  "hris_fields",
] as const satisfies readonly components["schemas"]["PeopleJoinsTrainingSourceKind"][];

function isHrRosterSources(value: unknown): value is PeopleJoinsHrRosterSourcesSummary {
  return isRecord(value)
    && Array.isArray(value.providers) && value.providers.every(isConnectorProvider)
    && typeof value.sourceLabel === "string"
    && isTimestamp(value.asOf)
    && typeof value.complete === "boolean"
    && isNonNegativeSafeInteger(value.peopleCount)
    && isNonNegativeSafeInteger(value.conflictCount);
}

function isScreeningImport(value: unknown): value is PeopleJoinsScreeningImportSummary {
  return isRecord(value)
    && typeof value.id === "string"
    && isOneOf(SCREENING_SOURCE_KINDS, value.sourceKind)
    && typeof value.sourceName === "string"
    && isNullableString(value.fileName)
    && typeof value.sourceSha256 === "string"
    && typeof value.complete === "boolean"
    && isNonNegativeSafeInteger(value.recordCount)
    && typeof value.importedByMemberId === "string"
    && isTimestamp(value.importedAt);
}

function isTrainingImport(value: unknown): value is PeopleJoinsTrainingImportSummary {
  return isRecord(value)
    && typeof value.id === "string"
    && isOneOf(TRAINING_SOURCE_KINDS, value.sourceKind)
    && typeof value.sourceName === "string"
    && isNullableString(value.fileName)
    && typeof value.sourceSha256 === "string"
    && typeof value.complete === "boolean"
    && isNonNegativeSafeInteger(value.recordCount)
    && typeof value.importedByMemberId === "string"
    && isTimestamp(value.importedAt);
}

function isApiTrainingSnapshot(value: unknown): value is PeopleJoinsApiTrainingSnapshotSummary {
  return isRecord(value)
    && isConnectorProvider(value.provider)
    && isTimestamp(value.asOf)
    && typeof value.complete === "boolean"
    && isNonNegativeSafeInteger(value.recordCount);
}

function isRunOutcomes(value: unknown): value is PeopleJoinsRunOutcomes {
  return isRecord(value)
    && isCheckStatus(value.backgroundCheck)
    && isCheckStatus(value.trainingOnHire)
    && isCheckStatus(value.trainingAnnual);
}

function isRunSummary(value: unknown): value is PeopleJoinsRunSummary {
  return isRecord(value)
    && typeof value.id === "string"
    && typeof value.requestedByMemberId === "string"
    && isTimestamp(value.startedAt)
    && isTimestamp(value.finishedAt)
    && typeof value.complete === "boolean"
    && isNullableString(value.backgroundCheckId)
    && isNullableString(value.trainingOnHireCheckId)
    && isNullableString(value.trainingAnnualCheckId)
    && isRunOutcomes(value.outcomes);
}

function decodeStatus(payload: Record<string, unknown>): PeopleJoinsStatus {
  if (
    !isRecord(payload.access)
    || !isOneOf(HEALTH_STATES, payload.health)
    || !(payload.hrRosterSources === null || isHrRosterSources(payload.hrRosterSources))
    || !(payload.latestScreeningImport === null || isScreeningImport(payload.latestScreeningImport))
    || !(payload.latestTrainingImport === null || isTrainingImport(payload.latestTrainingImport))
    || !Array.isArray(payload.apiTrainingSnapshots)
    || !payload.apiTrainingSnapshots.every(isApiTrainingSnapshot)
    || !(payload.latestRun === null || isRunSummary(payload.latestRun))
    || typeof payload.setupNote !== "string"
  ) {
    throw new Error("Invalid people joins status");
  }
  return payload as unknown as PeopleJoinsStatus;
}

export async function loadPeopleJoinsStatus(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<PeopleJoinsStatus> {
  return decodeStatus(await requestControlPayload(PEOPLE_JOINS_PATH, access, { signal }));
}

/** One supporting line naming which local HR roster and import sources People joins currently reads. */
export function peopleJoinsSummary(status: PeopleJoinsStatus): string | undefined {
  const parts: string[] = [];
  if (status.hrRosterSources) parts.push(`${status.hrRosterSources.sourceLabel} roster`);
  if (status.latestScreeningImport) parts.push("screening import");
  if (status.latestTrainingImport || status.apiTrainingSnapshots.length > 0) parts.push("training records");
  return parts.length > 0 ? parts.join(" · ") : undefined;
}
