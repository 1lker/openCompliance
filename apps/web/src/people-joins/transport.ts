import { isCheckStatus, isConnectorProvider, isCoverageReasons, type ConnectorHealth, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { ApiError } from "../shared/apiError";
import {
  isNonNegativeSafeInteger,
  isNullableString,
  isOneOf,
  isPositiveSafeInteger,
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
export type PeopleJoinsCheckCoverage = components["schemas"]["PeopleJoinsCheckCoverageSummary"];
export type PeopleJoinsRunResult = components["schemas"]["PeopleJoinsRunChecksResponse"];
export type PeopleJoinsImportReason = components["schemas"]["PeopleJoinsImportErrorReason"]["reason"];
export type PeopleJoinsImportKind = components["schemas"]["PeopleJoinsImportKind"];

export const PEOPLE_JOINS_PATH = "/api/people-joins";
const SCREENING_IMPORTS_PATH = `${PEOPLE_JOINS_PATH}/screening-imports`;
const TRAINING_IMPORTS_PATH = `${PEOPLE_JOINS_PATH}/training-imports`;
const RUNS_PATH = `${PEOPLE_JOINS_PATH}/runs`;

/** The CSV exports a training file can come from; the structured HR fields have no file. */
export type TrainingCsvSource = Exclude<components["schemas"]["PeopleJoinsTrainingSourceKind"], "hris_fields">;

/** A CSV file as the person chose it. The server reads and validates it: nothing here parses its content. */
export type PeopleJoinsImportFile = {
  file: File;
  /** Blank leaves the name to the server's default. */
  sourceName: string;
  /** Whether the export covers everyone it should; a partial one makes the checks read as insufficient evidence. */
  complete: boolean;
};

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

const IMPORT_KINDS = ["screening", "training"] as const satisfies readonly PeopleJoinsImportKind[];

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

const COVERAGES = ["complete", "partial", "unknown"] as const satisfies readonly components["schemas"]["ConnectorCoverage"][];

function isCheckCoverage(value: unknown): value is PeopleJoinsCheckCoverage {
  return isRecord(value)
    && typeof value.checkId === "string"
    && isCheckStatus(value.outcome)
    && isOneOf(COVERAGES, value.coverage)
    && isCoverageReasons(value.reasons);
}

function decodeRun(payload: Record<string, unknown>): PeopleJoinsRunResult {
  if (
    !isRecord(payload.access)
    || !isRunSummary(payload.run)
    || !isCheckCoverage(payload.backgroundCheck)
    || !isCheckCoverage(payload.trainingOnHire)
    || !isCheckCoverage(payload.trainingAnnual)
  ) {
    throw new Error("Invalid people joins run");
  }
  return payload as unknown as PeopleJoinsRunResult;
}

function decodeScreeningImport(payload: Record<string, unknown>): PeopleJoinsScreeningImportSummary {
  if (!isRecord(payload.access) || !isScreeningImport(payload.import)) throw new Error("Invalid screening import");
  return payload.import;
}

function decodeTrainingImport(payload: Record<string, unknown>): PeopleJoinsTrainingImportSummary {
  if (!isRecord(payload.access) || !isTrainingImport(payload.import)) throw new Error("Invalid training import");
  return payload.import;
}

function decodeStatus(payload: Record<string, unknown>): PeopleJoinsStatus {
  if (
    !isRecord(payload.access)
    || !isOneOf(HEALTH_STATES, payload.health)
    || !(payload.hrRosterSources === null || isHrRosterSources(payload.hrRosterSources))
    || !Array.isArray(payload.connectedHrProviders)
    || !payload.connectedHrProviders.every(isConnectorProvider)
    || !(payload.latestScreeningImport === null || isScreeningImport(payload.latestScreeningImport))
    || !(payload.latestTrainingImport === null || isTrainingImport(payload.latestTrainingImport))
    || !Array.isArray(payload.apiTrainingSnapshots)
    || !payload.apiTrainingSnapshots.every(isApiTrainingSnapshot)
    || !(payload.latestRun === null || isRunSummary(payload.latestRun))
    || !Array.isArray(payload.importsAfterLatestRun)
    || !payload.importsAfterLatestRun.every((kind) => isOneOf(IMPORT_KINDS, kind))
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

function uploadPath(path: string, upload: PeopleJoinsImportFile, extra: Record<string, string> = {}) {
  const query = new URLSearchParams(extra);
  const sourceName = upload.sourceName.trim();
  if (sourceName) query.set("sourceName", sourceName);
  query.set("fileName", upload.file.name);
  query.set("complete", String(upload.complete));
  return `${path}?${query}`;
}

function csvUpload(upload: PeopleJoinsImportFile): RequestInit {
  return { method: "POST", headers: { "Content-Type": "text/csv" }, body: upload.file };
}

/** Sends a screening CSV as chosen; the server validates it and refuses the whole file on its first bad row. */
export async function importPeopleJoinsScreening(
  access: WorkspaceAccess,
  upload: PeopleJoinsImportFile,
): Promise<PeopleJoinsScreeningImportSummary> {
  return decodeScreeningImport(await requestControlPayload(uploadPath(SCREENING_IMPORTS_PATH, upload), access, csvUpload(upload)));
}

/** Sends a training CSV as chosen, from the named export. */
export async function importPeopleJoinsTraining(
  access: WorkspaceAccess,
  upload: PeopleJoinsImportFile,
  sourceKind: TrainingCsvSource,
): Promise<PeopleJoinsTrainingImportSummary> {
  return decodeTrainingImport(
    await requestControlPayload(uploadPath(TRAINING_IMPORTS_PATH, upload, { sourceKind }), access, csvUpload(upload)),
  );
}

/** Evaluates the three checks on the latest roster and imports and records their results. */
export async function runPeopleJoinsChecks(access: WorkspaceAccess): Promise<PeopleJoinsRunResult> {
  return decodeRun(await requestControlPayload(RUNS_PATH, access, { method: "POST" }));
}

/** Every reason an import can be refused for; one only the server newly names is not read as a refusal. */
const IMPORT_REASONS: Record<PeopleJoinsImportReason, true> = {
  empty: true,
  payload_too_large: true,
  invalid_utf8: true,
  malformed_csv: true,
  ragged_row: true,
  missing_required_headers: true,
  duplicate_header: true,
  invalid_row: true,
  invalid_email: true,
  invalid_date: true,
  invalid_record_id: true,
  control_characters: true,
  field_too_long: true,
};

/** Why the server refused a file, and at which row where it names one; never any of the file's content. */
export type PeopleJoinsImportRefusal = { reason: PeopleJoinsImportReason; row: number | null };

/** The refusal in a failed import: its reason and row, or undefined when the failure is any other. */
export function importRefusal(failure: unknown): PeopleJoinsImportRefusal | undefined {
  if (!(failure instanceof ApiError) || failure.status !== 400 || failure.code !== "people_joins_import_invalid") return undefined;
  const detail = isRecord(failure.payload) ? failure.payload.detail : undefined;
  if (!isRecord(detail) || typeof detail.reason !== "string" || !Object.hasOwn(IMPORT_REASONS, detail.reason)) return undefined;
  return {
    reason: detail.reason as PeopleJoinsImportReason,
    row: isPositiveSafeInteger(detail.row) ? detail.row : null,
  };
}

/** One supporting line naming which local HR roster and import sources People joins currently reads. */
export function peopleJoinsSummary(status: PeopleJoinsStatus): string | undefined {
  const parts: string[] = [];
  if (status.hrRosterSources) parts.push(`${status.hrRosterSources.sourceLabel} roster`);
  if (status.latestScreeningImport) parts.push("screening import");
  if (status.latestTrainingImport || status.apiTrainingSnapshots.length > 0) parts.push("training records");
  return parts.length > 0 ? parts.join(" · ") : undefined;
}
