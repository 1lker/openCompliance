import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import { sameMemberScope } from "../shared/access";
import { ApiError, readApiError } from "../shared/apiError";
import { isNonNegativeSafeInteger, isNullableTimestamp, isOptionalString, isRecord, isTimestamp } from "../shared/decoders";

export type InstallationMode = components["schemas"]["InstallationMode"];
export type ConfirmableInstallationMode = components["schemas"]["ConfirmableInstallationMode"];
export type InstallationIdentity = components["schemas"]["InstallationIdentity"];
export type RecoveryDatabaseState = components["schemas"]["RecoveryDatabaseState"];
export type RecoveryTransientSignIn = components["schemas"]["RecoveryTransientSignIn"];
export type RecoveryPrivateEvidence = components["schemas"]["RecoveryPrivateEvidence"];
export type RecoveryEncryptionSecret = components["schemas"]["RecoveryEncryptionSecret"];
export type RecoveryVerificationReport = components["schemas"]["RecoveryVerificationReport"];
export type RestoreDrill = components["schemas"]["RestoreDrill"];
export type RestoreDrillPage = Pick<components["schemas"]["RestoreDrillPage"], "drills" | "nextBefore">;
export type RecordRestoreDrillInput = Omit<
  components["schemas"]["RecordRestoreDrill"],
  "workspaceId" | "memberId" | "requestId"
>;
export type ControlRestoreDrillLink = components["schemas"]["ControlRestoreDrillLink"];

export const INSTALLATION_IDENTITY_PATH = "/api/installation/identity";
export const RESTORE_DRILLS_PATH = "/api/recovery/drills";

const INSTALLATION_MODES: ReadonlySet<string> = new Set<InstallationMode>(["production", "drill", "unconfirmed"]);
const DATABASE_STATES: ReadonlySet<string> = new Set<RecoveryDatabaseState>([
  "unavailable", "empty", "pending", "incompatible", "current",
]);
const TRANSIENT_SIGN_IN_STATES: ReadonlySet<string> = new Set<RecoveryTransientSignIn>([
  "absent", "present", "not_checked",
]);
const PRIVATE_EVIDENCE_STATES: ReadonlySet<string> = new Set<RecoveryPrivateEvidence>([
  "verified", "not_referenced", "store_required", "invalid_store", "unverified", "not_checked",
]);
const ENCRYPTION_SECRET_STATES: ReadonlySet<string> = new Set<RecoveryEncryptionSecret>([
  "verified", "not_referenced", "secret_required", "invalid_secret", "unverified", "not_checked",
]);

export class RecoveryScopeError extends Error {
  constructor() {
    super("Recovery response does not match the active workspace session");
    this.name = "RecoveryScopeError";
  }
}

export function isRecoveryScopeFailure(failure: unknown): boolean {
  return failure instanceof RecoveryScopeError
    || (failure instanceof ApiError && [401, 403, 404].includes(failure.status));
}

function requireScope(payload: unknown, access: WorkspaceAccess): Record<string, unknown> {
  if (!isRecord(payload) || payload.access === undefined) {
    throw new RecoveryScopeError();
  }
  let responseAccess: WorkspaceAccess;
  try {
    responseAccess = decodeWorkspaceAccess(payload.access);
  } catch {
    throw new RecoveryScopeError();
  }
  if (!sameMemberScope(responseAccess, access)) {
    throw new RecoveryScopeError();
  }
  return payload;
}

async function requestRecoveryPayload(
  path: string,
  access: WorkspaceAccess,
  options: RequestInit = {},
): Promise<Record<string, unknown>> {
  const response = await fetch(path, { ...options, cache: "no-store" });
  if (!response.ok) {
    throw await readApiError(response, { includePayload: true });
  }
  const payload: unknown = await response.json().catch(() => undefined);
  return requireScope(payload, access);
}

function hasOptionalTimestamp(value: unknown): value is string | null | undefined {
  return value === undefined || isNullableTimestamp(value);
}

function decodeInstallationIdentity(value: unknown): InstallationIdentity {
  if (
    !isRecord(value)
    || typeof value.mode !== "string"
    || !INSTALLATION_MODES.has(value.mode)
    || typeof value.collectionPaused !== "boolean"
    || !hasOptionalTimestamp(value.restoredFromBackupAt)
    || !isOptionalString(value.sourceBackupDigest)
    || !hasOptionalTimestamp(value.restoredAt)
    || !hasOptionalTimestamp(value.confirmedAt)
    || !isOptionalString(value.confirmedBy)
  ) {
    throw new Error("Invalid installation identity payload");
  }
  return {
    mode: value.mode as InstallationMode,
    collectionPaused: value.collectionPaused,
    ...(value.restoredFromBackupAt !== undefined ? { restoredFromBackupAt: value.restoredFromBackupAt } : {}),
    ...(value.sourceBackupDigest !== undefined ? { sourceBackupDigest: value.sourceBackupDigest } : {}),
    ...(value.restoredAt !== undefined ? { restoredAt: value.restoredAt } : {}),
    ...(value.confirmedAt !== undefined ? { confirmedAt: value.confirmedAt } : {}),
    ...(value.confirmedBy !== undefined ? { confirmedBy: value.confirmedBy } : {}),
  };
}

function decodeVerificationReport(value: unknown): RecoveryVerificationReport {
  if (
    !isRecord(value)
    || typeof value.database !== "string"
    || !DATABASE_STATES.has(value.database)
    || typeof value.transientSignIn !== "string"
    || !TRANSIENT_SIGN_IN_STATES.has(value.transientSignIn)
    || typeof value.privateEvidence !== "string"
    || !PRIVATE_EVIDENCE_STATES.has(value.privateEvidence)
    || (value.encryptionSecret !== undefined
      && value.encryptionSecret !== null
      && (typeof value.encryptionSecret !== "string" || !ENCRYPTION_SECRET_STATES.has(value.encryptionSecret)))
  ) {
    throw new Error("Invalid restore drill verification report");
  }
  return {
    database: value.database as RecoveryDatabaseState,
    transientSignIn: value.transientSignIn as RecoveryTransientSignIn,
    privateEvidence: value.privateEvidence as RecoveryPrivateEvidence,
    ...(value.encryptionSecret !== undefined && value.encryptionSecret !== null
      ? { encryptionSecret: value.encryptionSecret as RecoveryEncryptionSecret }
      : {}),
  };
}

function decodeRestoreDrill(value: unknown): RestoreDrill {
  if (
    !isRecord(value)
    || typeof value.id !== "string"
    || value.id.length === 0
    || !isTimestamp(value.performedAt)
    || typeof value.performedByMemberId !== "string"
    || !isPersonOf(value.performedBy, value.performedByMemberId)
    || typeof value.sourceBackupDigest !== "string"
    || value.sourceBackupDigest.length === 0
    || typeof value.verifyRecoveryPassed !== "boolean"
    || !isNonNegativeSafeInteger(value.durationSeconds)
    || !isOptionalString(value.notes)
    || !isTimestamp(value.recordedAt)
  ) {
    throw new Error("Invalid restore drill payload");
  }
  return {
    id: value.id,
    performedAt: value.performedAt,
    performedByMemberId: value.performedByMemberId,
    performedBy: value.performedBy,
    sourceBackupDigest: value.sourceBackupDigest,
    verifyRecoveryPassed: value.verifyRecoveryPassed,
    verifyRecoveryReport: decodeVerificationReport(value.verifyRecoveryReport),
    durationSeconds: value.durationSeconds,
    ...(value.notes !== undefined ? { notes: value.notes } : {}),
    recordedAt: value.recordedAt,
  };
}

function decodeControlRestoreDrillLink(value: unknown): ControlRestoreDrillLink {
  if (
    !isRecord(value)
    || typeof value.id !== "string"
    || value.id.length === 0
    || typeof value.restoreDrillId !== "string"
    || value.restoreDrillId.length === 0
    || !isNonNegativeSafeInteger(value.controlRevision)
    || !isTimestamp(value.attachedAt)
    || typeof value.attachedByMemberId !== "string"
    || !isPersonOf(value.attachedBy, value.attachedByMemberId)
    || !isTimestamp(value.performedAt)
    || typeof value.performedByMemberId !== "string"
    || !isPersonOf(value.performedBy, value.performedByMemberId)
    || typeof value.sourceBackupDigest !== "string"
    || typeof value.verifyRecoveryPassed !== "boolean"
    || !isNonNegativeSafeInteger(value.durationSeconds)
    || !isOptionalString(value.notes)
    || !isTimestamp(value.recordedAt)
  ) {
    throw new Error("Invalid control restore drill attachment payload");
  }
  return {
    id: value.id,
    restoreDrillId: value.restoreDrillId,
    controlRevision: value.controlRevision,
    attachedAt: value.attachedAt,
    attachedByMemberId: value.attachedByMemberId,
    attachedBy: value.attachedBy,
    performedAt: value.performedAt,
    performedByMemberId: value.performedByMemberId,
    performedBy: value.performedBy,
    sourceBackupDigest: value.sourceBackupDigest,
    verifyRecoveryPassed: value.verifyRecoveryPassed,
    verifyRecoveryReport: decodeVerificationReport(value.verifyRecoveryReport),
    durationSeconds: value.durationSeconds,
    ...(value.notes !== undefined ? { notes: value.notes } : {}),
    recordedAt: value.recordedAt,
  };
}

/** Reads the installation's current identity and collection pause state (administrator only). */
export async function loadInstallationIdentity(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<InstallationIdentity> {
  const payload = await requestRecoveryPayload(INSTALLATION_IDENTITY_PATH, access, { signal });
  return decodeInstallationIdentity(payload.identity);
}

/** Confirms a restored installation as either `production` or `drill` (administrator only). */
export async function confirmInstallationIdentity(
  access: WorkspaceAccess,
  mode: ConfirmableInstallationMode,
  signal?: AbortSignal,
): Promise<InstallationIdentity> {
  const body: components["schemas"]["ConfirmInstallationIdentity"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    mode,
  };
  const payload = await requestRecoveryPayload(INSTALLATION_IDENTITY_PATH, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  return decodeInstallationIdentity(payload.identity);
}

/** Lists one cursor page of workspace restore drills, newest first. */
export async function listRestoreDrills(
  access: WorkspaceAccess,
  before: string | null,
  signal: AbortSignal,
): Promise<RestoreDrillPage> {
  const path = before
    ? `${RESTORE_DRILLS_PATH}?${new URLSearchParams({ before })}`
    : RESTORE_DRILLS_PATH;
  const payload = await requestRecoveryPayload(path, access, { signal });
  if (
    !Array.isArray(payload.drills)
    || (payload.nextBefore !== null && typeof payload.nextBefore !== "string")
  ) {
    throw new Error("Invalid restore drills page");
  }
  return {
    drills: payload.drills.map(decodeRestoreDrill),
    nextBefore: payload.nextBefore,
  };
}

/** Reads one restore drill record by ID (used when deep-linking to a peek not on page 1). */
export async function readRestoreDrill(
  access: WorkspaceAccess,
  drillId: string,
  signal: AbortSignal,
): Promise<RestoreDrill> {
  const payload = await requestRecoveryPayload(
    `${RESTORE_DRILLS_PATH}/${encodeURIComponent(drillId)}`,
    access,
    { signal },
  );
  return decodeRestoreDrill(payload.drill);
}

/** Records a completed backup restore verification drill (administrator only). */
export async function recordRestoreDrill(
  access: WorkspaceAccess,
  input: RecordRestoreDrillInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<RestoreDrill> {
  const body: components["schemas"]["RecordRestoreDrill"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ...input,
  };
  const payload = await requestRecoveryPayload(RESTORE_DRILLS_PATH, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  return decodeRestoreDrill(payload.drill);
}

/** Attaches a recorded restore drill to a control as evidence. */
export async function attachRestoreDrillToControl(
  access: WorkspaceAccess,
  controlId: string,
  restoreDrillId: string,
  signal?: AbortSignal,
): Promise<ControlRestoreDrillLink> {
  const body: components["schemas"]["AttachRestoreDrill"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    restoreDrillId,
  };
  const payload = await requestRecoveryPayload(
    `/api/controls/${encodeURIComponent(controlId)}/restore-drills`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  return decodeControlRestoreDrillLink(payload.link);
}
