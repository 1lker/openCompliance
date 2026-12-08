import {
  isConnectorHealth,
  isCoverageReasons,
  isNonNegativeSafeInteger,
  isRecord,
  type WorkspaceAccess,
} from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isInterval } from "../github-schedule/ScheduleDrawer";

type Schemas = components["schemas"];

export type IntuneConnection = Schemas["IntuneConnection"];
export type IntuneRun = Schemas["IntuneRun"];
export type IntuneRunFailure = Schemas["IntuneRunFailure"];
export type IntuneRunTrigger = Schemas["IntuneRunTrigger"];
export type IntuneOutcome = Schemas["IntuneOutcome"];
export type IntuneCredentialSource = Schemas["IntuneCredentialSource"];
export type IntuneSchedule = Schemas["IntuneSchedule"];
export type IntuneTestView = Schemas["IntuneTestView"];
export type IntunePermissionStatus = Schemas["IntunePermissionStatus"];
export type IntuneAllParameters = Schemas["IntuneAllParameters"];
export type IntuneDiskEncryptionParameters = Schemas["IntuneDiskEncryptionParameters"];
export type IntuneAntimalwarePolicyParameters = Schemas["IntuneAntimalwarePolicyParameters"];
export type IntuneDefenderProtectionParameters = Schemas["IntuneDefenderProtectionParameters"];
export type IntuneDiskEncryptionAssessment = Schemas["IntuneDiskEncryptionAssessment"];
export type IntuneAntimalwarePolicyAssessment = Schemas["IntuneAntimalwarePolicyAssessment"];
export type IntuneDefenderProtectionAssessment = Schemas["IntuneDefenderProtectionAssessment"];
export type IntuneDiskEncryptionDeviceResult = Schemas["IntuneDiskEncryptionDeviceResult"];
export type IntuneAntimalwareDeviceResult = Schemas["IntuneAntimalwareDeviceResult"];
export type IntuneDefenderDeviceResult = Schemas["IntuneDefenderDeviceResult"];
export type IntuneDiskEncryptionStanding = Schemas["IntuneDiskEncryptionStanding"];
export type IntuneAntimalwareStanding = Schemas["IntuneAntimalwareStanding"];
export type IntuneDefenderStanding = Schemas["IntuneDefenderStanding"];
export type IntuneOwnerType = Schemas["IntuneOwnerType"];
export type IntunePlatform = Schemas["IntunePlatform"];

export const INTUNE_PATH = "/api/connectors/intune";

function oneOf<T extends string>(values: readonly T[]) {
  const allowed: ReadonlySet<string> = new Set(values);
  return (value: unknown): value is T => typeof value === "string" && allowed.has(value);
}

const isOutcome = oneOf<IntuneOutcome>(["passed", "failed", "insufficient_evidence"]);
const isCoverage = oneOf<IntuneDiskEncryptionAssessment["coverage"]>(["complete", "partial", "unknown"]);
const isCredentialSource = oneOf<IntuneCredentialSource>(["client_secret", "client_certificate"]);
const isRunFailure = oneOf<IntuneRunFailure>(["unreadable", "not_rsa_key", "refused", "unavailable"]);
const isRunTrigger = oneOf<IntuneRunTrigger>(["scheduled", "manual"]);
const isOwnerType = oneOf<IntuneOwnerType>(["company", "personal", "unknown"]);
const isPlatform = oneOf<IntunePlatform>(["windows", "macos", "ios", "ipados", "android", "linux"]);
const isDiskEncryptionStanding = oneOf<IntuneDiskEncryptionStanding>([
  "encrypted",
  "not_encrypted",
  "encryption_unknown",
  "sync_stale",
  "owner_type_unknown",
  "platform_unknown",
  "not_decided",
  "out_of_scope",
]);
const isAntimalwareStanding = oneOf<IntuneAntimalwareStanding>([
  "compliant",
  "non_compliant",
  "not_assigned",
  "status_stale",
  "status_undecided",
  "owner_type_unknown",
  "platform_unknown",
  "not_decided",
  "out_of_scope",
]);
const isDefenderStanding = oneOf<IntuneDefenderStanding>([
  "protected",
  "protection_off",
  "protection_state_missing",
  "protection_fields_unknown",
  "report_stale",
  "owner_type_unknown",
  "platform_unknown",
  "not_decided",
  "out_of_scope",
]);

function isStrings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isNullableTime(value: unknown): value is string | null {
  return value === null || isTime(value);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isNullableBoolean(value: unknown): value is boolean | null {
  return value === null || typeof value === "boolean";
}

function isNullableOutcome(value: unknown): value is IntuneOutcome | null {
  return value === null || isOutcome(value);
}

function isNullableDays(value: unknown): value is number | null {
  return value === null || isNonNegativeSafeInteger(value);
}

function isNullableOwnerTypes(value: unknown): value is IntuneOwnerType[] | null {
  return value === null || (Array.isArray(value) && value.every(isOwnerType));
}

function isNullablePlatforms(value: unknown): value is IntunePlatform[] | null {
  return value === null || (Array.isArray(value) && value.every(isPlatform));
}

function isNullableStrings(value: unknown): value is string[] | null {
  return value === null || isStrings(value);
}

function isSchedule(value: unknown): value is IntuneSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && isInterval(value.intervalHours)
  );
}

function isTestView(value: unknown): value is IntuneTestView {
  return isRecord(value)
    && typeof value.ruleId === "string"
    && typeof value.title === "string"
    && isStrings(value.permissions);
}

function isPermissionStatus(value: unknown): value is IntunePermissionStatus {
  return isRecord(value)
    && typeof value.permission === "string"
    && typeof value.unlocks === "string"
    && typeof value.licence === "string"
    && isNullableBoolean(value.granted);
}

function isAllParameters(value: unknown): value is IntuneAllParameters {
  if (!isRecord(value)) return false;
  const { diskEncryption, antimalwarePolicy, defenderProtectionState } = value;
  const diskOk = isRecord(diskEncryption)
    && isStrings(diskEncryption.excludedDeviceIds)
    && isNullableOwnerTypes(diskEncryption.includedOwnerTypes)
    && isNullablePlatforms(diskEncryption.includedPlatforms)
    && isNullableDays(diskEncryption.maxDaysSinceLastSync);
  const antimalwareOk = isRecord(antimalwarePolicy)
    && isStrings(antimalwarePolicy.excludedDeviceIds)
    && isNullableOwnerTypes(antimalwarePolicy.includedOwnerTypes)
    && isNullableDays(antimalwarePolicy.maxDaysSinceLastSync)
    && isNullableStrings(antimalwarePolicy.selectedCompliancePolicyIds);
  const defenderOk = isRecord(defenderProtectionState)
    && isStrings(defenderProtectionState.excludedDeviceIds)
    && isNullableOwnerTypes(defenderProtectionState.includedOwnerTypes)
    && isNullableDays(defenderProtectionState.maxDaysSinceLastSync);
  return diskOk && antimalwareOk && defenderOk;
}

function isDiskEncryptionDevice(value: unknown): value is IntuneDiskEncryptionDeviceResult {
  return isRecord(value)
    && typeof value.id === "string"
    && isNullableString(value.deviceName)
    && isNullableString(value.serialNumber)
    && isNullableString(value.operatingSystem)
    && isNullableString(value.osVersion)
    && isNullableBoolean(value.isEncrypted)
    && isNullableString(value.userPrincipalName)
    && isNullableTime(value.lastSyncDateTime)
    && isNullableString(value.managedDeviceOwnerType)
    && isDiskEncryptionStanding(value.standing)
    && isNullableOutcome(value.outcome)
    && typeof value.reason === "string";
}

function isAntimalwareDevice(value: unknown): value is IntuneAntimalwareDeviceResult {
  return isRecord(value)
    && typeof value.id === "string"
    && isNullableString(value.deviceName)
    && isNullableString(value.serialNumber)
    && isNullableString(value.operatingSystem)
    && isNullableString(value.osVersion)
    && isNullableString(value.userPrincipalName)
    && isNullableTime(value.lastSyncDateTime)
    && isNullableTime(value.lastReportedDateTime)
    && isNullableString(value.policyStatus)
    && isAntimalwareStanding(value.standing)
    && isNullableOutcome(value.outcome)
    && typeof value.reason === "string";
}

function isDefenderDevice(value: unknown): value is IntuneDefenderDeviceResult {
  return isRecord(value)
    && typeof value.id === "string"
    && isNullableString(value.deviceName)
    && isNullableString(value.serialNumber)
    && isNullableString(value.operatingSystem)
    && isNullableString(value.osVersion)
    && isNullableString(value.userPrincipalName)
    && isNullableBoolean(value.malwareProtectionEnabled)
    && isNullableBoolean(value.realTimeProtectionEnabled)
    && isNullableBoolean(value.tamperProtectionEnabled)
    && isNullableBoolean(value.signatureUpdateOverdue)
    && isNullableBoolean(value.quickScanOverdue)
    && isNullableString(value.productStatus)
    && isNullableString(value.signatureVersion)
    && isNullableTime(value.lastReportedDateTime)
    && isDefenderStanding(value.standing)
    && isNullableOutcome(value.outcome)
    && typeof value.reason === "string";
}

function isDiskEncryptionAssessment(value: unknown): value is IntuneDiskEncryptionAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.reason === "string"
    && isCoverage(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStrings(value.missingParameters)
    && isNonNegativeSafeInteger(value.inScope)
    && isNonNegativeSafeInteger(value.encrypted)
    && isNonNegativeSafeInteger(value.notEncrypted)
    && isNonNegativeSafeInteger(value.undecided)
    && Array.isArray(value.devices) && value.devices.every(isDiskEncryptionDevice);
}

function isAntimalwareAssessment(value: unknown): value is IntuneAntimalwarePolicyAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.reason === "string"
    && isCoverage(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStrings(value.missingParameters)
    && isStrings(value.missingPolicyIds)
    && isNonNegativeSafeInteger(value.inScope)
    && isNonNegativeSafeInteger(value.compliant)
    && isNonNegativeSafeInteger(value.nonCompliant)
    && isNonNegativeSafeInteger(value.undecided)
    && Array.isArray(value.devices) && value.devices.every(isAntimalwareDevice);
}

function isDefenderAssessment(value: unknown): value is IntuneDefenderProtectionAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.reason === "string"
    && isCoverage(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStrings(value.missingParameters)
    && isNonNegativeSafeInteger(value.inScope)
    && isNonNegativeSafeInteger(value.protected)
    && isNonNegativeSafeInteger(value.unprotected)
    && isNonNegativeSafeInteger(value.undecided)
    && Array.isArray(value.devices) && value.devices.every(isDefenderDevice);
}

function isRun(value: unknown): value is IntuneRun {
  return isRecord(value)
    && isRunTrigger(value.trigger)
    && isTime(value.startedAt)
    && isTime(value.finishedAt)
    && isOutcome(value.outcome)
    && typeof value.complete === "boolean"
    && (value.failure === null || isRunFailure(value.failure))
    && typeof value.checkId === "string"
    && isDiskEncryptionAssessment(value.diskEncryption)
    && isAntimalwareAssessment(value.antimalwarePolicy)
    && isDefenderAssessment(value.defenderProtectionState);
}

function decodeConnection(payload: unknown): IntuneConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.tenantId)
    || !isNullableString(payload.clientId)
    || !(payload.credentialSource === null || isCredentialSource(payload.credentialSource))
    || !isConnectorHealth(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTime(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.tests) || !payload.tests.every(isTestView)
    || !Array.isArray(payload.permissions) || !payload.permissions.every(isPermissionStatus)
    || !isAllParameters(payload.parameters)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid Microsoft Intune connection");
  }
  return payload as unknown as IntuneConnection;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

export async function loadIntuneConnection(access: WorkspaceAccess, signal: AbortSignal): Promise<IntuneConnection> {
  return decodeConnection(await requestControlPayload(INTUNE_PATH, access, { signal }));
}

/** Starts a run; the connection it answers shows the run in progress. */
export async function runIntuneChecks(access: WorkspaceAccess): Promise<IntuneConnection> {
  return decodeConnection(await post(access, `${INTUNE_PATH}/runs`, {}));
}

/** Saves the workspace's schedule: on at an interval of 1 to 168 hours, or off. */
export async function scheduleIntuneChecks(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<IntuneConnection> {
  return decodeConnection(await post(access, `${INTUNE_PATH}/schedule`, { intervalHours, enabled }));
}
