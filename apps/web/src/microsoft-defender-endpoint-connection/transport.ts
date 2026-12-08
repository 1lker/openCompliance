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

export type MicrosoftDefenderEndpointConnection = Schemas["MicrosoftDefenderEndpointConnection"];
export type MicrosoftDefenderEndpointRun = Schemas["MicrosoftDefenderEndpointRun"];
export type MicrosoftDefenderEndpointRunFailure = Schemas["MicrosoftDefenderEndpointRunFailure"];
export type MicrosoftDefenderEndpointRunTrigger = Schemas["MicrosoftDefenderEndpointRunTrigger"];
export type MicrosoftDefenderEndpointOutcome = Schemas["MicrosoftDefenderEndpointOutcome"];
export type MicrosoftDefenderEndpointCredentialSource = Schemas["MicrosoftDefenderEndpointCredentialSource"];
export type MicrosoftDefenderEndpointSchedule = Schemas["MicrosoftDefenderEndpointSchedule"];
export type MicrosoftDefenderEndpointPermission = Schemas["MicrosoftDefenderEndpointPermission"];
export type MicrosoftDefenderEndpointSettings = Schemas["MicrosoftDefenderEndpointSettings"];
export type MicrosoftDefenderEndpointAssessment = Schemas["MicrosoftDefenderEndpointAssessment"];
export type MicrosoftDefenderEndpointComputerResult = Schemas["MicrosoftDefenderEndpointComputerResult"];
export type MicrosoftDefenderEndpointComputerStanding = Schemas["MicrosoftDefenderEndpointComputerStanding"];
export type MicrosoftDefenderEndpointMatchedBy = Schemas["MicrosoftDefenderEndpointMatchedBy"];
export type MicrosoftDefenderEndpointUnmatchedComputer = Schemas["MicrosoftDefenderEndpointUnmatchedComputer"];
export type MicrosoftDefenderEndpointUnmatchedMachine = Schemas["MicrosoftDefenderEndpointUnmatchedMachine"];
export type DeviceRosterPlatform = Schemas["DeviceRosterPlatform"];

export const MICROSOFT_DEFENDER_ENDPOINT_PATH = "/api/connectors/microsoft-defender-endpoint";

function oneOf<T extends string>(values: readonly T[]) {
  const allowed: ReadonlySet<string> = new Set(values);
  return (value: unknown): value is T => typeof value === "string" && allowed.has(value);
}

const isOutcome = oneOf<MicrosoftDefenderEndpointOutcome>(["passed", "failed", "insufficient_evidence"]);
const isCoverage = oneOf<MicrosoftDefenderEndpointAssessment["coverage"]>(["complete", "partial", "unknown"]);
const isCredentialSource = oneOf<MicrosoftDefenderEndpointCredentialSource>(["client_secret", "client_certificate"]);
const isRunTrigger = oneOf<MicrosoftDefenderEndpointRunTrigger>(["scheduled", "manual"]);
const isRunFailure = oneOf<MicrosoftDefenderEndpointRunFailure>([
  "credential_unreadable",
  "not_rsa_key",
  "consent_missing",
  "token_refused",
  "rate_limited",
  "token_unavailable",
]);
const isPlatform = oneOf<DeviceRosterPlatform>([
  "macos",
  "windows",
  "linux",
  "ios",
  "ipados",
  "android",
  "chromeos",
  "other",
]);
const isMatchedBy = oneOf<MicrosoftDefenderEndpointMatchedBy>(["entra_device_id", "hostname"]);
const isComputerStanding = oneOf<MicrosoftDefenderEndpointComputerStanding>([
  "onboarded",
  "not_onboarded",
  "stale",
  "unmatched",
  "onboarding_unknown",
  "last_seen_unknown",
  "ambiguous",
  "no_match_key",
  "platform_unknown",
  "excluded",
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

function isNullableStrings(value: unknown): value is string[] | null {
  return value === null || isStrings(value);
}

function isSchedule(value: unknown): value is MicrosoftDefenderEndpointSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && isInterval(value.intervalHours)
  );
}

function isPermission(value: unknown): value is MicrosoftDefenderEndpointPermission {
  return isRecord(value)
    && typeof value.permission === "string"
    && typeof value.purpose === "string"
    && isNullableBoolean(value.granted);
}

function isSettings(value: unknown): value is MicrosoftDefenderEndpointSettings {
  return isRecord(value)
    && isNonNegativeSafeInteger(value.maxDaysSinceLastSeen)
    && isNullableStrings(value.excludedDeviceNames);
}

function isComputerResult(value: unknown): value is MicrosoftDefenderEndpointComputerResult {
  return isRecord(value)
    && typeof value.deviceId === "string"
    && isNullableString(value.name)
    && isNullableString(value.serialNumber)
    && isNullableString(value.entraDeviceId)
    && isPlatform(value.platform)
    && isNullableString(value.matchedMachineId)
    && (value.matchedBy === null || isMatchedBy(value.matchedBy))
    && isNullableString(value.onboardingStatus)
    && isNullableString(value.healthStatus)
    && isNullableTime(value.lastSeen)
    && isComputerStanding(value.standing)
    && typeof value.reason === "string";
}

function isUnmatchedComputer(value: unknown): value is MicrosoftDefenderEndpointUnmatchedComputer {
  return isRecord(value)
    && typeof value.deviceId === "string"
    && isNullableString(value.name)
    && isNullableString(value.serialNumber)
    && isNullableString(value.entraDeviceId)
    && isPlatform(value.platform);
}

function isUnmatchedMachine(value: unknown): value is MicrosoftDefenderEndpointUnmatchedMachine {
  return isRecord(value)
    && typeof value.machineId === "string"
    && isNullableString(value.computerDnsName)
    && isNullableString(value.aadDeviceId)
    && isNullableString(value.osPlatform)
    && isNullableString(value.onboardingStatus)
    && isNullableString(value.healthStatus)
    && isNullableTime(value.lastSeen);
}

function isAssessment(value: unknown): value is MicrosoftDefenderEndpointAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && isCoverage(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStrings(value.missingParameters)
    && isNullableString(value.rosterSource)
    && isNullableTime(value.rosterAsOf)
    && isNonNegativeSafeInteger(value.inScope)
    && isNonNegativeSafeInteger(value.onboarded)
    && isNonNegativeSafeInteger(value.notOnboarded)
    && isNonNegativeSafeInteger(value.stale)
    && isNonNegativeSafeInteger(value.unmatched)
    && isNonNegativeSafeInteger(value.undecided)
    && isNonNegativeSafeInteger(value.excluded)
    && Array.isArray(value.computers) && value.computers.every(isComputerResult)
    && Array.isArray(value.unmatchedComputers) && value.unmatchedComputers.every(isUnmatchedComputer)
    && Array.isArray(value.unmatchedMachines) && value.unmatchedMachines.every(isUnmatchedMachine);
}

function isRun(value: unknown): value is MicrosoftDefenderEndpointRun {
  return isRecord(value)
    && isRunTrigger(value.trigger)
    && isTime(value.startedAt)
    && isTime(value.finishedAt)
    && isOutcome(value.outcome)
    && (value.failure === null || isRunFailure(value.failure))
    && typeof value.checkId === "string"
    && isAssessment(value.assessment);
}

function decodeConnection(payload: unknown): MicrosoftDefenderEndpointConnection {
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
    || !Array.isArray(payload.permissions) || !payload.permissions.every(isPermission)
    || !isSettings(payload.settings)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid Microsoft Defender for Endpoint connection");
  }
  return payload as unknown as MicrosoftDefenderEndpointConnection;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

export async function loadMicrosoftDefenderEndpointConnection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<MicrosoftDefenderEndpointConnection> {
  return decodeConnection(await requestControlPayload(MICROSOFT_DEFENDER_ENDPOINT_PATH, access, { signal }));
}

/** Starts a run; the connection it answers shows the run in progress. */
export async function runMicrosoftDefenderEndpointCheck(
  access: WorkspaceAccess,
): Promise<MicrosoftDefenderEndpointConnection> {
  return decodeConnection(await post(access, `${MICROSOFT_DEFENDER_ENDPOINT_PATH}/runs`, {}));
}

/** Saves the workspace's schedule: on at an interval of 1 to 168 hours, or off. */
export async function scheduleMicrosoftDefenderEndpointCheck(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<MicrosoftDefenderEndpointConnection> {
  return decodeConnection(
    await post(access, `${MICROSOFT_DEFENDER_ENDPOINT_PATH}/schedule`, { intervalHours, enabled }),
  );
}
