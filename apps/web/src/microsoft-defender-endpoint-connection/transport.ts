import {
  isConnectorHealth,
  isCoverageReasons,
  type WorkspaceAccess,
} from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isInterval } from "../github-schedule/ScheduleDrawer";
import {
  isNonNegativeSafeInteger,
  isNullableBoolean,
  isNullableString,
  isNullableTimestamp,
  isOneOf,
  isRecord,
  isStringArray,
  isTimestamp,
} from "../shared/decoders";

type Schemas = components["schemas"];

export type MicrosoftDefenderEndpointConnection = Schemas["MicrosoftDefenderEndpointConnection"];
export type MicrosoftDefenderEndpointRun = Schemas["MicrosoftDefenderEndpointRun"];
export type MicrosoftDefenderEndpointRunFailure = Schemas["MicrosoftDefenderEndpointRunFailure"];
export type MicrosoftDefenderEndpointRunTrigger = Schemas["MicrosoftDefenderEndpointRunTrigger"];
export type MicrosoftDefenderEndpointSourceError = Schemas["MicrosoftDefenderEndpointSourceError"];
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

const OUTCOMES: ReadonlySet<MicrosoftDefenderEndpointOutcome> = new Set([
  "passed",
  "failed",
  "insufficient_evidence",
]);
const COVERAGES: ReadonlySet<MicrosoftDefenderEndpointAssessment["coverage"]> = new Set([
  "complete",
  "partial",
  "unknown",
]);
const CREDENTIAL_SOURCES: ReadonlySet<MicrosoftDefenderEndpointCredentialSource> = new Set([
  "client_secret",
  "client_certificate",
]);
const RUN_TRIGGERS: ReadonlySet<MicrosoftDefenderEndpointRunTrigger> = new Set(["scheduled", "manual"]);
const RUN_FAILURES: ReadonlySet<MicrosoftDefenderEndpointRunFailure> = new Set([
  "credential_unreadable",
  "not_rsa_key",
  "consent_missing",
  "token_refused",
  "rate_limited",
  "token_unavailable",
]);
const SOURCE_ERRORS: ReadonlySet<MicrosoftDefenderEndpointSourceError> = new Set([
  "authentication",
  "consent_missing",
  "unauthorized",
  "permission_denied",
  "wrong_audience",
  "no_machines_in_retention",
  "out_of_licence",
  "endpoint_not_found",
  "rate_limited",
  "pagination_gap",
  "unavailable",
  "invalid_response",
  "response_too_large",
]);
const PLATFORMS: ReadonlySet<DeviceRosterPlatform> = new Set([
  "macos",
  "windows",
  "linux",
  "ios",
  "ipados",
  "android",
  "chromeos",
  "other",
]);
const MATCHED_BY: ReadonlySet<MicrosoftDefenderEndpointMatchedBy> = new Set(["entra_device_id", "hostname"]);
const COMPUTER_STANDINGS: ReadonlySet<MicrosoftDefenderEndpointComputerStanding> = new Set([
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

function isNullableStrings(value: unknown): value is string[] | null {
  return value === null || isStringArray(value);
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
    && typeof value.optional === "boolean"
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
    && isOneOf(PLATFORMS, value.platform)
    && isNullableString(value.matchedMachineId)
    && (value.matchedBy === null || isOneOf(MATCHED_BY, value.matchedBy))
    && isNullableString(value.onboardingStatus)
    && isNullableString(value.healthStatus)
    && isNullableTimestamp(value.lastSeen)
    && isOneOf(COMPUTER_STANDINGS, value.standing)
    && typeof value.reason === "string";
}

function isUnmatchedComputer(value: unknown): value is MicrosoftDefenderEndpointUnmatchedComputer {
  return isRecord(value)
    && typeof value.deviceId === "string"
    && isNullableString(value.name)
    && isNullableString(value.serialNumber)
    && isNullableString(value.entraDeviceId)
    && isOneOf(PLATFORMS, value.platform);
}

function isUnmatchedMachine(value: unknown): value is MicrosoftDefenderEndpointUnmatchedMachine {
  return isRecord(value)
    && typeof value.machineId === "string"
    && isNullableString(value.computerDnsName)
    && isNullableString(value.aadDeviceId)
    && isNullableString(value.osPlatform)
    && isNullableString(value.onboardingStatus)
    && isNullableString(value.healthStatus)
    && isNullableTimestamp(value.lastSeen);
}

function isAssessment(value: unknown): value is MicrosoftDefenderEndpointAssessment {
  return isRecord(value)
    && isOneOf(OUTCOMES, value.outcome)
    && isOneOf(COVERAGES, value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStringArray(value.missingParameters)
    && isNullableString(value.rosterSource)
    && isNullableTimestamp(value.rosterAsOf)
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
    && isOneOf(RUN_TRIGGERS, value.trigger)
    && isTimestamp(value.startedAt)
    && isTimestamp(value.finishedAt)
    && isOneOf(OUTCOMES, value.outcome)
    && (value.failure === null || isOneOf(RUN_FAILURES, value.failure))
    && (value.graphFailure === null || isOneOf(RUN_FAILURES, value.graphFailure))
    && (value.machinesError === null || isOneOf(SOURCE_ERRORS, value.machinesError))
    && typeof value.checkId === "string"
    && isAssessment(value.assessment);
}

function decodeConnection(payload: unknown): MicrosoftDefenderEndpointConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.tenantId)
    || !isNullableString(payload.clientId)
    || !(payload.credentialSource === null || isOneOf(CREDENTIAL_SOURCES, payload.credentialSource))
    || !isConnectorHealth(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTimestamp(payload.nextRunAt)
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
