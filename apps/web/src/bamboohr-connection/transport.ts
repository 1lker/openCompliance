import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import {
  decodeHrJoinersAndLeavers,
  isHrAssessment,
  isHrHealthState,
  isHrOutcome,
  isHrRoster,
  isHrSchedule,
  isHrScope,
  postHrAction,
  type HrPerson,
} from "../hr-roster/transport";
import {
  isNullableString,
  isNullableTimestamp,
  isRecord,
  isTimestamp,
} from "../shared/decoders";

export type BamboohrConnection = components["schemas"]["BamboohrConnection"];
export type BamboohrRun = components["schemas"]["BamboohrRun"];
export type BamboohrSchedule = components["schemas"]["BamboohrSchedule"];
export type BamboohrScope = components["schemas"]["BamboohrScope"];
export type BamboohrAssessment = components["schemas"]["BamboohrAssessment"];
export type BamboohrPersonResult = components["schemas"]["BamboohrPersonResult"];
export type BamboohrMissingField = components["schemas"]["BamboohrMissingField"];
export type BamboohrRunFailure = components["schemas"]["BamboohrRunFailure"];
export type BamboohrCredentialSource = components["schemas"]["BamboohrCredentialSource"];
export type BamboohrJoinersAndLeavers = components["schemas"]["BamboohrJoinersAndLeavers"];
export type { HrPerson };

export const BAMBOOHR_PATH = "/api/connectors/bamboohr";
export const ROSTER_COMPLETE_RULE_ID = "bamboohr.roster-complete";

const failures = new Set(["credential_unreadable", "credential_refused"]);
const credentialSources = new Set(["api_key", "access_token"]);

function isRun(value: unknown): value is BamboohrRun {
  return isRecord(value)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && isTimestamp(value.startedAt)
    && isTimestamp(value.finishedAt)
    && isHrOutcome(value.outcome)
    && (value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    && typeof value.checkId === "string"
    && isHrAssessment(value.assessment);
}

function decodeConnection(payload: unknown): BamboohrConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.subdomain)
    || !(payload.credentialSource === null
      || (typeof payload.credentialSource === "string" && credentialSources.has(payload.credentialSource)))
    || !isHrHealthState(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !isHrSchedule(payload.schedule)
    || !isNullableTimestamp(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.scopes) || !payload.scopes.every(isHrScope)
    || !(payload.latestRun === null || isRun(payload.latestRun))
    || !isHrRoster(payload.roster)
  ) {
    throw new Error("Invalid BambooHR connection");
  }
  return payload as unknown as BamboohrConnection;
}

export async function loadBamboohrConnection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<BamboohrConnection> {
  return decodeConnection(await requestControlPayload(BAMBOOHR_PATH, access, { signal }));
}

/** People whose start or end date falls from `from` to `to`, both days included. */
export async function loadBamboohrJoinersAndLeavers(
  access: WorkspaceAccess,
  from: string,
  to: string,
  signal: AbortSignal,
): Promise<BamboohrJoinersAndLeavers> {
  const query = new URLSearchParams({ from, to });
  return decodeHrJoinersAndLeavers<BamboohrJoinersAndLeavers>(
    await requestControlPayload(`${BAMBOOHR_PATH}/joiners-and-leavers?${query}`, access, { signal }),
    "BambooHR",
  );
}

/** Starts a manual run; the connection it returns reflects the active run lease. */
export async function runBamboohrCheck(access: WorkspaceAccess): Promise<BamboohrConnection> {
  return decodeConnection(await postHrAction(access, `${BAMBOOHR_PATH}/runs`, {}));
}

/** Saves the workspace's recurring schedule: on at 1 to 168 hours, or off. */
export async function scheduleBamboohrCheck(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<BamboohrConnection> {
  return decodeConnection(await postHrAction(access, `${BAMBOOHR_PATH}/schedule`, { intervalHours, enabled }));
}
