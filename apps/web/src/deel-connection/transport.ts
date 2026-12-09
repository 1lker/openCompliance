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
  isNullableTimestamp,
  isRecord,
  isTimestamp,
} from "../shared/decoders";

export type DeelConnection = components["schemas"]["DeelConnection"];
export type DeelRun = components["schemas"]["DeelRun"];
export type DeelSchedule = components["schemas"]["DeelSchedule"];
export type DeelScope = components["schemas"]["DeelScope"];
export type DeelAssessment = components["schemas"]["DeelAssessment"];
export type DeelPersonResult = components["schemas"]["DeelPersonResult"];
export type DeelMissingField = components["schemas"]["DeelMissingField"];
export type DeelRunFailure = components["schemas"]["DeelRunFailure"];
export type DeelJoinersAndLeavers = components["schemas"]["DeelJoinersAndLeavers"];
export type { HrPerson };

export const DEEL_PATH = "/api/connectors/deel";
export const ROSTER_COMPLETE_RULE_ID = "deel.roster-complete";

const failures = new Set(["token_unreadable", "token_refused"]);

function isRun(value: unknown): value is DeelRun {
  return isRecord(value)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && isTimestamp(value.startedAt)
    && isTimestamp(value.finishedAt)
    && isHrOutcome(value.outcome)
    && (value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    && typeof value.checkId === "string"
    && isHrAssessment(value.assessment);
}

function decodeConnection(payload: unknown): DeelConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isHrHealthState(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !isHrSchedule(payload.schedule)
    || !isNullableTimestamp(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.scopes) || !payload.scopes.every(isHrScope)
    || !(payload.latestRun === null || isRun(payload.latestRun))
    || !isHrRoster(payload.roster)
  ) {
    throw new Error("Invalid Deel connection");
  }
  return payload as unknown as DeelConnection;
}

export async function loadDeelConnection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<DeelConnection> {
  return decodeConnection(await requestControlPayload(DEEL_PATH, access, { signal }));
}

/** People whose start or end date falls from `from` to `to`, both days included. */
export async function loadDeelJoinersAndLeavers(
  access: WorkspaceAccess,
  from: string,
  to: string,
  signal: AbortSignal,
): Promise<DeelJoinersAndLeavers> {
  const query = new URLSearchParams({ from, to });
  return decodeHrJoinersAndLeavers<DeelJoinersAndLeavers>(
    await requestControlPayload(`${DEEL_PATH}/joiners-and-leavers?${query}`, access, { signal }),
    "Deel",
  );
}

/** Starts a manual run; the connection it returns reflects the active run lease. */
export async function runDeelCheck(access: WorkspaceAccess): Promise<DeelConnection> {
  return decodeConnection(await postHrAction(access, `${DEEL_PATH}/runs`, {}));
}

/** Saves the workspace's recurring schedule: on at 1 to 168 hours, or off. */
export async function scheduleDeelCheck(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<DeelConnection> {
  return decodeConnection(await postHrAction(access, `${DEEL_PATH}/schedule`, { intervalHours, enabled }));
}
