import { isRecord, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";

export type AwsConnection = components["schemas"]["AwsConnection"];
export type AwsVerification = components["schemas"]["AwsVerification"];
export type AwsNotCheckedPermission = components["schemas"]["AwsNotCheckedPermission"];
export type AwsTest = components["schemas"]["AwsTest"];

export const AWS_PATH = "/api/connectors/aws";

const outcomes = new Set(["passed", "failed", "insufficient_evidence", "not_applicable"]);
const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);

function isStrings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isTest(value: unknown): value is AwsTest {
  if (!isRecord(value) || typeof value.ruleId !== "string" || typeof value.title !== "string"
    || typeof value.statement !== "string") return false;
  const latest = value.latest;
  return latest === null || (isRecord(latest) && typeof latest.checkId === "string"
    && typeof latest.outcome === "string" && outcomes.has(latest.outcome) && isStrings(latest.unreadRegions));
}

function decodeConnection(payload: Record<string, unknown>): AwsConnection {
  const { schedule, latestRun } = payload;
  if (typeof payload.configured !== "boolean" || typeof payload.disconnected !== "boolean"
    || typeof payload.running !== "boolean" || !isStrings(payload.regions)
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || (payload.accountId !== null && typeof payload.accountId !== "string")
    || (payload.roleName !== null && typeof payload.roleName !== "string")
    || (schedule !== null && !(isRecord(schedule) && typeof schedule.intervalHours === "number"
      && typeof schedule.enabled === "boolean" && (schedule.nextRunAt === null || isTime(schedule.nextRunAt))))
    || (latestRun !== null && !(isRecord(latestRun) && isTime(latestRun.finishedAt)
      && typeof latestRun.complete === "boolean" && isStrings(latestRun.unreadRegions)))
    || !Array.isArray(payload.tests) || !payload.tests.every(isTest)) {
    throw new Error("Invalid AWS connection");
  }
  return payload as unknown as AwsConnection;
}

function isNotCheckedPermission(value: unknown): value is AwsNotCheckedPermission {
  return isRecord(value)
    && typeof value.action === "string" && value.action.trim().length > 0
    && typeof value.reason === "string" && value.reason.trim().length > 0;
}

function decodeVerification(payload: Record<string, unknown>): AwsVerification {
  const { notChecked } = payload;
  if (typeof payload.accountId !== "string" || !isStrings(payload.regions) || !isStrings(payload.missing)
    || !Array.isArray(payload.permissions)
    || !payload.permissions.every((item) => isRecord(item) && typeof item.action === "string" && typeof item.granted === "boolean")
    || !Array.isArray(notChecked)
    || !notChecked.every(isNotCheckedPermission)) {
    throw new Error("Invalid AWS verification");
  }
  return {
    ...(payload as unknown as AwsVerification),
    notChecked,
  };
}

function post(access: WorkspaceAccess, path: string, body: object, signal?: AbortSignal) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
    signal,
  });
}

export async function loadAwsConnection(access: WorkspaceAccess, signal: AbortSignal): Promise<AwsConnection> {
  return decodeConnection(await requestControlPayload(AWS_PATH, access, { signal }) as Record<string, unknown>);
}

export async function verifyAwsConnection(access: WorkspaceAccess): Promise<AwsVerification> {
  return decodeVerification(await post(access, `${AWS_PATH}/verify`, {}) as Record<string, unknown>);
}

/** Starts a run; the connection it answers shows the run in progress. */
export async function runAwsTests(access: WorkspaceAccess): Promise<AwsConnection> {
  return decodeConnection(await post(access, `${AWS_PATH}/runs`, {}) as Record<string, unknown>);
}

export async function scheduleAwsTests(access: WorkspaceAccess, intervalHours: number, enabled: boolean): Promise<AwsConnection> {
  return decodeConnection(await post(access, `${AWS_PATH}/schedule`, { intervalHours, enabled }) as Record<string, unknown>);
}
