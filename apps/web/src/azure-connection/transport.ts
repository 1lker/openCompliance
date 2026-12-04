import { isRecord, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isInterval } from "../github-schedule/ScheduleDrawer";

export type AzureConnection = components["schemas"]["AzureConnection"];
export type AzureVerification = components["schemas"]["AzureVerification"];
export type AzureSubscriptionResults = components["schemas"]["AzureSubscription"];
export type AzureTestResult = components["schemas"]["AzureTestResult"];
export type AzureCredentialSource = components["schemas"]["AzureCredentialSource"];
export type AzureSubscriptionAccess = components["schemas"]["AzureSubscriptionAccess"];
export type AzureSchedule = components["schemas"]["AzureSchedule"];

export const AZURE_CONNECTION_PATH = "/api/connectors/azure";

function isTime(value: unknown): value is string | null {
  return value === null || (typeof value === "string" && Number.isFinite(Date.parse(value)));
}

function isStrings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isTestResult(value: unknown): value is AzureTestResult {
  return isRecord(value) && typeof value.ruleId === "string" && typeof value.title === "string"
    && typeof value.result === "string" && typeof value.coverage === "string"
    && isStrings(value.coverageReasons) && isTime(value.checkedAt) && typeof value.checkId === "string";
}

function isConnection(value: unknown): value is AzureConnection {
  return isRecord(value) && typeof value.configured === "boolean"
    && Array.isArray(value.tests) && value.tests.every((test) => isRecord(test)
      && typeof test.ruleId === "string" && typeof test.title === "string")
    && isStrings(value.subscriptions) && typeof value.health === "string"
    && (value.schedule === null || (isRecord(value.schedule) && typeof value.schedule.enabled === "boolean"
      && isInterval(value.schedule.intervalHours)))
    && typeof value.disconnected === "boolean" && isTime(value.nextRunAt)
    && (value.lastRun === null || (isRecord(value.lastRun) && isTime(value.lastRun.startedAt)
      && isTime(value.lastRun.finishedAt)))
    && Array.isArray(value.results) && value.results.every((item) => isRecord(item)
      && typeof item.subscriptionId === "string" && typeof item.subscriptionName === "string"
      && Array.isArray(item.tests) && item.tests.every(isTestResult));
}

function isVerification(value: unknown): value is AzureVerification {
  return isRecord(value) && isTime(value.checkedAt) && typeof value.credential === "string"
    && typeof value.credentialSource === "string" && isStrings(value.requiredPermissions)
    && Array.isArray(value.subscriptions) && value.subscriptions.every((item) => isRecord(item)
      && typeof item.subscriptionId === "string" && typeof item.subscriptionName === "string"
      && typeof item.access === "string" && isStrings(item.missingPermissions)
      && typeof item.permissionsRead === "boolean");
}

const jsonBody = (body: object): RequestInit => ({
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

export async function loadAzureConnection(access: WorkspaceAccess, signal: AbortSignal): Promise<AzureConnection> {
  const payload = await requestControlPayload(AZURE_CONNECTION_PATH, access, { signal });
  if (!isConnection(payload)) throw new Error("Invalid Azure connection");
  return payload;
}

export async function verifyAzureConnection(access: WorkspaceAccess): Promise<AzureVerification> {
  const payload = await requestControlPayload(`${AZURE_CONNECTION_PATH}/verify`, access, { method: "POST" });
  if (!isVerification(payload)) throw new Error("Invalid Azure verification");
  return payload;
}

export async function runAzureTests(access: WorkspaceAccess): Promise<void> {
  const payload = await requestControlPayload(`${AZURE_CONNECTION_PATH}/runs`, access, { method: "POST" });
  if (typeof payload.runId !== "string") throw new Error("Invalid Azure run");
}

/** Saves the workspace's schedule and returns the connection with it. */
export async function saveAzureSchedule(
  access: WorkspaceAccess,
  schedule: AzureSchedule,
  signal: AbortSignal,
): Promise<AzureConnection> {
  const payload = await requestControlPayload(`${AZURE_CONNECTION_PATH}/schedule`, access,
    { method: "PUT", signal, ...jsonBody(schedule) });
  if (!isConnection(payload)) throw new Error("Invalid Azure connection");
  return payload;
}
