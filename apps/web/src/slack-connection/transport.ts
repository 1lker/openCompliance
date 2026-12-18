import { isConnectorHealth } from "../api";
import type { components } from "../generated/schema";
import { ApiError } from "../shared/apiError";
import {
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isNullableString,
  isOneOf,
  isRecord,
  isStringArray,
  isTimestamp,
} from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";

export type SlackConnection = components["schemas"]["SlackConnection"];
export type SlackSchedule = components["schemas"]["SlackScheduleRequest"];
export type SlackTestResult = components["schemas"]["SlackTestResult"];

type SlackInstallMethod = components["schemas"]["SlackInstallMethod"];
type SlackPlan = components["schemas"]["SlackPlan"];
type SlackConnectionDetails = components["schemas"]["SlackConnectionDetails"];
type SlackRun = components["schemas"]["SlackRun"];

const BASE = "/api/connectors/slack";
const VALID_INSTALL_METHODS: readonly SlackInstallMethod[] = ["oauth", "token_file"];
const VALID_PLANS: readonly SlackPlan[] = ["enterprise", "not_enterprise"];

function decodePersonRef(value: unknown): components["schemas"]["PersonRef"] {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || typeof value.displayName !== "string"
    || (value.active !== undefined && typeof value.active !== "boolean")
  ) {
    throw new Error("Invalid Slack person reference");
  }
  return {
    id: value.id,
    displayName: value.displayName,
    ...(value.active !== undefined ? { active: value.active } : {}),
  };
}

function decodeSlackTestResult(value: unknown): SlackTestResult {
  if (
    !isRecord(value)
    || typeof value.checkId !== "string"
    || typeof value.description !== "string"
    || typeof value.outcome !== "string"
    || typeof value.ruleId !== "string"
  ) {
    throw new Error("Invalid Slack test result");
  }
  return {
    checkId: value.checkId,
    description: value.description,
    outcome: value.outcome,
    ruleId: value.ruleId,
  };
}

function decodeSlackRun(value: unknown): SlackRun {
  if (
    !isRecord(value)
    || typeof value.trigger !== "string"
    || !isTimestamp(value.finishedAt)
    || typeof value.complete !== "boolean"
    || !Array.isArray(value.checks)
  ) {
    throw new Error("Invalid Slack run");
  }
  return {
    trigger: value.trigger,
    finishedAt: value.finishedAt,
    complete: value.complete,
    checks: value.checks.map(decodeSlackTestResult),
  };
}

function decodeSlackConnectionDetails(value: unknown): SlackConnectionDetails {
  if (
    !isRecord(value)
    || typeof value.teamId !== "string"
    || typeof value.teamName !== "string"
    || !isOneOf(VALID_PLANS, value.plan)
    || !isStringArray(value.grantedScopes)
    || !isStringArray(value.missingScopes)
    || typeof value.enterpriseInstall !== "boolean"
    || typeof value.enterpriseScopeMissing !== "boolean"
    || typeof value.ssoEnforcesMfa !== "boolean"
    || typeof value.ssoNotUsed !== "boolean"
    || !isNonNegativeSafeInteger(value.intervalHours)
    || (value.maxOwnersAndAdmins !== null && !isNonNegativeSafeInteger(value.maxOwnersAndAdmins))
    || !isTimestamp(value.nextRunAt)
    || !isTimestamp(value.connectedAt)
  ) {
    throw new Error("Invalid Slack connection details");
  }
  return {
    teamId: value.teamId,
    teamName: value.teamName,
    plan: value.plan,
    grantedScopes: value.grantedScopes,
    missingScopes: value.missingScopes,
    enterpriseInstall: value.enterpriseInstall,
    enterpriseScopeMissing: value.enterpriseScopeMissing,
    ssoEnforcesMfa: value.ssoEnforcesMfa,
    ssoNotUsed: value.ssoNotUsed,
    intervalHours: value.intervalHours,
    maxOwnersAndAdmins: value.maxOwnersAndAdmins,
    nextRunAt: value.nextRunAt,
    connectedAt: value.connectedAt,
    connectedBy: decodePersonRef(value.connectedBy),
  };
}

function decodeSlackConnection(value: unknown): SlackConnection {
  if (
    !isRecord(value)
    || typeof value.configured !== "boolean"
    || (value.installMethod !== null && !isOneOf(VALID_INSTALL_METHODS, value.installMethod))
    || !isStringArray(value.requiredScopes)
    || !isConnectorHealth(value.health)
    || typeof value.enterpriseInstallOffered !== "boolean"
  ) {
    throw new Error("Invalid Slack connection");
  }
  return {
    configured: value.configured,
    installMethod: value.installMethod,
    requiredScopes: value.requiredScopes,
    connection: value.connection === null ? null : decodeSlackConnectionDetails(value.connection),
    latestRun: value.latestRun === null ? null : decodeSlackRun(value.latestRun),
    health: value.health,
    enterpriseInstallOffered: value.enterpriseInstallOffered,
  };
}

function decodeSlackInstallStart(value: unknown): { authorizationUrl: string | null } {
  if (!isRecord(value) || !isNullableString(value.authorizationUrl)) {
    throw new Error("Invalid Slack install response");
  }
  return { authorizationUrl: value.authorizationUrl };
}

async function request(path: string, init: RequestInit, signal?: AbortSignal): Promise<unknown> {
  const response = await fetch(`${BASE}${path}`, {
    credentials: "same-origin",
    headers: { Accept: "application/json", ...(init.body ? { "Content-Type": "application/json" } : {}) },
    signal: withRequestTimeout(signal),
    ...init,
  });
  if (!response.ok) throw new ApiError(response.status);
  return await response.json();
}

export async function readSlackConnection(signal?: AbortSignal): Promise<SlackConnection> {
  return decodeSlackConnection(await request("", { method: "GET" }, signal));
}

export async function startSlackInstall(schedule: SlackSchedule): Promise<{ authorizationUrl: string | null }> {
  return decodeSlackInstallStart(await request("/start", { method: "POST", body: JSON.stringify(schedule) }));
}

export async function scheduleSlackTests(schedule: SlackSchedule): Promise<SlackConnection> {
  return decodeSlackConnection(await request("/schedule", { method: "POST", body: JSON.stringify(schedule) }));
}

export async function verifySlackConnection(): Promise<SlackConnection> {
  return decodeSlackConnection(await request("/verify", { method: "POST" }));
}

export async function runSlackTests(): Promise<SlackConnection> {
  return decodeSlackConnection(await request("/run", { method: "POST" }));
}

export async function disconnectSlack(): Promise<SlackConnection> {
  return decodeSlackConnection(await request("/disconnect", { method: "POST" }));
}
