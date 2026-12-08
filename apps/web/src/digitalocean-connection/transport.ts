import { isCoverageReasons, isRecord, type WorkspaceAccess } from "../api";
import { ControlApiError, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";

export type DigitaloceanConnection = components["schemas"]["DigitaloceanConnection"];
export type DigitaloceanConnectionDetails = components["schemas"]["DigitaloceanConnectionDetails"];
export type DigitaloceanConnectRequest = components["schemas"]["DigitaloceanConnectRequest"];
export type DigitaloceanParameters = components["schemas"]["DigitaloceanParameters"];
export type DigitaloceanPlan = components["schemas"]["DigitaloceanPlan"];
export type DigitaloceanRun = components["schemas"]["DigitaloceanRun"];
export type DigitaloceanRunCheck = components["schemas"]["DigitaloceanRunCheck"];
export type DigitaloceanRunFailure = components["schemas"]["DigitaloceanRunFailure"];
export type DigitaloceanRuleAssessment = components["schemas"]["DigitaloceanRuleAssessment"];
export type DigitaloceanSchedule = components["schemas"]["DigitaloceanSchedule"];
export type DigitaloceanScope = components["schemas"]["DigitaloceanScope"];
export type DigitaloceanTargetMismatch = components["schemas"]["DigitaloceanTargetMismatch"];
export type DigitaloceanOutcome = components["schemas"]["DigitaloceanOutcome"];

export const DIGITALOCEAN_PATH = "/api/connectors/digitalocean";

const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const plans = new Set<string>(["standard", "cspm_basic", "unknown"]);
const outcomes = new Set<string>(["passed", "failed", "insufficient_evidence", "not_applicable"]);
const failures = new Set<string>(["token_unreadable", "token_refused", "no_scope", "unavailable"]);
const triggers = new Set<string>(["scheduled", "manual"]);
const coverages = new Set<string>(["complete", "partial", "unknown"]);

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isPersonRef(value: unknown): boolean {
  return isRecord(value)
    && typeof value.id === "string"
    && value.id.length > 0
    && typeof value.displayName === "string"
    && (value.active === undefined || typeof value.active === "boolean");
}

function isTargetMismatch(value: unknown): value is DigitaloceanTargetMismatch {
  return isRecord(value)
    && typeof value.storedTargetId === "string"
    && typeof value.observedTargetId === "string";
}

function isConnectionDetails(value: unknown): value is DigitaloceanConnectionDetails {
  return isRecord(value)
    && typeof value.targetId === "string"
    && typeof value.targetName === "string"
    && typeof value.plan === "string"
    && plans.has(value.plan)
    && isRecord(value.parameters)
    && isTime(value.connectedAt)
    && isPersonRef(value.connectedBy);
}

function isSchedule(value: unknown): value is DigitaloceanSchedule {
  return isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isSafeInteger(value.intervalHours);
}

function isScope(value: unknown): value is DigitaloceanScope {
  return isRecord(value)
    && typeof value.scope === "string"
    && typeof value.purpose === "string";
}

function isRunCheck(value: unknown): value is DigitaloceanRunCheck {
  return isRecord(value)
    && typeof value.checkId === "string"
    && typeof value.description === "string"
    && typeof value.ruleId === "string"
    && typeof value.outcome === "string"
    && outcomes.has(value.outcome);
}

function isRuleAssessment(value: unknown): value is DigitaloceanRuleAssessment {
  return isRecord(value)
    && typeof value.ruleId === "string"
    && typeof value.ruleVersion === "string"
    && typeof value.summary === "string"
    && typeof value.outcome === "string"
    && outcomes.has(value.outcome)
    && typeof value.coverage === "string"
    && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && typeof value.evaluatedCount === "number"
    && typeof value.failingCount === "number";
}

function isRun(value: unknown): value is DigitaloceanRun {
  if (
    !isRecord(value)
    || typeof value.id !== "number"
    || typeof value.trigger !== "string"
    || !triggers.has(value.trigger)
    || !isTime(value.startedAt)
    || !isTime(value.finishedAt)
    || typeof value.complete !== "boolean"
    || !(value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    || !Array.isArray(value.checks)
    || !value.checks.every(isRunCheck)
    || !isRecord(value.receipt)
  ) {
    return false;
  }
  const { collectorVersion, assessments, inputs } = value.receipt;
  if (
    typeof collectorVersion !== "string"
    || !Array.isArray(assessments)
    || !assessments.every(isRuleAssessment)
    || !isRecord(inputs)
    || !isTime(inputs.observedAt)
    || typeof inputs.targetId !== "string"
    || typeof inputs.targetName !== "string"
    || (inputs.targetMismatch !== undefined && inputs.targetMismatch !== null && !isTargetMismatch(inputs.targetMismatch))
  ) {
    return false;
  }
  return true;
}

function decodeConnection(payload: unknown): DigitaloceanConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || typeof payload.hasTokenFile !== "boolean"
    || !isNullableString(payload.secretReference)
    || typeof payload.health !== "string"
    || !healthStates.has(payload.health)
    || typeof payload.disconnected !== "boolean"
    || typeof payload.running !== "boolean"
    || !(payload.nextRunAt === null || isTime(payload.nextRunAt))
    || !(payload.connection === null || isConnectionDetails(payload.connection))
    || !(payload.schedule === null || isSchedule(payload.schedule))
    || !Array.isArray(payload.scopes)
    || !payload.scopes.every(isScope)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid DigitalOcean connection");
  }
  return payload as unknown as DigitaloceanConnection;
}

/** Extracts stored/observed target IDs from a 409 `digitalocean_target_changed` conflict response. */
export function extractTargetMismatch(error: unknown): DigitaloceanTargetMismatch | null {
  if (!(error instanceof ControlApiError) || error.code !== "digitalocean_target_changed") return null;
  if (!isRecord(error.payload)) return null;
  const { storedTargetId, observedTargetId } = error.payload;
  if (typeof storedTargetId === "string" && typeof observedTargetId === "string") {
    return { storedTargetId, observedTargetId };
  }
  return null;
}

export async function loadDigitaloceanConnection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<DigitaloceanConnection> {
  return decodeConnection(await requestControlPayload(DIGITALOCEAN_PATH, access, { signal }));
}

/** Connects DigitalOcean using the server-side PAT file; sends strictly DigitaloceanConnectRequest fields. */
export async function connectDigitalocean(
  access: WorkspaceAccess,
  request: DigitaloceanConnectRequest,
): Promise<DigitaloceanConnection> {
  return decodeConnection(
    await requestControlPayload(`${DIGITALOCEAN_PATH}/connect`, access, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(request),
    }),
  );
}

/** Verifies the sealed DigitalOcean PAT via GET /v2/account. */
export async function verifyDigitaloceanConnection(access: WorkspaceAccess): Promise<DigitaloceanConnection> {
  return decodeConnection(
    await requestControlPayload(`${DIGITALOCEAN_PATH}/verify`, access, { method: "POST" }),
  );
}

/** Runs all 32 automated DigitalOcean posture checks now. */
export async function runDigitaloceanTests(access: WorkspaceAccess): Promise<DigitaloceanConnection> {
  return decodeConnection(
    await requestControlPayload(`${DIGITALOCEAN_PATH}/runs`, access, { method: "POST" }),
  );
}

/** Saves the workspace's recurring DigitalOcean schedule (1 to 168 hours, enabled or disabled). */
export async function scheduleDigitaloceanTests(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<DigitaloceanConnection> {
  return decodeConnection(
    await requestControlPayload(`${DIGITALOCEAN_PATH}/schedule`, access, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ intervalHours, enabled }),
    }),
  );
}

/** Deletes the sealed DigitalOcean PAT, stops scheduled runs, and preserves recorded checks and receipts. */
export async function disconnectDigitalocean(access: WorkspaceAccess): Promise<DigitaloceanConnection> {
  return decodeConnection(
    await requestControlPayload(`${DIGITALOCEAN_PATH}/disconnect`, access, { method: "POST" }),
  );
}
