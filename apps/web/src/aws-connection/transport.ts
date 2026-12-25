import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import {
  isNonBlankString,
  isNullableString,
  isNullableTimestamp,
  isRecord,
  isStringArray,
  isTimestamp,
} from "../shared/decoders";

export type AwsConnection = components["schemas"]["AwsConnection"];
export type AwsVerification = components["schemas"]["AwsVerification"];
export type AwsNotCheckedPermission = components["schemas"]["AwsNotCheckedPermission"];
export type AwsTest = components["schemas"]["AwsTest"];
export type AwsAccount = components["schemas"]["AwsAccount"];
export type NewAwsAccount = Omit<components["schemas"]["AwsAccountRequest"], "workspaceId" | "memberId">;
export type AwsOrganizationAccount = components["schemas"]["AwsOrganizationAccount"];
export type AwsOrganizationAccounts = components["schemas"]["AwsOrganizationAccounts"];
export type AwsAccountResult = components["schemas"]["AwsAccountResult"];
export type AwsOrganizationAccountsAdded = components["schemas"]["AwsOrganizationAccountsAdded"];
export type PickedAwsAccounts = Omit<components["schemas"]["AwsOrganizationAccountsRequest"], "workspaceId" | "memberId">;

export const AWS_PATH = "/api/connectors/aws";

const outcomes = new Set(["passed", "failed", "insufficient_evidence", "not_applicable"]);
const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);

const runFailures = new Set(["assume_role_failed", "account_mismatch", "regions_unreadable"]);

const accountOutcomes = new Set(["added", "already_connected", "not_in_organization", "role_refused", "unavailable"]);

function isCheck(value: unknown): boolean {
  return value === null || (isRecord(value) && typeof value.checkId === "string"
    && typeof value.outcome === "string" && outcomes.has(value.outcome) && isStringArray(value.unreadRegions));
}

function isTest(value: unknown): value is AwsTest {
  return isRecord(value) && typeof value.ruleId === "string" && typeof value.title === "string"
    && typeof value.statement === "string" && isCheck(value.latest)
    && (value.result === null || (typeof value.result === "string" && outcomes.has(value.result)))
    && Array.isArray(value.accounts)
    && value.accounts.every((account) => isRecord(account) && isNonBlankString(account.accountId) && isCheck(account.check));
}

function isRun(value: unknown): boolean {
  return value === null || (isRecord(value) && isTimestamp(value.finishedAt) && typeof value.complete === "boolean"
    && isStringArray(value.unreadRegions)
    && (value.failure === null || (typeof value.failure === "string" && runFailures.has(value.failure))));
}

function isAccount(value: unknown): value is AwsAccount {
  return isRecord(value) && isNonBlankString(value.accountId) && isNullableString(value.name)
    && isNullableString(value.roleName) && isNullableString(value.roleArn) && isStringArray(value.regions) && isNullableTimestamp(value.addedAt)
    && isRun(value.latestRun);
}

const feedReadStates = new Set(["complete", "partial", "not_scanning"]);

function isFeed(value: unknown): boolean {
  return isRecord(value) && typeof value.enabled === "boolean" && isNullableTimestamp(value.readAt)
    && (value.readState === null || (typeof value.readState === "string" && feedReadStates.has(value.readState)))
    && (value.unratedCount === null || typeof value.unratedCount === "number");
}

function decodeConnection(payload: Record<string, unknown>): AwsConnection {
  const { schedule, latestRun } = payload;
  if (typeof payload.configured !== "boolean" || typeof payload.disconnected !== "boolean"
    || typeof payload.running !== "boolean" || !isStringArray(payload.regions)
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || !isNullableString(payload.accountId)
    || !isNullableString(payload.roleName)
    || (schedule !== null && !(isRecord(schedule) && typeof schedule.intervalHours === "number"
      && typeof schedule.enabled === "boolean" && isNullableTimestamp(schedule.nextRunAt)))
    || !isRun(latestRun)
    || !Array.isArray(payload.accounts) || !payload.accounts.every(isAccount)
    || !Array.isArray(payload.tests) || !payload.tests.every(isTest)
    || !isFeed(payload.inspectorFeed)) {
    throw new Error("Invalid AWS connection");
  }
  return payload as unknown as AwsConnection;
}

function isNotCheckedPermission(value: unknown): value is AwsNotCheckedPermission {
  return isRecord(value)
    && isNonBlankString(value.action)
    && isNonBlankString(value.reason);
}

function decodeVerification(payload: Record<string, unknown>): AwsVerification {
  const { notChecked } = payload;
  if (typeof payload.accountId !== "string" || !isStringArray(payload.regions) || !isStringArray(payload.missing)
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

function isOrganizationAccount(value: unknown): value is AwsOrganizationAccount {
  return isRecord(value) && isNonBlankString(value.accountId) && typeof value.name === "string"
    && typeof value.connected === "boolean" && typeof value.active === "boolean";
}

function decodeOrganizationAccounts(payload: unknown): AwsOrganizationAccounts {
  if (!isRecord(payload) || !Array.isArray(payload.accounts) || !payload.accounts.every(isOrganizationAccount)
    || typeof payload.placesLeft !== "number" || !isNullableString(payload.roleName)) {
    throw new Error("Invalid AWS organization accounts");
  }
  return payload as unknown as AwsOrganizationAccounts;
}

function isAccountResult(value: unknown): value is AwsAccountResult {
  return isRecord(value) && isNonBlankString(value.accountId)
    && typeof value.outcome === "string" && accountOutcomes.has(value.outcome);
}

function decodeAccountsAdded(payload: unknown): AwsOrganizationAccountsAdded {
  if (!isRecord(payload) || !Array.isArray(payload.results) || !payload.results.every(isAccountResult)
    || !isRecord(payload.connection)) {
    throw new Error("Invalid AWS accounts answer");
  }
  decodeConnection(payload.connection);
  return payload as unknown as AwsOrganizationAccountsAdded;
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

/** Verifies one connected account, the connection's own when none is named. */
export async function verifyAwsConnection(access: WorkspaceAccess, accountId?: string): Promise<AwsVerification> {
  return decodeVerification(await post(access, `${AWS_PATH}/verify`, { accountId }) as Record<string, unknown>);
}

/** Connects one more account; the server opens its role before it saves it. */
/** Adds an account, or changes the connected one `account.accountId` names. */
export async function saveAwsAccount(
  access: WorkspaceAccess,
  account: NewAwsAccount,
  signal: AbortSignal,
): Promise<AwsConnection> {
  return decodeConnection(await post(access, `${AWS_PATH}/accounts`, account, signal) as Record<string, unknown>);
}

/** The accounts of the connection's AWS organization; nothing is added. */
export async function findAwsAccounts(access: WorkspaceAccess, signal: AbortSignal): Promise<AwsOrganizationAccounts> {
  return decodeOrganizationAccounts(await post(access, `${AWS_PATH}/organization/accounts/find`, {}, signal));
}

/** Connects the picked accounts of the organization whose role opens, and says what became of each. */
export async function addFoundAwsAccounts(
  access: WorkspaceAccess,
  picked: PickedAwsAccounts,
  signal: AbortSignal,
): Promise<AwsOrganizationAccountsAdded> {
  return decodeAccountsAdded(await post(access, `${AWS_PATH}/organization/accounts`, picked, signal));
}

/** Stops reading an added account. */
export async function removeAwsAccount(access: WorkspaceAccess, accountId: string): Promise<AwsConnection> {
  return decodeConnection(await post(
    access, `${AWS_PATH}/accounts/${encodeURIComponent(accountId)}/remove`, {},
  ) as Record<string, unknown>);
}

/** Starts a run; the connection it answers shows the run in progress. */
export async function runAwsTests(access: WorkspaceAccess): Promise<AwsConnection> {
  return decodeConnection(await post(access, `${AWS_PATH}/runs`, {}) as Record<string, unknown>);
}

export async function scheduleAwsTests(access: WorkspaceAccess, intervalHours: number, enabled: boolean): Promise<AwsConnection> {
  return decodeConnection(await post(access, `${AWS_PATH}/schedule`, { intervalHours, enabled }) as Record<string, unknown>);
}

/** Lets Amazon Inspector's findings into the vulnerability register from the next run on, or stops adding them. */
export async function setAwsInspectorFeed(access: WorkspaceAccess, enabled: boolean): Promise<AwsConnection> {
  return decodeConnection(await post(access, `${AWS_PATH}/inspector-feed`, { enabled }) as Record<string, unknown>);
}
