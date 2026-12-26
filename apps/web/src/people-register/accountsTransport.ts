import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import type { components } from "../generated/schema";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isNonBlankString, isNonNegativeSafeInteger, isOneOf, isRecord, isTimestamp } from "../shared/decoders";

type Schemas = components["schemas"];
export type SystemAccount = Schemas["SystemAccount"];
export type SystemAccountSource = Schemas["SystemAccountSource"];
export type SystemAccountSummary = Schemas["SystemAccountSummary"];
/** Which accounts the list shows: the `show` query parameter of `GET /api/program/accounts`. */
export type AccountFilter = "open" | "left" | "high_access" | "no_mfa" | "mfa_unknown" | "no_person" | "ended";

export type SystemAccountsQuery = { q: string; show: AccountFilter; system: string | null; page: number };
export type PastAccount = Schemas["PastSystemAccount"];
export type PastAccountsPage = Omit<Schemas["PastSystemAccountPage"], "access">;
export type PastAccountsQuery = { month: string; q: string; onlyHigh: boolean; system: string | null; page: number };
export type AccountHistoryRecord = Omit<Schemas["SystemAccountHistory"], "access">;
export type SystemAccountsPage = Omit<Schemas["SystemAccountPage"], "access">;

export const SYSTEM_ACCOUNT_STATES = ["open", "blocked", "unlisted", "closed"] as const satisfies readonly SystemAccount["state"][];
const REACHES = ["high", "usual", "unknown"] as const satisfies readonly SystemAccount["reach"][];

function isNullableText(value: unknown): boolean {
  return value === null || typeof value === "string";
}

function isNullableTime(value: unknown): boolean {
  return value === null || isTimestamp(value);
}

function isPerson(value: unknown): boolean {
  return value === null || (isRecord(value) && isNonBlankString(value.id) && isNonBlankString(value.displayName)
    && isNullableText(value.email) && isNullableText(value.leftOn));
}

export function isSystemAccount(value: unknown): value is SystemAccount {
  return isRecord(value) && isNonBlankString(value.id) && isNonBlankString(value.provider)
    && isNonBlankString(value.account) && isNullableText(value.displayName) && isNullableText(value.email)
    && isPerson(value.person) && typeof value.severalPeople === "boolean"
    && Array.isArray(value.roles) && value.roles.every((role) => typeof role === "string")
    && isOneOf(REACHES, value.reach) && (value.mfa === null || typeof value.mfa === "boolean")
    && isNullableTime(value.lastActivity) && isOneOf(SYSTEM_ACCOUNT_STATES, value.state)
    && isTimestamp(value.firstListedAt) && isTimestamp(value.lastListedAt) && isNullableTime(value.endedAt)
    && isNullableText(value.historyId);
}

export function isSystemSource(value: unknown): value is SystemAccountSource {
  return isRecord(value) && isNonBlankString(value.provider) && isNullableTime(value.readAt)
    && typeof value.failed === "boolean" && typeof value.membersUnnamed === "boolean";
}

function isSummary(value: unknown): value is SystemAccountSummary {
  return isRecord(value) && ["open", "left", "highAccess", "noMfa", "mfaUnknown", "noPerson", "ended"]
    .every((key) => isNonNegativeSafeInteger(value[key]));
}

function isPastAccount(value: unknown): value is PastAccount {
  return isRecord(value) && isNonBlankString(value.id) && isNonBlankString(value.provider)
    && isNullableText(value.account) && isNullableText(value.displayName) && isNullableText(value.email)
    && isPerson(value.person) && typeof value.severalPeople === "boolean"
    && Array.isArray(value.roles) && value.roles.every((role) => typeof role === "string")
    && isOneOf(REACHES, value.reach) && typeof value.blocked === "boolean" && isNullableTime(value.notBefore)
    && isTimestamp(value.firstReadAt) && isTimestamp(value.lastReadAt) && isNullableTime(value.changedBy)
    && isNullableTime(value.unreadSince)
    && isNullableTime(value.unlistedSince) && isNullableTime(value.closedAt)
    && typeof value.current === "boolean";
}

function isGap(value: unknown): value is Schemas["SystemAccountGap"] {
  return isRecord(value) && isNonBlankString(value.provider) && isTimestamp(value.from) && isNullableTime(value.until);
}

function isKnowledge(value: unknown): value is Schemas["SystemAccountKnowledge"] {
  return isRecord(value) && isNonBlankString(value.provider) && isTimestamp(value.since);
}

function isUncertain(value: unknown): value is Schemas["UncertainSystemAccounts"] {
  return isRecord(value) && isNonBlankString(value.provider) && isTimestamp(value.since) && isNonNegativeSafeInteger(value.accounts);
}

function isAddedAwsAccount(value: unknown): value is Schemas["AddedAwsAccount"] {
  return isRecord(value) && isNonBlankString(value.id) && isTimestamp(value.since);
}

/** The body of a read under `/api/program/accounts`, once it is known to be this member's. */
async function readScoped(access: WorkspaceAccess, path: string, signal: AbortSignal): Promise<Record<string, unknown>> {
  if (access.role !== "operator") throw new ControlScopeError();
  const response = await fetch(`/api/program/accounts${path}`, { signal, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  if (!isRecord(payload) || !isRecord(payload.access)
    || !sameMemberScope(payload.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
    throw new ControlScopeError();
  }
  return payload;
}

/** One page of the accounts people hold in the connected systems, as of each system's last complete read. */
export async function listSystemAccounts(access: WorkspaceAccess, query: SystemAccountsQuery, signal: AbortSignal): Promise<SystemAccountsPage> {
  const params = new URLSearchParams();
  if (query.q.trim()) params.set("q", query.q.trim());
  if (query.show !== "open") params.set("show", query.show);
  if (query.system) params.set("provider", query.system);
  if (query.page > 1) params.set("page", String(query.page));
  const payload = await readScoped(access, params.size ? `?${params}` : "", signal);
  const { accounts, sources, summary, total, page, pageSize, historySince } = payload;
  if (!Array.isArray(accounts) || !accounts.every(isSystemAccount) || !Array.isArray(sources) || !sources.every(isSystemSource)
    || !isSummary(summary) || !isNonNegativeSafeInteger(total) || !isNonNegativeSafeInteger(page)
    || !isNonNegativeSafeInteger(pageSize) || !isNullableTime(historySince)) {
    throw new Error("Invalid accounts page");
  }
  return { accounts, sources, summary, total, page, pageSize, historySince: historySince as string | null };
}

/** One page of what the connected systems said about their accounts in a month. */
export async function listPastAccounts(access: WorkspaceAccess, query: PastAccountsQuery, signal: AbortSignal): Promise<PastAccountsPage> {
  const params = new URLSearchParams({ month: query.month });
  if (query.q.trim()) params.set("q", query.q.trim());
  if (query.onlyHigh) params.set("show", "high_access");
  if (query.system) params.set("provider", query.system);
  if (query.page > 1) params.set("page", String(query.page));
  const { accounts, systems, awsAccounts, gaps, unread, unlisted, total, unfiltered, page, pageSize } = await readScoped(access, `/history?${params}`, signal);
  if (!Array.isArray(accounts) || !accounts.every(isPastAccount) || !Array.isArray(systems) || !systems.every(isKnowledge)
    || !Array.isArray(awsAccounts) || !awsAccounts.every(isAddedAwsAccount)
    || !Array.isArray(gaps) || !gaps.every(isGap) || !Array.isArray(unread) || !unread.every(isUncertain)
    || !Array.isArray(unlisted) || !unlisted.every(isUncertain) || !isNonNegativeSafeInteger(total) || !isNonNegativeSafeInteger(unfiltered)
    || !isNonNegativeSafeInteger(page) || !isNonNegativeSafeInteger(pageSize)) {
    throw new Error("Invalid past accounts page");
  }
  return { accounts, systems, awsAccounts, gaps, unread, unlisted, total, unfiltered, page, pageSize };
}

/** Everything kept of one account, the latest first. `historyId` is any entry of it. */
export async function readAccountHistory(access: WorkspaceAccess, historyId: string, signal: AbortSignal): Promise<AccountHistoryRecord> {
  const { entries, gaps } = await readScoped(access, `/history/${encodeURIComponent(historyId)}`, signal);
  if (!Array.isArray(entries) || !entries.every(isPastAccount) || !Array.isArray(gaps) || !gaps.every(isGap)) {
    throw new Error("Invalid account history");
  }
  return { entries, gaps };
}
