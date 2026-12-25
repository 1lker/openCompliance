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
    && isTimestamp(value.firstListedAt) && isTimestamp(value.lastListedAt) && isNullableTime(value.endedAt);
}

export function isSystemSource(value: unknown): value is SystemAccountSource {
  return isRecord(value) && isNonBlankString(value.provider) && isNullableTime(value.readAt)
    && typeof value.failed === "boolean" && typeof value.membersUnnamed === "boolean";
}

function isSummary(value: unknown): value is SystemAccountSummary {
  return isRecord(value) && ["open", "left", "highAccess", "noMfa", "mfaUnknown", "noPerson", "ended"]
    .every((key) => isNonNegativeSafeInteger(value[key]));
}

/** One page of the accounts people hold in the connected systems, as of each system's last complete read. */
export async function listSystemAccounts(access: WorkspaceAccess, query: SystemAccountsQuery, signal: AbortSignal): Promise<SystemAccountsPage> {
  if (access.role !== "operator") throw new ControlScopeError();
  const params = new URLSearchParams();
  if (query.q.trim()) params.set("q", query.q.trim());
  if (query.show !== "open") params.set("show", query.show);
  if (query.system) params.set("provider", query.system);
  if (query.page > 1) params.set("page", String(query.page));
  const response = await fetch(`/api/program/accounts${params.size ? `?${params}` : ""}`, { signal, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  if (!isRecord(payload) || !isRecord(payload.access)
    || !sameMemberScope(payload.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
    throw new ControlScopeError();
  }
  const { accounts, sources, summary, total, page, pageSize } = payload;
  if (!Array.isArray(accounts) || !accounts.every(isSystemAccount) || !Array.isArray(sources) || !sources.every(isSystemSource)
    || !isSummary(summary) || !isNonNegativeSafeInteger(total) || !isNonNegativeSafeInteger(page)
    || !isNonNegativeSafeInteger(pageSize)) {
    throw new Error("Invalid accounts page");
  }
  return { accounts, sources, summary, total, page, pageSize };
}
