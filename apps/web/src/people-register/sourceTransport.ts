import type { WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import type { components, operations } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import { isNonBlankString, isNonNegativeSafeInteger, isOneOf, isRecord, isTimestamp } from "../shared/decoders";
import { body, isNullable, operatorOnly, send } from "./transport";

type Schemas = components["schemas"];

export const SOURCE_PROVIDERS = ["google_workspace", "okta", "entra"] as const satisfies readonly Schemas["ConnectorProvider"][];
export type SourceProvider = (typeof SOURCE_PROVIDERS)[number];
const HR_PROVIDERS = ["rippling", "bamboohr", "deel", "personio", "hibob"] as const satisfies readonly Schemas["ConnectorProvider"][];

export type SourceView = operations["listPeopleSourceAccounts"]["parameters"]["query"]["view"];

const ACCOUNT_STATES = ["active", "not_started", "suspended", "deleted"] as const satisfies readonly Schemas["PeopleSourceAccountState"][];
const LEFT_OUT_REASONS = ["guest", "shared_address", "by_hand"] as const satisfies readonly Schemas["PeopleSourceLeftOutReason"][];
const FAILURES = ["refused", "rate_limited", "unavailable", "not_connected"] as const satisfies readonly Schemas["PeopleSourceFailure"][];

export type SourceDecision = Schemas["PeopleSourceDecision"];
export type SourceAccount = Schemas["PeopleSourceAccount"];
export type SourceState = Omit<Schemas["PeopleSourceState"], "provider"> & { provider: SourceProvider };
export type PeopleSource = {
  source: SourceState | null;
  hrSystems: (typeof HR_PROVIDERS)[number][];
  options: (Omit<Schemas["PeopleSourceOption"], "provider"> & { provider: SourceProvider })[];
  byHand: Schemas["PeopleListByHand"];
  hrActiveLeavers: number;
  hrListOutdatedAsOf: string | null;
};
export type ListConfirmation = Schemas["PeopleListConfirmation"];
export type SourceAccountsQuery = { view: SourceView; q: string; page: number };
export type SourceAccountsPage = Omit<Schemas["PeopleSourceAccounts"], "access">;

const path = "/api/program/people-source";

function isSourceState(value: unknown): value is SourceState {
  return isRecord(value) && isOneOf(SOURCE_PROVIDERS, value.provider) && isTimestamp(value.chosenAt)
    && isNullable(value.readAt, isTimestamp) && isTimestamp(value.nextReadAt)
    && (value.failure === null || isOneOf(FAILURES, value.failure)) && typeof value.current === "boolean"
    && [value.people, value.toConfirm, value.left, value.leftOut].every(isNonNegativeSafeInteger);
}

export function isListConfirmation(value: unknown): value is ListConfirmation {
  return isRecord(value) && isNonNegativeSafeInteger(value.id) && isNonBlankString(value.reason)
    && isRecord(value.confirmedBy) && typeof value.confirmedBy.id === "string" && isPersonOf(value.confirmedBy, value.confirmedBy.id)
    && isTimestamp(value.confirmedAt) && isTimestamp(value.endsAt) && isNullable(value.withdrawnAt, isTimestamp)
    && (value.withdrawnBy === null
      || (isRecord(value.withdrawnBy) && typeof value.withdrawnBy.id === "string" && isPersonOf(value.withdrawnBy, value.withdrawnBy.id)));
}

function isByHand(value: unknown): value is PeopleSource["byHand"] {
  return isRecord(value) && [value.people, value.left, value.confirmedDays].every(isNonNegativeSafeInteger)
    && isNullable(value.confirmation, isListConfirmation)
    && Array.isArray(value.earlier) && value.earlier.every(isListConfirmation);
}

function decodeSource(payload: Record<string, unknown>): PeopleSource {
  const { source, hrSystems, options, byHand, hrActiveLeavers, hrListOutdatedAsOf } = payload;
  if (!(source === null || isSourceState(source))
    || !Array.isArray(hrSystems) || !hrSystems.every((system) => isOneOf(HR_PROVIDERS, system))
    || !Array.isArray(options) || !options.every((option) => isRecord(option) && isOneOf(SOURCE_PROVIDERS, option.provider)
      && typeof option.connected === "boolean" && isNonBlankString(option.permission))
    || !isByHand(byHand) || !isNonNegativeSafeInteger(hrActiveLeavers)
    || !(hrListOutdatedAsOf === null || isTimestamp(hrListOutdatedAsOf))) {
    throw new Error("Invalid source of people");
  }
  return { source, hrSystems, options, byHand, hrActiveLeavers, hrListOutdatedAsOf };
}

function isAccount(value: unknown): value is SourceAccount {
  return isRecord(value) && isNonBlankString(value.id) && isNullable(value.displayName, isNonBlankString)
    && isNullable(value.email, isNonBlankString) && isNullable(value.department, isNonBlankString)
    && isNullable(value.title, isNonBlankString) && isOneOf(ACCOUNT_STATES, value.state)
    && isNullable(value.stateSince, isControlDate)
    && (value.leftOutReason === null || isOneOf(LEFT_OUT_REASONS, value.leftOutReason))
    && typeof value.addressInUse === "boolean"
    && (value.addressLeaver === null || (isRecord(value.addressLeaver) && isNonBlankString(value.addressLeaver.name) && isControlDate(value.addressLeaver.leftOn)))
    && isNullable(value.leftOn, isControlDate) && isNullable(value.decidedAt, isTimestamp)
    && (value.decidedBy === null
      || (isRecord(value.decidedBy) && typeof value.decidedBy.id === "string" && isPersonOf(value.decidedBy, value.decidedBy.id)));
}

export async function readPeopleSource(access: WorkspaceAccess, signal: AbortSignal): Promise<PeopleSource> {
  operatorOnly(access);
  return decodeSource(await send(path, access, { signal }));
}

/** Chooses an identity provider and reads it, or goes back to the connected HR systems with `null`. */
export async function choosePeopleSource(access: WorkspaceAccess, provider: SourceProvider | null,
  signal: AbortSignal): Promise<PeopleSource> {
  operatorOnly(access);
  return decodeSource(await send(path, access, body(access, "PUT", { provider }, signal)));
}

/** Confirms, with a reason, that the people list kept by hand is complete. */
export async function confirmPeopleList(access: WorkspaceAccess, reason: string, signal: AbortSignal): Promise<PeopleSource> {
  operatorOnly(access);
  return decodeSource(await send(`${path}/by-hand`, access, body(access, "PUT", { reason }, signal)));
}

export async function withdrawPeopleList(access: WorkspaceAccess, signal: AbortSignal): Promise<PeopleSource> {
  operatorOnly(access);
  return decodeSource(await send(`${path}/by-hand/withdraw`, access, body(access, "POST", {}, signal)));
}

export async function readPeopleSourceNow(access: WorkspaceAccess, signal: AbortSignal): Promise<PeopleSource> {
  operatorOnly(access);
  return decodeSource(await send(`${path}/read`, access, body(access, "POST", {}, signal)));
}

export async function listSourceAccounts(access: WorkspaceAccess, query: SourceAccountsQuery,
  signal: AbortSignal): Promise<SourceAccountsPage> {
  operatorOnly(access);
  const params = new URLSearchParams({ view: query.view });
  if (query.q.trim()) params.set("q", query.q.trim());
  if (query.page > 1) params.set("page", String(query.page));
  const { accounts, total, page, pageSize } = await send(`${path}/accounts?${params}`, access, { signal });
  if (!Array.isArray(accounts) || !accounts.every(isAccount) || !isNonNegativeSafeInteger(total)
    || !isNonNegativeSafeInteger(page) || !isNonNegativeSafeInteger(pageSize)) {
    throw new Error("Invalid accounts");
  }
  return { accounts, total, page, pageSize };
}

export async function decideSourceAccounts(access: WorkspaceAccess, provider: SourceProvider, decision: SourceDecision,
  accounts: Schemas["DecidedAccount"][], signal: AbortSignal): Promise<PeopleSource> {
  operatorOnly(access);
  return decodeSource(await send(`${path}/decisions`, access, body(access, "POST", { provider, decision, accounts }, signal)));
}
