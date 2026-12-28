import { inlineCount, translate } from "../i18n/people";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate } from "../controls/transport";
import type { components } from "../generated/schema";
import { isClosedRole } from "../members/transport";
import { isPersonOf } from "../people/personRecord";
import { parseContentDispositionFilename } from "../policies/transport";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isNonBlankString, isNonNegativeSafeInteger, isOneOf, isRecord, isTimestamp } from "../shared/decoders";
import type { LeaverPeriod, LeaverStateFilter } from "./route";
import { csvSeparator } from "../shared/download";

type Schemas = components["schemas"];
type Checklist = {
  kind: "checklist";
  owner: Schemas["PersonRef"];
  ownerEligible: boolean;
  dueOffsetDays: number;
  evidenceRequired: boolean;
};
type AccessKind = Exclude<Schemas["OffboardingSystemKind"], "checklist" | "service_account">;
type Definition = Checklist | { kind: AccessKind; evidenceRequired: true; owner: null; ownerEligible: null; dueOffsetDays: null };
/** A service account the leaver answered for: it ends on its own, and its owner is who answers for it or took it over. */
type ServiceAccount = {
  kind: "service_account";
  owner: Schemas["PersonRef"];
  ownerEligible: null;
  dueOffsetDays: null;
  evidenceRequired: false;
  serviceAccountId: string;
  confirmation: null;
};
export type OffboardingRecord = Omit<Schemas["OffboardingRecord"], "items"> & { items: OffboardingItem[] };
export type OffboardingItem = Schemas["OffboardingItem"] & (Definition | ServiceAccount);
export type OffboardingState = Schemas["OffboardingState"];
export type OffboardingSystem = Schemas["OffboardingSystem"] & Definition;
export type OffboardingConnector = Schemas["OffboardingConnector"];
export type OffboardingSettings = Schemas["OffboardingSettings"];
export type OffboardingVendor = Schemas["OffboardingVendor"];
export type OffboardingSummary = Schemas["OffboardingSummary"];
export type NewSystem = { name: string } & (
  | { kind: "system" | "shared_account" }
  | (Omit<Checklist, "owner" | "ownerEligible"> & { ownerMemberId: string })
);

export type OffboardingQuery = { period: LeaverPeriod; state: LeaverStateFilter; page: number };
export type OffboardingPage = {
  settings: OffboardingSettings;
  systems: OffboardingSystem[];
  connectors: OffboardingConnector[];
  records: OffboardingRecord[];
  total: number;
  page: number;
  pageSize: number;
  summary: OffboardingSummary;
};

const STATES = ["overdue", "late", "open", "on_time", "nothing_to_check"] as const satisfies readonly OffboardingState[];
const KINDS = ["connector", "system", "shared_account", "checklist"] as const satisfies readonly Definition["kind"][];
const EVIDENCE = ["observed", "confirmed", "still_active", "recorded", "not_verified"] as const satisfies readonly Schemas["OffboardingEvidence"][];
const MEMBERSHIPS = ["open", "last_administrator", "recovery_account", "closed_with_departure",
  "closed_since", "several_accounts"] as const satisfies readonly Schemas["AppMembership"][];
const VENDOR_STATUSES = ["proposed", "approved", "in_use", "ended"] as const satisfies readonly OffboardingVendor["status"][];
const ENDS = ["revoked", "expired", "handed_over"] as const satisfies readonly Schemas["OffboardingServiceAccountEnd"][];

const path = "/api/program/offboarding";

/** `3 of 4 systems removed`. Nothing when no system applies: the state says so. */
export function removalText(record: OffboardingRecord): string | undefined {
  const { systems, onTime, late } = record.counts;
  const progress = { done: inlineCount(onTime + late), total: inlineCount(systems) };
  if (record.items.some((item) => item.kind === "checklist")) return translate("leaverList.completed", progress);
  if (systems === 0) return undefined;
  return translate("leaverList.removed", { count: systems, ...progress });
}

function isId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value);
}

function isNullable<T>(value: unknown, check: (item: unknown) => item is T): boolean {
  return value === null || check(value);
}

function isCount(value: unknown, keys: readonly string[]): boolean {
  return isRecord(value) && keys.every((key) => isNonNegativeSafeInteger(value[key]));
}

function isDefinition(value: Record<string, unknown>): boolean {
  if (value.kind !== "checklist") return isOneOf(KINDS, value.kind) && value.evidenceRequired === true
    && value.owner === null && value.ownerEligible === null && value.dueOffsetDays === null;
  return typeof value.ownerEligible === "boolean" && isRecord(value.owner) && isNonBlankString(value.owner.id) && isPersonOf(value.owner, value.owner.id)
    && isNonNegativeSafeInteger(value.dueOffsetDays) && value.dueOffsetDays <= 365
    && typeof value.evidenceRequired === "boolean";
}

function isConfirmation(value: unknown, optional: boolean): boolean {
  return isRecord(value) && isId(value.id) && isControlDate(value.removedOn)
    && (isNonBlankString(value.reference) || (optional && value.reference === ""))
    && isRecord(value.confirmedBy) && typeof value.confirmedBy.id === "string"
    && isPersonOf(value.confirmedBy, value.confirmedBy.id) && isTimestamp(value.confirmedAt)
    && Array.isArray(value.documents)
    && value.documents.every((document) => isRecord(document) && isId(document.id) && (document.title === undefined || isNonBlankString(document.title)));
}

function isSample(value: unknown): boolean {
  return isRecord(value) && isNonBlankString(value.engagementId) && isNonBlankString(value.engagementTitle)
    && isTimestamp(value.sampledAt);
}

/** A service account ends when it is revoked, expires or is handed over: never by a confirmation. */
function isServiceAccount(value: Record<string, unknown>): boolean {
  if (value.kind !== "service_account") return value.serviceAccountId === null && value.serviceAccountEnd === null;
  const ended = value.evidence === "recorded"
    ? isOneOf(ENDS, value.serviceAccountEnd) && isControlDate(value.removedOn) && (value.state === "late" || value.state === "on_time")
    : value.evidence === "not_verified" && value.serviceAccountEnd === null && value.removedOn === null;
  return ended && isId(value.serviceAccountId) && value.systemId === null && value.confirmation === null
    && value.evidenceRequired === false && value.ownerEligible === null && value.dueOffsetDays === null
    && isRecord(value.owner) && isNonBlankString(value.owner.id) && isPersonOf(value.owner, value.owner.id);
}

function isItem(value: unknown): value is OffboardingItem {
  return isRecord(value) && isNonBlankString(value.key) && isServiceAccount(value)
    && (value.kind === "service_account" || isDefinition(value)) && isNonBlankString(value.name)
    && isControlDate(value.deadlineOn)
    && isNullable(value.targetName, isNonBlankString) && isNullable(value.systemId, isId)
    && isNullable(value.vendorId, isId) && isOneOf(STATES, value.state) && isOneOf(EVIDENCE, value.evidence)
    && (value.evidence !== "recorded" || value.kind === "service_account")
    && isNullable(value.removedOn, isControlDate) && isNullable(value.observedAt, isTimestamp)
    && isNullable(value.observedCheckId, isNonBlankString) && isNullable(value.lastActiveAt, isTimestamp)
    && (value.confirmation === null || isConfirmation(value.confirmation, value.evidenceRequired === false))
    && (value.kind !== "checklist" || validChecklistEvidence(value));
}

function validChecklistEvidence(item: Record<string, unknown>): boolean {
  if (item.state === "late" || item.state === "on_time") {
    return item.evidence === "confirmed" && isRecord(item.confirmation) && item.removedOn === item.confirmation.removedOn;
  }
  return item.evidence === "not_verified" && item.confirmation === null && item.removedOn === null;
}

function isVendorChange(value: unknown): boolean {
  return isRecord(value) && isNonBlankString(value.name) && typeof value.added === "boolean" && isTimestamp(value.at)
    && isRecord(value.by) && typeof value.by.id === "string" && isPersonOf(value.by, value.by.id);
}

function isOffboardingRecord(value: unknown): value is OffboardingRecord {
  if (!isRecord(value) || !isRecord(value.person)) return false;
  const { person } = value;
  return isId(value.id) && isId(person.id) && isNonBlankString(person.displayName)
    && isNullable(person.email, isNonBlankString) && isNullable(person.department, isNonBlankString)
    && isControlDate(value.leftOn) && isTimestamp(value.recordedAt) && typeof value.reason === "string"
    && isControlDate(value.deadlineOn) && isOneOf(STATES, value.state)
    && isCount(value.counts, ["systems", "onTime", "late", "open", "overdue"])
    && Array.isArray(value.items) && value.items.every(isItem)
    && Array.isArray(value.vendorChanges) && value.vendorChanges.every(isVendorChange)
    && Array.isArray(value.samples) && value.samples.every(isSample)
    && typeof value.undoable === "boolean" && (value.appMembership === null || isOneOf(MEMBERSHIPS, value.appMembership))
    && (value.closedRole === null || isClosedRole(value.closedRole));
}

function isSystem(value: unknown): value is OffboardingSystem {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.name) && isDefinition(value)
    && isTimestamp(value.createdAt) && isNullable(value.archivedAt, isTimestamp);
}

function isConnector(value: unknown): value is OffboardingConnector {
  return isRecord(value) && isNonBlankString(value.key) && isNonBlankString(value.provider)
    && isNonBlankString(value.name) && isNonBlankString(value.targetName) && isTimestamp(value.lastRunAt);
}

function isSettings(value: unknown): value is OffboardingSettings {
  return isRecord(value) && isNonNegativeSafeInteger(value.removalDays) && typeof value.isDefault === "boolean";
}

/** Sends a request as the signed-in operator and checks the answer names the same session. */
async function send(url: string, access: WorkspaceAccess, init: RequestInit = {}): Promise<Record<string, unknown>> {
  if (access.role !== "operator") throw new ControlScopeError();
  const response = await fetch(url, { ...init, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  if (!isRecord(payload) || !isRecord(payload.access)
    || !sameMemberScope(payload.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
    throw new ControlScopeError();
  }
  return payload;
}

function body(access: WorkspaceAccess, method: "POST" | "PUT", input: object, signal: AbortSignal): RequestInit {
  return {
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...input }),
    signal,
  };
}

function isoDay(date: Date): string {
  return date.toISOString().slice(0, 10);
}

/** The end dates a period covers, counted in UTC from `now`. */
export function periodRange(period: LeaverPeriod, now = new Date()): { from?: string; to?: string } {
  const year = now.getUTCFullYear();
  const daysAgo = (days: number) => isoDay(new Date(now.getTime() - days * 86_400_000));
  switch (period) {
    case "90d": return { from: daysAgo(90) };
    case "12m": return { from: daysAgo(365) };
    case "year": return { from: `${year}-01-01` };
    case "last_year": return { from: `${year - 1}-01-01`, to: `${year - 1}-12-31` };
    default: return {};
  }
}

export function periodParams(period: LeaverPeriod): URLSearchParams {
  const params = new URLSearchParams();
  const { from, to } = periodRange(period);
  if (from) params.set("from", from);
  if (to) params.set("to", to);
  return params;
}

export async function listOffboarding(access: WorkspaceAccess, query: OffboardingQuery,
  signal: AbortSignal): Promise<OffboardingPage> {
  const params = periodParams(query.period);
  if (query.state !== "all") params.set("state", query.state);
  if (query.page > 1) params.set("page", String(query.page));
  const suffix = params.toString() ? `?${params}` : "";
  const payload = await send(`${path}${suffix}`, access, { signal });
  const { settings, systems, connectors, records, total, page, pageSize, summary } = payload;
  if (!isSettings(settings) || !Array.isArray(systems) || !systems.every(isSystem)
    || !Array.isArray(connectors) || !connectors.every(isConnector)
    || !Array.isArray(records) || !records.every(isOffboardingRecord)
    || !isNonNegativeSafeInteger(total) || !isNonNegativeSafeInteger(page) || !isNonNegativeSafeInteger(pageSize)
    || !isCount(summary, ["leavers", "overdue", "late", "open", "onTime", "nothingToCheck"])) {
    throw new Error("Invalid leavers page");
  }
  return { settings, systems, connectors, records, total, page, pageSize, summary: summary as OffboardingSummary };
}

function decodeRecord(payload: Record<string, unknown>): OffboardingRecord {
  if (!isOffboardingRecord(payload.record)) throw new Error("Invalid leaver");
  return payload.record;
}

export async function confirmRemoval(access: WorkspaceAccess, id: string,
  input: { itemKey: string; removedOn: string; reference: string; documentIds: string[] },
  signal: AbortSignal): Promise<OffboardingRecord> {
  return decodeRecord(await send(`${path}/${encodeURIComponent(id)}/confirmations`, access,
    body(access, "POST", input, signal)));
}

/**
 * The offboarding record that answers a sampled leaver of an audit population, for program management and for the
 * engagement's audit team. The answer must name the session that asked.
 */
export async function readSampledOffboarding(access: WorkspaceAccess, engagementId: string, populationId: string,
  ordinal: number, signal: AbortSignal): Promise<OffboardingRecord> {
  const url = `/api/audit-engagements/${encodeURIComponent(engagementId)}/populations/${encodeURIComponent(populationId)}/samples/${ordinal}/offboarding`;
  const response = await fetch(url, { cache: "no-store", signal });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  if (!isRecord(payload) || !isRecord(payload.access)
    || !sameMemberScope(payload.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
    throw new ControlScopeError();
  }
  return decodeRecord(payload);
}

export async function withdrawConfirmation(access: WorkspaceAccess, id: string, confirmationId: string,
  signal: AbortSignal): Promise<OffboardingRecord> {
  return decodeRecord(await send(
    `${path}/${encodeURIComponent(id)}/confirmations/${encodeURIComponent(confirmationId)}/withdraw`,
    access, body(access, "POST", {}, signal),
  ));
}

function isVendor(value: unknown): value is OffboardingVendor {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.name) && isOneOf(VENDOR_STATUSES, value.status);
}

/** The recorded vendors a leaver's list does not name yet, those in use first. */
export async function listLeaverVendors(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<OffboardingVendor[]> {
  const { vendors } = await send(`${path}/${encodeURIComponent(id)}/vendors`, access, { signal });
  if (!Array.isArray(vendors) || !vendors.every(isVendor)) throw new Error("Invalid vendors");
  return vendors;
}

export async function addLeaverVendors(access: WorkspaceAccess, id: string, vendorIds: string[],
  signal: AbortSignal): Promise<OffboardingRecord> {
  return decodeRecord(await send(`${path}/${encodeURIComponent(id)}/vendors`, access,
    body(access, "POST", { vendorIds }, signal)));
}

export async function removeLeaverVendor(access: WorkspaceAccess, id: string, vendorId: string,
  signal: AbortSignal): Promise<OffboardingRecord> {
  return decodeRecord(await send(`${path}/${encodeURIComponent(id)}/vendors/${encodeURIComponent(vendorId)}/remove`, access,
    body(access, "POST", {}, signal)));
}

export async function saveRemovalDays(access: WorkspaceAccess, removalDays: number,
  signal: AbortSignal): Promise<OffboardingSettings> {
  const { settings } = await send(`${path}/settings`, access, body(access, "PUT", { removalDays }, signal));
  if (!isSettings(settings)) throw new Error("Invalid settings");
  return settings;
}

export async function addSystem(access: WorkspaceAccess, input: NewSystem,
  signal: AbortSignal): Promise<OffboardingSystem> {
  const { system } = await send(`${path}/systems`, access, body(access, "POST", input, signal));
  if (!isSystem(system)) throw new Error("Invalid system");
  return system;
}

export async function archiveSystem(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<OffboardingSystem> {
  const { system } = await send(`${path}/systems/${encodeURIComponent(id)}/archive`, access,
    body(access, "POST", {}, signal));
  if (!isSystem(system)) throw new Error("Invalid system");
  return system;
}

/** The leavers of a period as CSV, with the file name the server chose. */
export async function exportOffboarding(access: WorkspaceAccess, period: LeaverPeriod,
  signal: AbortSignal): Promise<{ blob: Blob; filename: string }> {
  if (access.role !== "operator") throw new ControlScopeError();
  const params = periodParams(period);
  params.set("separator", csvSeparator());
  const response = await fetch(`${path}/export?${params}`, { cache: "no-store", signal });
  if (!response.ok) {
    const payload: unknown = await response.json().catch(() => undefined);
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  }
  const blob = await response.blob();
  return { blob, filename: parseContentDispositionFilename(response.headers.get("Content-Disposition"), "leavers.csv") };
}
