import { packKey } from "../framework-packs/transport";
import type { components } from "../generated/schema";
import { isMember, dayBefore, isAuditEngagement } from "./helpers";
import { isProgramRecordId, isScopeKind } from "../program-scope/transport";
import type { ScopeSelectionItem } from "../program-scope/ScopeEntryPicker";
import { isRevisionNumber } from "../controls/controlChoices";
import { optionalPersonOf } from "../people/personRecord";
import { ControlScopeError } from "../controls/transport";
import { sameAccess } from "../shared/access";
import { isNonEmptyString, isPositiveSafeInteger, isRecord } from "../shared/decoders";
import type { WorkspaceAccess } from "../api";
import type { AssuranceInput } from "./EngagementAssuranceFields";
import { isAuditTypeStated, isPointInTime } from "./assurance";
import { fetchJson } from "./http";
import type { AuditEngagement } from "./types";

export type EngagementCarryOver = components["schemas"]["EngagementCarryOver"];
export type CarriedReviewer = components["schemas"]["CarriedReviewer"];
export type CarriedRequest = components["schemas"]["CarriedRequest"];

const LEFT_OUT_KINDS: ReadonlySet<unknown> = new Set(["scope_entry", "policy", "vendor"]);
const AVAILABILITIES: ReadonlySet<unknown> = new Set(["available", "removed", "no_access"]);
/** Months in a year, for periods that start and end on the same day of a month. */
const MONTHS_PER_YEAR = 12;

function isNamed(value: unknown): value is { id: string; title: string } {
  return isRecord(value) && isNonEmptyString(value.id) && typeof value.title === "string";
}

function isPerson(value: unknown): boolean {
  return isRecord(value) && isNonEmptyString(value.id) && Boolean(optionalPersonOf(value, value.id));
}

function listOf(value: unknown, isItem: (item: unknown) => boolean): boolean {
  return Array.isArray(value) && value.every(isItem);
}

/** What a new engagement can take over from an earlier one. */
export async function readCarryOver(
  access: WorkspaceAccess, engagementId: string, signal: AbortSignal,
): Promise<EngagementCarryOver> {
  const payload = await fetchJson(`/api/audit-engagements/${encodeURIComponent(engagementId)}/carry-over`, {
    method: "GET",
    signal,
  });
  if (!isRecord(payload) || !isMember(payload.access) || !isAuditEngagement(payload.engagement)
    || !listOf(payload.scopeEntries, (entry) => isRecord(entry) && isProgramRecordId(entry.id)
      && isNonEmptyString(entry.name) && isScopeKind(entry.kind))
    || !listOf(payload.controls, (control) => isNamed(control) && isRevisionNumber((control as { revision?: unknown }).revision))
    || !listOf(payload.policies, isNamed)
    || !listOf(payload.vendors, isNamed)
    || !listOf(payload.leftOut, (record) => isRecord(record) && LEFT_OUT_KINDS.has(record.kind) && typeof record.title === "string")
    || !listOf(payload.reviewers, (reviewer) => isRecord(reviewer) && isPerson(reviewer.person)
      && typeof reviewer.lead === "boolean" && AVAILABILITIES.has(reviewer.availability))
    || !listOf(payload.requests, (request) => isRecord(request) && isNamed({ ...request }) && isPositiveSafeInteger(request.number)
      && (request.owner === null || isPerson(request.owner)) && typeof request.ownerAnswers === "boolean")) {
    throw new Error("Invalid engagement carry-over");
  }
  if (!sameAccess(access, payload.access) || payload.engagement.id !== engagementId) throw new ControlScopeError();
  return payload as EngagementCarryOver;
}

function addMonths(date: string, months: number): string {
  const [year, month, day] = date.split("-").map(Number) as [number, number, number];
  const next = new Date(Date.UTC(year, month - 1 + months, day));
  // A day the month does not have (31 April) becomes its last day.
  if (next.getUTCDate() !== day) next.setUTCDate(0);
  return next.toISOString().slice(0, 10);
}

/**
 * The period right after an engagement's, as long as it was: whole months when it covered whole months, else the same
 * number of days. `from` is its first day and `until` its last.
 */
export function nextPeriod(engagement: Pick<AuditEngagement, "periodFrom" | "periodUntil">): { from: string; until: string } {
  const { periodFrom, periodUntil } = engagement;
  const [fromYear, fromMonth] = periodFrom.split("-").map(Number) as [number, number];
  const [untilYear, untilMonth] = periodUntil.split("-").map(Number) as [number, number];
  const months = (untilYear - fromYear) * MONTHS_PER_YEAR + untilMonth - fromMonth;
  const end = months > 0 && addMonths(periodFrom, months) === periodUntil
    ? addMonths(periodUntil, months)
    : new Date(2 * Date.parse(periodUntil) - Date.parse(periodFrom)).toISOString().slice(0, 10);
  return { from: periodUntil, until: dayBefore(end) };
}

/** The title with the earlier period's years moved to the new period; an edition year ("27001:2022") stays. */
export function nextTitle(engagement: Pick<AuditEngagement, "title" | "periodFrom" | "periodUntil">, years: number): string {
  const first = Number(engagement.periodFrom.slice(0, 4));
  const last = Number(dayBefore(engagement.periodUntil).slice(0, 4));
  return engagement.title.replace(/(?<![\d:])\d{4}(?!\d)/g, (text) => {
    const year = Number(text);
    return year >= first && year <= last ? String(year + years) : text;
  });
}

/** Whole years, at least none, between the starts of the earlier period and the new one. */
export function yearsBetween(from: string, next: string): number {
  return Number(next.slice(0, 4)) - Number(from.slice(0, 4));
}

/** What the create form starts with when it takes over an earlier engagement. */
export function carriedValues(source: EngagementCarryOver) {
  const { engagement } = source;
  const type = isAuditTypeStated(engagement.assuranceType) ? engagement.assuranceType : undefined;
  // The as-of date is the auditor's to set, so only an operating period is proposed.
  const period = isPointInTime(type) ? undefined : nextPeriod(engagement);
  const available = source.reviewers.filter(({ availability }) => availability === "available");
  const assurance: AssuranceInput = {
    firm: engagement.auditorFirm ?? "",
    scopeEntries: source.scopeEntries.map(({ id, kind, name }) => ({ id, kind: kind as ScopeSelectionItem["kind"], name })),
    ...(type ? { type } : {}),
    ...(engagement.frameworkPack ? { pack: packKey(engagement.frameworkPack) } : {}),
  };
  return {
    title: nextTitle(engagement, period ? yearsBetween(engagement.periodFrom, period.from) : 1),
    assurance,
    period: period ?? { from: "", until: "" },
    leadMemberId: available.find(({ lead }) => lead)?.person.id,
    otherReviewerIds: available.filter(({ lead }) => !lead).map(({ person }) => person.id),
    restrictedExportClasses: engagement.restrictedExportClasses ?? [],
    controls: source.controls,
    policies: source.policies,
    vendors: source.vendors.map(({ id, title }) => ({ id, label: title })),
    requestIds: source.requests.map(({ id }) => id),
  };
}
