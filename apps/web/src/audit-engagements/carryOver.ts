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
import type { ChosenVendor } from "./CreateEngagementVendors";
import type { EvidenceSelectionBundle } from "./EngagementEvidencePicker";
import type { AuditEngagement, RestrictedExportClass } from "./types";

export type EngagementCarryOver = components["schemas"]["EngagementCarryOver"];
export type CarriedReviewer = components["schemas"]["CarriedReviewer"];
export type CarriedRequest = components["schemas"]["CarriedRequest"];

/** The fields of the create form an earlier engagement fills in. */
export type CarriedForm = {
  title: string;
  assurance: AssuranceInput;
  period: { from: string; until: string };
  leadMemberId: string | undefined;
  otherReviewerIds: string[];
  restrictedExportClasses: RestrictedExportClass[];
  controls: EvidenceSelectionBundle["controls"];
  policies: EvidenceSelectionBundle["policies"];
  vendors: ChosenVendor[];
};

/** A field of `CarriedForm`, in the order of the form. */
export type CarriedField =
  | "title" | "type" | "period" | "firm" | "pack" | "scopeEntry" | "lead" | "otherReviewers" | "exportRestrictions"
  | "control" | "policy" | "vendor";

/** The form before anything is entered. */
export const EMPTY_CARRIED_FORM: CarriedForm = {
  title: "",
  assurance: { firm: "", scopeEntries: [] },
  period: { from: "", until: "" },
  leadMemberId: undefined,
  otherReviewerIds: [],
  restrictedExportClasses: [],
  controls: [],
  policies: [],
  vendors: [],
};

const LEFT_OUT_KINDS: ReadonlySet<unknown> = new Set(["scope_entry", "control", "policy", "vendor"]);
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
    || !listOf(payload.requests, (request) => isRecord(request) && isNamed({ ...request }) && typeof request.detail === "string" && isPositiveSafeInteger(request.number)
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
export function carriedValues(source: EngagementCarryOver): CarriedForm {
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
  };
}

/** Each field as a text that is equal when its value is, whatever the order of a list. */
function fieldKeys(form: CarriedForm): Record<CarriedField, string> {
  const ids = (items: readonly { id: string }[]) => items.map(({ id }) => id).sort().join();
  return {
    title: form.title.trim(),
    type: form.assurance.type ?? "",
    period: `${form.period.from}/${form.period.until}`,
    firm: form.assurance.firm.trim(),
    pack: form.assurance.pack ?? "",
    scopeEntry: ids(form.assurance.scopeEntries),
    lead: form.leadMemberId ?? "",
    otherReviewers: [...form.otherReviewerIds].sort().join(),
    exportRestrictions: [...form.restrictedExportClasses].sort().join(),
    control: ids(form.controls),
    policy: ids(form.policies),
    vendor: ids(form.vendors),
  };
}

/**
 * The form after taking over an earlier engagement. A field the operator changed by hand, so that it no longer holds
 * what the form last filled in, stays as it is and is named in `kept` when the earlier engagement has another value.
 */
export function mergeCarried(
  current: CarriedForm, filled: CarriedForm, carried: CarriedForm,
): { form: CarriedForm; kept: CarriedField[] } {
  const [now, before, next] = [fieldKeys(current), fieldKeys(filled), fieldKeys(carried)];
  const from = (field: CarriedField) => (now[field] === before[field] ? carried : current);
  const { type } = from("type").assurance;
  const { pack } = from("pack").assurance;
  return {
    form: {
      title: from("title").title,
      assurance: {
        firm: from("firm").assurance.firm,
        scopeEntries: from("scopeEntry").assurance.scopeEntries,
        ...(type ? { type } : {}),
        ...(pack ? { pack } : {}),
      },
      period: from("period").period,
      leadMemberId: from("lead").leadMemberId,
      otherReviewerIds: from("otherReviewers").otherReviewerIds,
      restrictedExportClasses: from("exportRestrictions").restrictedExportClasses,
      controls: from("control").controls,
      policies: from("policy").policies,
      vendors: from("vendor").vendors,
    },
    kept: (Object.keys(now) as CarriedField[]).filter((field) => now[field] !== before[field] && now[field] !== next[field]),
  };
}
