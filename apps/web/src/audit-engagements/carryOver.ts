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

/** The values of the create form an earlier engagement fills in, in the order of the form. */
export type CarriedForm = {
  title: string;
  type: AssuranceInput["type"];
  period: { from: string; until: string };
  firm: string;
  pack: string | undefined;
  scopeEntry: AssuranceInput["scopeEntries"];
  lead: string | undefined;
  otherReviewers: string[];
  exportRestrictions: RestrictedExportClass[];
  control: EvidenceSelectionBundle["controls"];
  policy: EvidenceSelectionBundle["policies"];
  vendor: ChosenVendor[];
};
export type CarriedField = keyof CarriedForm;

const VALUE_FIELDS = ["title", "type", "period", "firm", "pack", "lead"] as const;
const LIST_FIELDS = ["scopeEntry", "otherReviewers", "exportRestrictions", "control", "policy", "vendor"] as const;
type ValueField = (typeof VALUE_FIELDS)[number];
type ListField = (typeof LIST_FIELDS)[number];

/** The form before anything is entered. */
export const EMPTY_CARRIED_FORM: CarriedForm = {
  title: "",
  type: undefined,
  period: { from: "", until: "" },
  firm: "",
  pack: undefined,
  scopeEntry: [],
  lead: undefined,
  otherReviewers: [],
  exportRestrictions: [],
  control: [],
  policy: [],
  vendor: [],
};

/** What the operator did by hand: the values they entered, and the entries they added to and took off each list. */
export type HandEdits = {
  values: Partial<Pick<CarriedForm, ValueField>>;
  added: Partial<Record<ListField, ReadonlySet<string>>>;
  removed: Partial<Record<ListField, ReadonlySet<string>>>;
};
export const NO_HAND_EDITS: HandEdits = { values: {}, added: {}, removed: {} };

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
    || (payload.frameworkEditionInUse !== undefined && !isNonEmptyString(payload.frameworkEditionInUse))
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

/** The earlier engagement's framework, in the edition in use now. */
export function carriedPack({ engagement: { frameworkPack }, frameworkEditionInUse }: EngagementCarryOver): string | undefined {
  return frameworkPack ? packKey({ ...frameworkPack, edition: frameworkEditionInUse ?? frameworkPack.edition }) : undefined;
}

/** What the create form starts with when it takes over an earlier engagement. */
export function carriedValues(source: EngagementCarryOver): CarriedForm {
  const { engagement } = source;
  const type = isAuditTypeStated(engagement.assuranceType) ? engagement.assuranceType : undefined;
  // The as-of date is the auditor's to set, so only an operating period is proposed.
  const period = isPointInTime(type) ? undefined : nextPeriod(engagement);
  const available = source.reviewers.filter(({ availability }) => availability === "available");
  return {
    title: nextTitle(engagement, period ? yearsBetween(engagement.periodFrom, period.from) : 1),
    type,
    period: period ?? { from: "", until: "" },
    firm: engagement.auditorFirm ?? "",
    pack: carriedPack(source),
    scopeEntry: source.scopeEntries.map(({ id, kind, name }) => ({ id, kind: kind as ScopeSelectionItem["kind"], name })),
    lead: available.find(({ lead }) => lead)?.person.id,
    otherReviewers: available.filter(({ lead }) => !lead).map(({ person }) => person.id),
    exportRestrictions: engagement.restrictedExportClasses ?? [],
    control: source.controls,
    policy: source.policies,
    vendor: source.vendors.map(({ id, title }) => ({ id, label: title })),
  };
}

/** A value as a text that is equal when the value is, and empty when nothing is entered. */
function valueKey(form: CarriedForm, field: ValueField): string {
  if (field === "period") return [form.period.from, form.period.until].filter(Boolean).join("/");
  return (form[field] ?? "").trim();
}

type Entry = string | { id: string };
const entryId = (entry: Entry) => (typeof entry === "string" ? entry : entry.id);
const entriesOf = (form: CarriedForm, field: ListField): readonly Entry[] => form[field];
const idsOf = (form: CarriedForm, field: ListField) => new Set(entriesOf(form, field).map(entryId));

/**
 * The operator's edits so far: `edits` with what changed since the form was last filled in as `shown`. A value they
 * emptied counts as not entered, so an earlier engagement may fill it in again.
 */
export function handEdits(current: CarriedForm, shown: CarriedForm, edits: HandEdits): HandEdits {
  const values = { ...edits.values };
  const keep = <Field extends ValueField>(field: Field) => {
    const key = valueKey(current, field);
    if (key === "") delete values[field];
    else if (key !== valueKey(shown, field)) values[field] = current[field];
  };
  VALUE_FIELDS.forEach(keep);
  const added: HandEdits["added"] = {};
  const removed: HandEdits["removed"] = {};
  for (const field of LIST_FIELDS) {
    const [now, before] = [idsOf(current, field), idsOf(shown, field)];
    added[field] = new Set([...now].filter((id) => !before.has(id) || edits.added[field]?.has(id)));
    removed[field] = new Set([...before, ...(edits.removed[field] ?? [])].filter((id) => !now.has(id)));
  }
  return { values, added, removed };
}

/**
 * The form after taking over `carried`, with the operator's edits on top: an entered value stays, an added entry stays,
 * and one they took off does not come back. Everything else an earlier engagement had filled in goes. `kept` names the
 * fields where the edits make a difference to what `carried` holds.
 */
export function fillForm(current: CarriedForm, edits: HandEdits, carried: CarriedForm): { form: CarriedForm; kept: CarriedField[] } {
  const form = { ...carried };
  const kept = new Set<CarriedField>();
  const fillValue = <Field extends ValueField>(field: Field) => {
    if (!(field in edits.values)) return;
    form[field] = edits.values[field] as CarriedForm[Field];
    if (valueKey(form, field) !== valueKey(carried, field)) kept.add(field);
  };
  VALUE_FIELDS.forEach(fillValue);
  const fillList = <Field extends ListField>(field: Field) => {
    const [added, removed, offered] = [edits.added[field], edits.removed[field], idsOf(carried, field)];
    const taken = entriesOf(carried, field).filter((entry) => !removed?.has(entryId(entry)));
    const own = entriesOf(current, field).filter((entry) => added?.has(entryId(entry)) && !offered.has(entryId(entry)));
    form[field] = [...taken, ...own] as CarriedForm[Field];
    if (own.length > 0 || taken.length < offered.size) kept.add(field);
  };
  LIST_FIELDS.forEach(fillList);
  return { form, kept: (Object.keys(EMPTY_CARRIED_FORM) as CarriedField[]).filter((field) => kept.has(field)) };
}

/** How many entries of each list `carried` brought, without those the operator took off. */
export function takenCounts(carried: CarriedForm, { removed }: HandEdits): Record<ListField, number> {
  return Object.fromEntries(LIST_FIELDS.map((field) =>
    [field, [...idsOf(carried, field)].filter((id) => !removed[field]?.has(id)).length])) as Record<ListField, number>;
}
