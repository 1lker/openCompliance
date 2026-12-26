import { inlineCount, translate } from "../i18n/people";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import { parseContentDispositionFilename } from "../policies/transport";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isNonBlankString, isNonNegativeSafeInteger, isOneOf, isRecord, isTimestamp } from "../shared/decoders";
import { MAX_DUE_OFFSET_DAYS } from "./constants";
import { periodParams } from "./offboardingTransport";
import type { LeaverPeriod, NewHireStateFilter } from "./route";
import { todayUtc } from "./today";
import { csvSeparator } from "../shared/download";

type Schemas = components["schemas"];
export type NewHireRecord = Schemas["NewHireRecord"];
export type NewHireStep = Schemas["NewHireStep"];
export type NewHireRecordedStep = Schemas["NewHireRecordedStep"];
export type NewHireTeamStep = Schemas["NewHireTeamStep"];
export type NewHireQuery = { period: LeaverPeriod; state: NewHireStateFilter; page: number };
export type NewHireSteps = { recordedSteps: NewHireRecordedStep[]; teamSteps: NewHireTeamStep[] };
export type NewHirePage = NewHireSteps
  & Pick<Schemas["NewHirePage"], "records" | "total" | "page" | "pageSize" | "summary">;

const STATES = ["overdue", "in_progress", "completed_late", "completed", "left"] as const satisfies readonly Schemas["NewHireState"][];
const STEP_STATES = ["overdue", "open", "late", "on_time", "done", "left_open", "not_required"] as const satisfies readonly Schemas["NewHireStepState"][];
const KINDS = ["policies", "trainings", "screening", "device", "team"] as const satisfies readonly Schemas["NewHireStepKind"][];
const EVIDENCE = ["recorded", "confirmed", "partial", "not_recorded", "pending", "not_accepted",
  "outcomes_not_set", "not_decided", "needs_attention", "before_start", "nothing_assigned", "unreadable", "not_set_up",
  "excluded", "exempt", "removed"] as const satisfies readonly Schemas["NewHireEvidence"][];
const SUMMARY = ["newHires", "overdue", "inProgress", "completed", "left"] as const satisfies readonly (keyof Schemas["NewHireSummary"])[];

const path = "/api/program/new-hires";

/** The step's name in the reader's language: the team's own steps keep the name they were given. */
export function stepName(step: { kind: NewHireStep["kind"]; name?: string }): string {
  return step.kind === "team" ? step.name ?? "" : translate(`newHires.step.${step.kind}`);
}

/** `3 of 5 done`, or that nothing is asked for. */
export function progressText(record: NewHireRecord): string {
  return record.total === 0 ? translate("newHires.noSteps")
    : translate("newHires.progress", { done: inlineCount(record.done), total: inlineCount(record.total) });
}

/** Whether their first day, in UTC like every deadline, has come. */
export function hasStarted(record: Pick<NewHireRecord, "startOn">): boolean {
  return record.startOn <= todayUtc();
}

function isId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value);
}

function isNullable<T>(value: unknown, check: (item: unknown) => item is T): boolean {
  return value === null || check(value);
}

function isPerson(value: unknown): boolean {
  return isRecord(value) && isNonBlankString(value.id) && isPersonOf(value, value.id);
}

function isDueOffset(value: unknown): boolean {
  return isNonNegativeSafeInteger(value) && value <= MAX_DUE_OFFSET_DAYS;
}

function isConfirmation(value: unknown): boolean {
  return isRecord(value) && isId(value.id) && isControlDate(value.completedOn) && typeof value.reference === "string"
    && isPerson(value.confirmedBy) && isTimestamp(value.confirmedAt) && Array.isArray(value.documents)
    && value.documents.every((document) => isRecord(document) && isId(document.id) && (document.title === undefined || isNonBlankString(document.title)));
}

/** A step counts as done only with the day it was done and something that proves it. */
function isStep(value: unknown): value is NewHireStep {
  if (!isRecord(value)) return false;
  const done = value.state === "on_time" || value.state === "late" || value.state === "done";
  return isNonBlankString(value.key) && isOneOf(KINDS, value.kind) && isNonBlankString(value.name)
    && (value.owner === null || isPerson(value.owner))
    && (value.ownerEligible === null || typeof value.ownerEligible === "boolean")
    && isControlDate(value.deadlineOn) && isOneOf(STEP_STATES, value.state) && isOneOf(EVIDENCE, value.evidence)
    && (done ? isControlDate(value.completedOn) && (value.evidence === "recorded" || value.evidence === "confirmed")
      : value.completedOn === null)
    && isNonNegativeSafeInteger(value.done) && isNonNegativeSafeInteger(value.total)
    && isNullable(value.detail, isNonBlankString)
    && Array.isArray(value.questionsPassed) && value.questionsPassed.every((passed) =>
      isRecord(passed) && isNonBlankString(passed.training) && isNonNegativeSafeInteger(passed.questionVersion))
    && typeof value.confirmable === "boolean" && typeof value.evidenceRequired === "boolean"
    && (value.confirmation === null || isConfirmation(value.confirmation))
    && (value.evidence === "removed" ? isRemoval(value.removal) : value.removal === null);
}

/** A removed step says who removed it: without that the checklist would hide a change. */
function isRemoval(value: unknown): boolean {
  return isRecord(value) && isPerson(value.removedBy) && isTimestamp(value.removedAt);
}

function isDismissal(value: unknown): boolean {
  return isRecord(value) && (value.dismissedBy === null || isPerson(value.dismissedBy)) && isTimestamp(value.dismissedAt) && isNonBlankString(value.reason);
}

function isDateChange(value: unknown): boolean {
  return isRecord(value) && isNullable(value.stepKey, isNonBlankString) && isControlDate(value.fromDay)
    && isControlDate(value.toDay) && (value.changedBy === null || isPerson(value.changedBy)) && isTimestamp(value.changedAt);
}

function isNewHire(value: unknown): value is NewHireRecord {
  if (!isRecord(value) || !isRecord(value.person)) return false;
  const { person } = value;
  return isId(value.id) && isId(person.id) && isNonBlankString(person.displayName)
    && isNullable(person.email, isNonBlankString) && isNullable(person.department, isNonBlankString)
    && isControlDate(value.startOn) && (value.addedBy === null || isPerson(value.addedBy))
    && isTimestamp(value.recordedAt) && (value.leftOn === null || isControlDate(value.leftOn))
    && isOneOf(STATES, value.state) && isNonNegativeSafeInteger(value.done) && isNonNegativeSafeInteger(value.total)
    && (value.nextDueOn === null || isControlDate(value.nextDueOn))
    && Array.isArray(value.steps) && value.steps.every(isStep)
    && Array.isArray(value.samples) && value.samples.every((sample) => isRecord(sample)
      && isNonBlankString(sample.engagementId) && isNonBlankString(sample.engagementTitle) && isTimestamp(sample.sampledAt))
    && typeof value.dismissed === "boolean" && Array.isArray(value.dismissals) && value.dismissals.every(isDismissal)
    && (!value.dismissed || value.dismissals.length > 0)
    && Array.isArray(value.dateChanges) && value.dateChanges.every(isDateChange);
}

function isRecordedStep(value: unknown): value is NewHireRecordedStep {
  return isRecord(value) && isOneOf(KINDS, value.kind) && value.kind !== "team"
    && typeof value.tracked === "boolean" && typeof value.isDefault === "boolean" && typeof value.available === "boolean"
    && (value.owner === null || isPerson(value.owner))
    && (value.ownerEligible === null || typeof value.ownerEligible === "boolean")
    && (value.dueOffsetDays === null || isDueOffset(value.dueOffsetDays));
}

function isTeamStep(value: unknown): value is NewHireTeamStep {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.name) && isPerson(value.owner)
    && typeof value.ownerEligible === "boolean" && isDueOffset(value.dueOffsetDays)
    && typeof value.evidenceRequired === "boolean" && isControlDate(value.appliesFrom)
    && isTimestamp(value.createdAt) && (value.archivedAt === null || isTimestamp(value.archivedAt));
}

function decodeSteps({ recordedSteps, teamSteps }: Record<string, unknown>): NewHireSteps {
  if (!Array.isArray(recordedSteps) || !recordedSteps.every(isRecordedStep)
    || !Array.isArray(teamSteps) || !teamSteps.every(isTeamStep)) throw new Error("Invalid new hire steps");
  return { recordedSteps, teamSteps };
}

/** Sends a request and checks the answer names the same session. */
async function send(url: string, access: WorkspaceAccess, init: RequestInit = {}): Promise<Record<string, unknown>> {
  const response = await fetch(url, { ...init, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  if (!isRecord(payload) || !isRecord(payload.access)
    || !sameMemberScope(payload.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
    throw new ControlScopeError();
  }
  return payload;
}

function change(url: string, access: WorkspaceAccess, method: "POST" | "PUT", input: object,
  signal: AbortSignal): Promise<Record<string, unknown>> {
  return send(url, access, {
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...input }),
    signal,
  });
}

function decodeRecord({ record }: Record<string, unknown>): NewHireRecord {
  if (!isNewHire(record)) throw new Error("Invalid new hire");
  return record;
}

export async function listNewHires(access: WorkspaceAccess, query: NewHireQuery, signal: AbortSignal): Promise<NewHirePage> {
  const params = periodParams(query.period);
  if (query.state !== "all") params.set("state", query.state);
  if (query.page > 1) params.set("page", String(query.page));
  const payload = await send(`${path}${params.size ? `?${params}` : ""}`, access, { signal });
  const { records, total, page, pageSize, summary } = payload;
  if (!Array.isArray(records) || !records.every(isNewHire)
    || !isNonNegativeSafeInteger(total) || !isNonNegativeSafeInteger(page) || !isNonNegativeSafeInteger(pageSize)
    || !isRecord(summary) || !SUMMARY.every((key) => isNonNegativeSafeInteger(summary[key]))) {
    throw new Error("Invalid new hires page");
  }
  return { ...decodeSteps(payload), records, total, page, pageSize, summary: summary as NewHirePage["summary"] };
}

/** One new hire's checklist, for a link that names someone who is not on the loaded page of the list. */
export async function readNewHire(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<NewHireRecord> {
  return decodeRecord(await send(`${path}/${encodeURIComponent(id)}`, access, { signal }));
}

export async function addNewHire(access: WorkspaceAccess, input: { personId: string; startOn: string },
  signal: AbortSignal): Promise<NewHireRecord> {
  return decodeRecord(await change(path, access, "POST", input, signal));
}

export async function dismissNewHire(access: WorkspaceAccess, id: string, reason: string, signal: AbortSignal): Promise<void> {
  await change(`${path}/${encodeURIComponent(id)}/dismiss`, access, "POST", { reason }, signal);
}

export async function confirmStep(access: WorkspaceAccess, id: string,
  input: { stepKey: string; completedOn: string; reference: string; documentIds: string[] },
  signal: AbortSignal): Promise<NewHireRecord> {
  return decodeRecord(await change(`${path}/${encodeURIComponent(id)}/confirmations`, access, "POST", input, signal));
}

export async function withdrawStep(access: WorkspaceAccess, id: string, confirmationId: string,
  signal: AbortSignal): Promise<NewHireRecord> {
  return decodeRecord(await change(
    `${path}/${encodeURIComponent(id)}/confirmations/${encodeURIComponent(confirmationId)}/withdraw`,
    access, "POST", {}, signal,
  ));
}

export async function saveRecordedStep(access: WorkspaceAccess, kind: NewHireRecordedStep["kind"],
  input: { tracked: boolean; ownerMemberId?: string | null; dueOffsetDays?: number | null }, signal: AbortSignal): Promise<NewHireSteps> {
  return decodeSteps(await change(`${path}/recorded-steps/${kind}`, access, "PUT", input, signal));
}

export async function addStep(access: WorkspaceAccess,
  input: { name: string; ownerMemberId: string; dueOffsetDays: number; evidenceRequired: boolean; appliesFrom?: string },
  signal: AbortSignal): Promise<NewHireSteps> {
  return decodeSteps(await change(`${path}/steps`, access, "POST", input, signal));
}

export async function assignStep(access: WorkspaceAccess, id: string, ownerMemberId: string,
  signal: AbortSignal): Promise<NewHireSteps> {
  return decodeSteps(await change(`${path}/steps/${encodeURIComponent(id)}/owner`, access, "PUT", { ownerMemberId }, signal));
}

export async function archiveStep(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<NewHireSteps> {
  return decodeSteps(await change(`${path}/steps/${encodeURIComponent(id)}/archive`, access, "POST", {}, signal));
}

/** The checklist of a sampled person of an audit population, for program management and the engagement's audit team. */
export async function readSampledNewHire(access: WorkspaceAccess, engagementId: string, populationId: string,
  ordinal: number, signal: AbortSignal): Promise<NewHireRecord> {
  return decodeRecord(await send(
    `/api/audit-engagements/${encodeURIComponent(engagementId)}/populations/${encodeURIComponent(populationId)}/samples/${ordinal}/new-hire`,
    access, { signal },
  ));
}

/** The new hires of a period as CSV, with the file name the server chose. */
export async function exportNewHires(access: WorkspaceAccess, period: LeaverPeriod,
  signal: AbortSignal): Promise<{ blob: Blob; filename: string }> {
  if (access.role !== "operator") throw new ControlScopeError();
  const params = periodParams(period);
  params.set("separator", csvSeparator());
  const response = await fetch(`${path}/export?${params}`, { cache: "no-store", signal });
  if (!response.ok) {
    const payload: unknown = await response.json().catch(() => undefined);
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  }
  return {
    blob: await response.blob(),
    filename: parseContentDispositionFilename(response.headers.get("Content-Disposition"), "new-hires.csv"),
  };
}
