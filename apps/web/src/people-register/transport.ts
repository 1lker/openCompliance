import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isNonBlankString, isNonNegativeSafeInteger, isOneOf, isRecord, isTimestamp } from "../shared/decoders";

type Schemas = components["schemas"];
export type RegisterPerson = Schemas["RegisterPerson"];
export type PeopleSummary = Schemas["PeopleSummary"];
export type PersonTaskCounts = Schemas["PersonTaskCounts"];
export type ScreeningState = Schemas["ScreeningState"];
export type Training = Schemas["Training"];
export type TrainingCounts = Schemas["TrainingCounts"];
export type TrainingDetail = Omit<Schemas["TrainingDetail"], "access">;
export type TrainingPersonStatus = Schemas["TrainingPersonStatus"];
export type TrainingCompletion = Schemas["TrainingCompletion"];
export type TrainingState = Schemas["TrainingState"];
export type TrainingMaterialKind = Schemas["TrainingMaterialKind"];
export type MyTraining = Schemas["MyTraining"];
export type TrainingAudienceInput = Schemas["TrainingAudienceInput"];
export type TrainingInput = Omit<Schemas["UpdateTraining"], "workspaceId" | "memberId">;

export type PeopleStatus = "active" | "left" | "all";
export type PeopleQuery = { q: string; status: PeopleStatus; overdue: boolean; group: string | null; page: number };
export type PeoplePage = {
  people: RegisterPerson[];
  total: number;
  page: number;
  pageSize: number;
  summary: PeopleSummary;
};

const SOURCES = ["member", "hr_roster", "manual"] as const satisfies readonly Schemas["PersonSource"][];
const ROLES = ["operator", "reviewer", "tester", "participant"] as const satisfies readonly Schemas["Role"][];
const SCREENING = ["completed", "pending", "unknown", "not_recorded"] as const satisfies readonly ScreeningState[];
const STATES = ["complete", "due", "overdue", "excluded"] as const satisfies readonly TrainingState[];
const MATERIALS = ["link", "video"] as const satisfies readonly TrainingMaterialKind[];

function isId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value);
}

function isNullable<T>(value: unknown, check: (item: unknown) => item is T): boolean {
  return value === null || check(value);
}

function isPersonRef(value: unknown): boolean {
  return isRecord(value) && typeof value.id === "string" && isPersonOf(value, value.id);
}

function isTaskCounts(value: unknown): value is PersonTaskCounts {
  return isRecord(value) && isNonNegativeSafeInteger(value.assigned) && isNonNegativeSafeInteger(value.done)
    && isNonNegativeSafeInteger(value.overdue);
}

function isGroup(value: unknown): boolean {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.name);
}

function isRegisterPerson(value: unknown): value is RegisterPerson {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.displayName)
    && isNullable(value.email, isNonBlankString) && isNullable(value.department, isNonBlankString)
    && isOneOf(SOURCES, value.source) && (value.memberRole === null || isOneOf(ROLES, value.memberRole))
    && typeof value.active === "boolean" && isControlDate(value.joinedOn) && isNullable(value.leftOn, isControlDate)
    && Array.isArray(value.groups) && value.groups.every(isGroup)
    && isNullable(value.excludedReason, isNonBlankString)
    && isTaskCounts(value.policies) && isTaskCounts(value.trainings)
    && isOneOf(SCREENING, value.screening) && isNullable(value.screeningCompletedOn, isControlDate);
}

function isSummary(value: unknown): value is PeopleSummary {
  return isRecord(value) && isNonNegativeSafeInteger(value.active) && isNonNegativeSafeInteger(value.excluded)
    && isNonNegativeSafeInteger(value.overduePolicies) && isNonNegativeSafeInteger(value.overdueTrainings);
}

function isTrainingCounts(value: unknown): value is TrainingCounts {
  return isRecord(value) && ["assigned", "complete", "due", "overdue", "excluded"]
    .every((key) => isNonNegativeSafeInteger(value[key]));
}

function isTraining(value: unknown): value is Training {
  if (!isRecord(value) || !isRecord(value.audience)) return false;
  const { audience } = value;
  return isId(value.id) && isNonBlankString(value.title) && isNullable(value.description, isNonBlankString)
    && isOneOf(MATERIALS, value.materialKind) && isNonBlankString(value.materialUrl)
    && isNonNegativeSafeInteger(value.dueDays)
    && (value.renewalMonths === null || isNonNegativeSafeInteger(value.renewalMonths))
    && isPersonRef(value.createdBy) && isTimestamp(value.createdAt) && isTimestamp(value.updatedAt)
    && typeof audience.everyone === "boolean"
    && Array.isArray(audience.groups) && audience.groups.every(isGroup)
    && Array.isArray(audience.people)
    && audience.people.every((person) => isRecord(person) && isId(person.id) && isNonBlankString(person.displayName))
    && isTrainingCounts(value.counts);
}

function isCompletion(value: unknown): value is TrainingCompletion {
  return isRecord(value) && isId(value.id) && isControlDate(value.completedOn)
    && isNullable(value.reference, isNonBlankString) && typeof value.selfAttested === "boolean"
    && isPersonRef(value.recordedBy) && isTimestamp(value.recordedAt);
}

function isPersonStatus(value: unknown): value is TrainingPersonStatus {
  return isRecord(value) && isId(value.personId) && isNonBlankString(value.displayName)
    && isNullable(value.email, isNonBlankString) && isOneOf(STATES, value.state)
    && isControlDate(value.assignedOn) && isNullable(value.dueOn, isControlDate)
    && (value.completion === null || isCompletion(value.completion));
}

function isMyTraining(value: unknown): value is MyTraining {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.title)
    && isNullable(value.description, isNonBlankString) && isOneOf(MATERIALS, value.materialKind)
    && isNonBlankString(value.materialUrl)
    && (value.renewalMonths === null || isNonNegativeSafeInteger(value.renewalMonths))
    && isOneOf(STATES, value.state) && isNullable(value.dueOn, isControlDate)
    && isNullable(value.completedOn, isControlDate);
}

/** Sends a request as the signed-in member, in any role, and checks the answer names the same session. */
async function send(path: string, access: WorkspaceAccess, init: RequestInit = {}): Promise<Record<string, unknown>> {
  const response = await fetch(path, { ...init, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  if (response.status === 204) return {};
  if (!isRecord(payload) || !isRecord(payload.access)
    || !sameMemberScope(payload.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
    throw new ControlScopeError();
  }
  return payload;
}

function operatorOnly(access: WorkspaceAccess) {
  if (access.role !== "operator") throw new ControlScopeError();
}

function body(access: WorkspaceAccess, method: "POST" | "PUT", input: object, signal: AbortSignal): RequestInit {
  return {
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...input }),
    signal,
  };
}

export async function listPeople(access: WorkspaceAccess, query: PeopleQuery, signal: AbortSignal): Promise<PeoplePage> {
  operatorOnly(access);
  const params = new URLSearchParams();
  if (query.q.trim()) params.set("q", query.q.trim());
  if (query.status !== "active") params.set("status", query.status);
  if (query.overdue) params.set("overdue", "true");
  if (query.group) params.set("group", query.group);
  if (query.page > 1) params.set("page", String(query.page));
  const suffix = params.toString() ? `?${params}` : "";
  const payload = await send(`/api/program/people${suffix}`, access, { signal });
  const { people, total, page, pageSize, summary } = payload;
  if (!Array.isArray(people) || !people.every(isRegisterPerson) || !isNonNegativeSafeInteger(total)
    || !isNonNegativeSafeInteger(page) || !isNonNegativeSafeInteger(pageSize) || !isSummary(summary)) {
    throw new Error("Invalid people page");
  }
  return { people, total, page, pageSize, summary };
}

const trainingsPath = "/api/program/trainings";

export async function listTrainings(access: WorkspaceAccess, signal: AbortSignal): Promise<Training[]> {
  operatorOnly(access);
  const { trainings } = await send(trainingsPath, access, { signal });
  if (!Array.isArray(trainings) || !trainings.every(isTraining)) throw new Error("Invalid trainings");
  return trainings;
}

function decodeDetail(payload: Record<string, unknown>): TrainingDetail {
  const { training, people } = payload;
  if (!isTraining(training) || !Array.isArray(people) || !people.every(isPersonStatus)) {
    throw new Error("Invalid training");
  }
  return { training, people };
}

export async function readTraining(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<TrainingDetail> {
  operatorOnly(access);
  return decodeDetail(await send(`${trainingsPath}/${encodeURIComponent(id)}`, access, { signal }));
}

export async function createTraining(access: WorkspaceAccess, input: TrainingInput, requestId: string,
  signal: AbortSignal): Promise<TrainingDetail> {
  operatorOnly(access);
  return decodeDetail(await send(trainingsPath, access, body(access, "POST", { ...input, requestId }, signal)));
}

export async function updateTraining(access: WorkspaceAccess, id: string, input: TrainingInput,
  signal: AbortSignal): Promise<TrainingDetail> {
  operatorOnly(access);
  return decodeDetail(await send(`${trainingsPath}/${encodeURIComponent(id)}`, access, body(access, "PUT", input, signal)));
}

export async function archiveTraining(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<void> {
  operatorOnly(access);
  await send(`${trainingsPath}/${encodeURIComponent(id)}/archive`, access, body(access, "POST", {}, signal));
}

export async function recordTrainingCompletion(access: WorkspaceAccess, id: string,
  input: { personId: string; completedOn: string; reference?: string }, signal: AbortSignal): Promise<TrainingPersonStatus> {
  operatorOnly(access);
  const { person } = await send(`${trainingsPath}/${encodeURIComponent(id)}/completions`, access,
    body(access, "POST", input, signal));
  if (!isPersonStatus(person)) throw new Error("Invalid completion");
  return person;
}

export async function withdrawTrainingCompletion(access: WorkspaceAccess, id: string, completionId: string,
  signal: AbortSignal): Promise<void> {
  operatorOnly(access);
  await send(`${trainingsPath}/${encodeURIComponent(id)}/completions/${encodeURIComponent(completionId)}/withdraw`,
    access, body(access, "POST", {}, signal));
}

export async function listMyTrainings(access: WorkspaceAccess, signal: AbortSignal): Promise<MyTraining[]> {
  const { trainings } = await send("/api/trainings/mine", access, { signal });
  if (!Array.isArray(trainings) || !trainings.every(isMyTraining)) throw new Error("Invalid trainings");
  return trainings;
}

export async function completeMyTraining(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<MyTraining> {
  const payload = await send(`/api/trainings/${encodeURIComponent(id)}/complete`, access, body(access, "POST", {}, signal));
  if (!isMyTraining(payload)) throw new Error("Invalid training");
  return payload;
}
