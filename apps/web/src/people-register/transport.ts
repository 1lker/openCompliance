import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate } from "../controls/transport";
import { declaredContentType, type DocumentLimits } from "../evidence-documents/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import { decodeDirectoryPerson } from "../policy-acknowledgements/transport";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isNonBlankString, isNonNegativeSafeInteger, isOneOf, isRecord, isTimestamp } from "../shared/decoders";
import { isSystemAccount, isSystemSource } from "./accountsTransport";

type Schemas = components["schemas"];
export type RegisterPerson = Schemas["RegisterPerson"];
export type PeopleSections = Schemas["PeopleSections"];
export const PEOPLE_SECTIONS = ["overdue", "inProgress", "complete", "nothingAssigned", "excluded", "left"] as const satisfies readonly (keyof PeopleSections & Schemas["PersonSection"])[];
export type PeopleSection = Schemas["PersonSection"];
export type PersonTaskCounts = Schemas["PersonTaskCounts"];
export type ScreeningState = Schemas["ScreeningState"];
export type Training = Schemas["Training"];
export type TrainingCounts = Schemas["TrainingCounts"];
export type TrainingDetail = Omit<Schemas["TrainingDetail"], "access">;
export type TrainingPersonStatus = Schemas["TrainingPersonStatus"];
export type TrainingCompletion = Schemas["TrainingCompletion"];
export type TrainingEvent = Schemas["TrainingEvent"];
export type ConnectorTraining = Schemas["ConnectorTraining"];
export type TrainingState = Schemas["TrainingState"];
export type TrainingMaterialKind = Schemas["TrainingMaterialKind"];
export type TrainingMaterialFile = Schemas["TrainingMaterialFile"];
export type MyTraining = Schemas["MyTraining"];
export type MyTrainingAnswered = Schemas["MyTrainingAnswered"];
export type TrainingQuestion = Schemas["TrainingQuestion"];
export type TrainingQuestionVersion = Schemas["TrainingQuestionVersion"];
export type TrainingAudienceInput = Schemas["TrainingAudienceInput"];
export type TrainingInput = Omit<Schemas["UpdateTraining"], "workspaceId" | "memberId" | "expectedUpdatedAt">;

export type PeopleStatus = "active" | "left" | "all";
export type PeopleQuery = { q: string; status: PeopleStatus; overdue: boolean; hrActive?: boolean; group: string | null; page: number; erasable?: boolean };
export type PeoplePage = {
  people: RegisterPerson[];
  total: number;
  page: number;
  pageSize: number;
  sections: PeopleSections;
};

const SOURCES = ["member", "hr_roster", "google_workspace", "okta", "entra", "manual"] as const satisfies readonly Schemas["PersonSource"][];
const ROLES = ["operator", "reviewer", "tester", "participant"] as const satisfies readonly Schemas["Role"][];
const SCREENING = ["completed", "pending", "unknown", "not_recorded"] as const satisfies readonly ScreeningState[];
const STATES = ["complete", "due", "overdue", "excluded"] as const satisfies readonly TrainingState[];
const MATERIALS = ["link", "video", "file", "text"] as const satisfies readonly TrainingMaterialKind[];

function isId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value);
}

export function isNullable<T>(value: unknown, check: (item: unknown) => item is T): boolean {
  return value === null || check(value);
}

function isPersonRef(value: unknown): boolean {
  return isRecord(value) && typeof value.id === "string" && isPersonOf(value, value.id);
}

function isMaterialFile(value: unknown): value is TrainingMaterialFile {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.fileName)
    && isNonNegativeSafeInteger(value.sizeBytes) && isNonBlankString(value.contentType) && isTimestamp(value.uploadedAt);
}

/** Inline material lives in the description, other kinds name either a file or an address. */
function isMaterial(value: Record<string, unknown>): boolean {
  if (!isOneOf(MATERIALS, value.materialKind)) return false;
  if (value.materialKind === "text") {
    return value.materialUrl === null && value.materialFile === null && isNonBlankString(value.description);
  }
  return value.materialKind === "file"
    ? value.materialUrl === null && isMaterialFile(value.materialFile)
    : isNonBlankString(value.materialUrl) && value.materialFile === null;
}

function isTaskCounts(value: unknown): value is PersonTaskCounts {
  return isRecord(value) && isNonNegativeSafeInteger(value.assigned) && isNonNegativeSafeInteger(value.done)
    && isNonNegativeSafeInteger(value.overdue);
}

function isGroup(value: unknown): boolean {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.name);
}

const CONNECTOR_TRAINING_STATES = ["completed", "past_due", "incomplete", "cancelled", "unknown"] as const;
const TRAINING_EVENT_KINDS = [
  "created", "changed", "questions_changed", "archived", "completion_recorded", "questions_passed", "completion_proof_added", "completion_withdrawn",
] as const;

function isConnectorTraining(value: unknown): value is ConnectorTraining {
  return isRecord(value) && isNonBlankString(value.source) && isNullable(value.contentName, isNonBlankString)
    && isOneOf(CONNECTOR_TRAINING_STATES, value.status) && isNullable(value.completedOn, isControlDate);
}

function isTrainingEvent(value: unknown): value is TrainingEvent {
  return isRecord(value) && isId(value.id) && isOneOf(TRAINING_EVENT_KINDS, value.kind) && isPersonRef(value.by)
    && isNullable(value.personName, isNonBlankString) && isNullable(value.questionVersion, isNonNegativeSafeInteger)
    && (value.kind !== "questions_passed" || value.questionVersion !== null) && isTimestamp(value.occurredAt);
}

function isRegisterPerson(value: unknown): value is RegisterPerson {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.displayName)
    && (value.manager === undefined || (isRecord(value.manager) && isId(value.manager.id)
      && isNonBlankString(value.manager.displayName) && isNullable(value.manager.email, isNonBlankString)))
    && isNullable(value.email, isNonBlankString) && isNullable(value.department, isNonBlankString)
    && isOneOf(SOURCES, value.source) && (value.memberRole === null || isOneOf(ROLES, value.memberRole))
    && typeof value.active === "boolean" && isControlDate(value.joinedOn) && isNullable(value.leftOn, isControlDate)
    && Array.isArray(value.groups) && value.groups.every(isGroup)
    && isNullable(value.excludedReason, isNonBlankString)
    && isTaskCounts(value.policies) && isTaskCounts(value.trainings)
    && isOneOf(SCREENING, value.screening) && isNullable(value.screeningCompletedOn, isControlDate)
    && isOneOf(PEOPLE_SECTIONS, value.section) && typeof value.erasable === "boolean";
}

function isSections(value: unknown): value is PeopleSections {
  return isRecord(value) && PEOPLE_SECTIONS.every((key) => isNonNegativeSafeInteger(value[key]));
}

function isTrainingCounts(value: unknown): value is TrainingCounts {
  return isRecord(value) && ["assigned", "complete", "due", "overdue", "excluded"]
    .every((key) => isNonNegativeSafeInteger(value[key]));
}

function isAsked(value: unknown): value is { question: string; options: string[] } {
  return isRecord(value) && isNonBlankString(value.question)
    && Array.isArray(value.options) && value.options.every(isNonBlankString);
}

function isQuestionVersion(value: unknown): value is TrainingQuestionVersion {
  return isRecord(value) && isNonNegativeSafeInteger(value.version) && isTimestamp(value.createdAt)
    && Array.isArray(value.questions) && value.questions.every((item) =>
      isAsked(item) && "answer" in item && isNonNegativeSafeInteger(item.answer) && item.answer < item.options.length);
}

function isTraining(value: unknown): value is Training {
  if (!isRecord(value) || !isRecord(value.audience)) return false;
  const { audience } = value;
  return isId(value.id) && isNonBlankString(value.title) && isNullable(value.description, isNonBlankString)
    && isMaterial(value)
    && isNonNegativeSafeInteger(value.dueDays)
    && (value.renewalMonths === null || isNonNegativeSafeInteger(value.renewalMonths))
    && isPersonRef(value.createdBy) && isTimestamp(value.createdAt) && isTimestamp(value.updatedAt)
    && typeof audience.everyone === "boolean"
    && Array.isArray(audience.groups) && audience.groups.every(isGroup)
    && Array.isArray(audience.people)
    && audience.people.every((person) => isRecord(person) && isId(person.id) && isNonBlankString(person.displayName))
    && isTrainingCounts(value.counts) && isNullable(value.questionVersion, isNonNegativeSafeInteger);
}

function isCompletion(value: unknown): value is TrainingCompletion {
  return isRecord(value) && isId(value.id) && isControlDate(value.completedOn)
    && isNullable(value.reference, isNonBlankString) && typeof value.selfAttested === "boolean"
    && isPersonRef(value.recordedBy) && isTimestamp(value.recordedAt)
    && isNullable(value.questionVersion, isNonNegativeSafeInteger)
    && (value.document === null || (isRecord(value.document) && isId(value.document.id) && (value.document.title === undefined || isNonBlankString(value.document.title))));
}

function isPersonStatus(value: unknown): value is TrainingPersonStatus {
  return isRecord(value) && isId(value.personId) && isNonBlankString(value.displayName)
    && isNullable(value.email, isNonBlankString) && isOneOf(STATES, value.state)
    && isControlDate(value.assignedOn) && isNullable(value.dueOn, isControlDate)
    && (value.completion === null || isCompletion(value.completion));
}

function isMyTraining(value: unknown): value is MyTraining {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.title)
    && isNullable(value.description, isNonBlankString) && isMaterial(value)
    && (value.renewalMonths === null || isNonNegativeSafeInteger(value.renewalMonths))
    && isOneOf(STATES, value.state) && isNullable(value.dueOn, isControlDate)
    && isNullable(value.completedOn, isControlDate) && isNullable(value.questionVersion, isNonNegativeSafeInteger)
    && Array.isArray(value.questions) && value.questions.every(isAsked);
}

async function answer(path: string, init: RequestInit) {
  const response = await fetch(path, { ...init, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  return { status: response.status, payload };
}

/** Sends a request as the signed-in member, in any role, and checks the answer names the same session. */
export async function send(path: string, access: WorkspaceAccess, init: RequestInit = {}): Promise<Record<string, unknown>> {
  const { status, payload } = await answer(path, init);
  if (status === 204) return {};
  if (!isRecord(payload) || !isRecord(payload.access)
    || !sameMemberScope(payload.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
    throw new ControlScopeError();
  }
  return payload;
}

export function operatorOnly(access: WorkspaceAccess) {
  if (access.role !== "operator") throw new ControlScopeError();
}

export function body(access: WorkspaceAccess, method: "POST" | "PUT", input: object, signal: AbortSignal): RequestInit {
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
  if (query.hrActive) params.set("hrActive", "true");
  if (query.group) params.set("group", query.group);
  if (query.erasable) params.set("erasable", "true");
  if (query.page > 1) params.set("page", String(query.page));
  const suffix = params.toString() ? `?${params}` : "";
  const payload = await send(`/api/program/people${suffix}`, access, { signal });
  const { people, total, page, pageSize, sections } = payload;
  if (!Array.isArray(people) || !people.every(isRegisterPerson) || !isNonNegativeSafeInteger(total)
    || !isNonNegativeSafeInteger(page) || !isNonNegativeSafeInteger(pageSize) || !isSections(sections)) {
    throw new Error("Invalid people page");
  }
  return { people, total, page, pageSize, sections };
}

export type PersonRecord = Omit<Schemas["PersonRecord"], "access">;
export type PersonTask = Schemas["PersonTask"];
export type PersonAccount = Schemas["PersonAccount"];

const TASK_STATES = ["overdue", "open", "done"] as const satisfies readonly PersonTask["state"][];
const ACCOUNT_STATES = ["to_decide", "kept", "changed", "removal_open", "removed"] as const satisfies readonly PersonAccount["state"][];

const ACCOUNT_SOURCES = ["workspace_members", "pasted_list", "connected", "csv"] as const satisfies readonly PersonAccount["source"][];

function isPersonTask(value: unknown): value is PersonTask {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.title) && isOneOf(TASK_STATES, value.state)
    && isNullable(value.dueOn, isControlDate) && isNullable(value.doneOn, isControlDate);
}

function isPersonAccount(value: unknown): value is PersonAccount {
  return isRecord(value) && isId(value.reviewId) && isNullable(value.systemAccountId, isId) && isOneOf(ACCOUNT_SOURCES, value.source) && isNonBlankString(value.systemName)
    && isNullable(value.provider, isNonBlankString) && isNonBlankString(value.account)
    && isNullable(value.role, isNonBlankString)
    && (value.groups === null || (Array.isArray(value.groups) && value.groups.every(isNonBlankString)))
    && isOneOf(ACCOUNT_STATES, value.state)
    && isNullable(value.removedOn, isControlDate) && isNullable(value.changedOn, isControlDate) && isTimestamp(value.asOf);
}

function isHrListedActive(value: unknown): value is Schemas["HrListedActive"] {
  const areNames = (names: unknown) => Array.isArray(names) && names.every(isNonBlankString);
  return isRecord(value) && areNames(value.sources) && areNames(value.leftSources) && isNullable(value.since, isControlDate)
    && isNullable(value.startsOn, isControlDate) && isTimestamp(value.readAt);
}

/** One person with each policy and training asked of them and their accounts in the connected systems and the newest access reviews. */
export async function readPersonRecord(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<PersonRecord> {
  operatorOnly(access);
  const { person, directoryPerson, hrActive, newHireId, policies, trainings, accounts, systemAccounts, systemSources, reviewedSystems, sharedEmail } =
    await send(`/api/program/people/${encodeURIComponent(id)}`, access, { signal });
  if (!isRegisterPerson(person) || !(hrActive === null || isHrListedActive(hrActive)) || !(newHireId === null || isId(newHireId))
    || !Array.isArray(policies) || !policies.every(isPersonTask) || !Array.isArray(trainings) || !trainings.every(isPersonTask)
    || !Array.isArray(accounts) || !accounts.every(isPersonAccount)
    || !Array.isArray(systemAccounts) || !systemAccounts.every(isSystemAccount)
    || !Array.isArray(systemSources) || !systemSources.every(isSystemSource)
    || !isNonNegativeSafeInteger(reviewedSystems) || typeof sharedEmail !== "boolean") {
    throw new Error("Invalid person");
  }
  return { person, directoryPerson: decodeDirectoryPerson(directoryPerson), hrActive, newHireId, policies, trainings, accounts, systemAccounts, systemSources, reviewedSystems, sharedEmail };
}

const trainingsPath = "/api/program/trainings";

export type TrainingListResult = {
  pageSize: number;
  unmatched: Schemas["UnmatchedTraining"][];
  trainings: Training[];
  /** What a material file may be; null when this server stores no files, so only links and videos can be used. */
  fileLimits: DocumentLimits | null;
};

function isFileLimits(value: unknown): value is DocumentLimits {
  return isRecord(value) && isNonNegativeSafeInteger(value.maxBytes) && Array.isArray(value.contentTypes)
    && value.contentTypes.every(isNonBlankString);
}

export async function listTrainings(access: WorkspaceAccess, signal: AbortSignal): Promise<TrainingListResult> {
  operatorOnly(access);
  const { trainings, fileLimits, unmatched, pageSize } = await send(trainingsPath, access, { signal });
  if (!Array.isArray(trainings) || !trainings.every(isTraining)
    || !isNonNegativeSafeInteger(pageSize) || pageSize === 0
    || !Array.isArray(unmatched) || !unmatched.every((account) =>
      isRecord(account) && isNonBlankString(account.email) && isNonBlankString(account.source)
      && Array.isArray(account.records) && account.records.every(isConnectorTraining))
    || !(fileLimits === null || isFileLimits(fileLimits))) throw new Error("Invalid trainings");
  return { trainings, fileLimits, unmatched, pageSize };
}

/**
 * Stores a material file before the training that names it is saved. The server checks its type from the bytes
 * and computes its SHA-256. No client timeout: the transfer time grows with the file. A retry passes the same
 * request ID and gets the stored file back.
 */
export async function uploadTrainingMaterial(access: WorkspaceAccess, file: File, requestId: string,
  signal: AbortSignal): Promise<TrainingMaterialFile> {
  operatorOnly(access);
  const params = new URLSearchParams({
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    fileName: file.name,
  });
  const response = await fetch(`/api/program/training-files?${params}`, {
    method: "POST",
    headers: { "Content-Type": declaredContentType(file) || "application/octet-stream" },
    cache: "no-store",
    body: await file.arrayBuffer(),
    signal,
  });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  if (!isMaterialFile(payload)) throw new Error("Invalid training material");
  return payload;
}

/** Where a program manager downloads a training's material file. */
export function trainingMaterialHref(id: string): string {
  return `${trainingsPath}/${encodeURIComponent(id)}/material`;
}

/** Where an assigned person downloads their training's material file. */
export function myTrainingMaterialHref(id: string): string {
  return `/api/trainings/${encodeURIComponent(id)}/material`;
}

function decodeDetail(payload: Record<string, unknown>): TrainingDetail {
  const { training, people, activity, questionVersions } = payload;
  if (!isTraining(training) || !Array.isArray(people) || !people.every(isPersonStatus)
    || !Array.isArray(activity) || !activity.every(isTrainingEvent)
    || !Array.isArray(questionVersions) || !questionVersions.every(isQuestionVersion)) {
    throw new Error("Invalid training");
  }
  return { training, people, activity, questionVersions };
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

/** Saves over the training as it was `read`; refused with `revision_changed` when it changed since. */
export async function updateTraining(access: WorkspaceAccess, read: Training, input: TrainingInput,
  signal: AbortSignal): Promise<TrainingDetail> {
  operatorOnly(access);
  return decodeDetail(await send(`${trainingsPath}/${encodeURIComponent(read.id)}`, access,
    body(access, "PUT", { ...input, expectedUpdatedAt: read.updatedAt }, signal)));
}

export async function archiveTraining(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<void> {
  operatorOnly(access);
  await send(`${trainingsPath}/${encodeURIComponent(id)}/archive`, access, body(access, "POST", {}, signal));
}

export async function recordTrainingCompletion(access: WorkspaceAccess, id: string,
  input: { personId: string; completedOn: string; reference?: string; documentId?: string }, signal: AbortSignal): Promise<TrainingPersonStatus> {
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
  // The answer is the training alone and names no session; the server refuses a body that names another member.
  const { payload } = await answer(`/api/trainings/${encodeURIComponent(id)}/complete`, body(access, "POST", {}, signal));
  if (!isMyTraining(payload)) throw new Error("Invalid training");
  return payload;
}

/** Checks the member's answers on the server, which records the completion when every answer is right. */
export async function answerMyTraining(access: WorkspaceAccess, id: string, questionVersion: number, answers: number[],
  signal: AbortSignal): Promise<MyTrainingAnswered> {
  // Like a completion, the answer names no session.
  const { payload } = await answer(`/api/trainings/${encodeURIComponent(id)}/answers`,
    body(access, "POST", { questionVersion, answers }, signal));
  if (!isRecord(payload) || !Array.isArray(payload.wrong) || !payload.wrong.every(isNonNegativeSafeInteger)
    || !isMyTraining(payload.training)) throw new Error("Invalid training answers");
  return { wrong: payload.wrong, training: payload.training };
}

export type PersonTrainingRecords = Omit<Schemas["PersonTrainingRecords"], "access">;

/** What connected training tools hold for one person, read when their panel opens. */
export async function readPersonTrainingRecords(access: WorkspaceAccess, personId: string,
  signal: AbortSignal): Promise<PersonTrainingRecords> {
  operatorOnly(access);
  const { records, collections, sharedEmail } = await send(
    `/api/program/people/${encodeURIComponent(personId)}/training-records`, access, { signal });
  if (!Array.isArray(records) || !records.every(isConnectorTraining) || typeof sharedEmail !== "boolean"
    || !Array.isArray(collections) || !collections.every((collection) => isRecord(collection)
      && isNonBlankString(collection.source) && isTimestamp(collection.collectedAt) && typeof collection.complete === "boolean")) {
    throw new Error("Invalid training records");
  }
  return { records, collections: collections as PersonTrainingRecords["collections"], sharedEmail };
}

export type PersonDetails = components["schemas"]["PersonDetails"];

/** Saves corrected details; `previous` are those the form was opened with, so a later correction is not overwritten. */
export async function correctPersonDetails(access: WorkspaceAccess, id: string, previous: PersonDetails,
  details: PersonDetails, signal: AbortSignal) {
  await send(`/api/program/people/${id}/details`, access, body(access, "PUT", { previous, details }, signal));
}

/** Takes back a departure that was recorded by mistake, with the app membership that was closed with it. */
export async function undoPersonDeparture(access: WorkspaceAccess, id: string,
  signal: AbortSignal): Promise<components["schemas"]["UndonePersonDeparture"]> {
  const { payload } = await answer(`/api/program/people/${id}/departure/undo`, body(access, "POST", {}, signal));
  const { membershipOpened, membershipLost } = isRecord(payload) ? payload : {};
  if (typeof membershipOpened !== "boolean" || typeof membershipLost !== "boolean") throw new Error("Invalid departure");
  return { membershipOpened, membershipLost };
}

/** Records that somebody who left works here again since `returnedOn`. The departure stays on record. */
export async function recordPersonReturn(access: WorkspaceAccess, id: string, returnedOn: string, signal: AbortSignal) {
  await send(`/api/program/people/${id}/departure/return`, access, body(access, "POST", { returnedOn }, signal));
}

export async function setManager(access: WorkspaceAccess, id: string, managerId: string | null, signal: AbortSignal) {
  await send(`/api/program/people/${id}/manager`, access, body(access, "PUT", { managerId }, signal));
}
