import { translate } from "../i18n/privacy";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isAnswerOrigin, isDraftingSource } from "../ai-drafting/transport";
import { isPersonOf } from "../people/personRecord";
import { parseContentDispositionFilename } from "../policies/transport";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isNonBlankString, isNonNegativeSafeInteger, isOneOf, isPositiveSafeInteger, isRecord, isTimestamp } from "../shared/decoders";
import type { csvSeparator } from "../shared/download";

type Schemas = components["schemas"];
export type SecurityQuestionnaire = Schemas["SecurityQuestionnaire"];
export type SecurityQuestion = Schemas["SecurityQuestion"];
export type SecurityQuestionnaireStatus = Schemas["SecurityQuestionnaireStatus"];
export type SecurityQuestionState = Schemas["SecurityQuestionState"];
export type QuestionnaireAnswer = Schemas["QuestionnaireAnswer"];
export type NewQuestionnaire = Omit<Schemas["CreateSecurityQuestionnaire"], "workspaceId" | "memberId" | "requestId">;
export type QuestionAnswerInput = Omit<Schemas["AnswerSecurityQuestion"], "workspaceId" | "memberId">;
export type FileProblem = Schemas["QuestionnaireFileProblem"];
export type SheetPreview = Schemas["QuestionnaireSheetPreview"];
export type FormPreview = Schemas["QuestionnaireFormPreview"];
export type SheetChoice = Schemas["QuestionnaireSheetChoice"];
export type AnswerOrigin = Schemas["AnswerOrigin"];
export type QuestionnaireAnswerImport = Schemas["QuestionnaireAnswerImport"];
export type ReadAnswer = Schemas["ReadQuestionnaireAnswer"];
export type LeftOutQuestion = Schemas["LeftOutQuestion"];
export type AnswersPreview = Omit<Schemas["QuestionnaireAnswersPreview"], "access">;
/** An answered questionnaire as both steps of an import send it. */
export type AnsweredFile = Omit<Schemas["AnsweredQuestionnaireFile"], "workspaceId" | "memberId">;

/** Whether the text beside a dropdown's choice has a place of its own. */
export function hasCommentPlace(place: SecurityQuestion["answerPlace"]): boolean {
  return place?.kind === "cell" ? place.commentCell !== null : place?.kind === "table_cell" && place.commentColumn !== null;
}

/** The number of a Word table that has no line above it, from the name it goes by. */
export function tableNumber(name: string): string | undefined {
  return /^#(\d+)$/.exec(name)?.[1];
}

export type QuestionnaireDetail = { questionnaire: SecurityQuestionnaire; questions: SecurityQuestion[] };
export type QuestionnairePage = { items: SecurityQuestionnaire[]; nextBefore: string | null };
export type AnswerPage = { items: QuestionnaireAnswer[]; nextBefore: string | null };

const questionnairesPath = "/api/security-questionnaires";
const answersPath = "/api/questionnaire-answers";
const STATUSES = ["open", "completed"] as const satisfies readonly SecurityQuestionnaireStatus[];
const STATES = ["open", "suggested", "drafted", "approved"] as const satisfies readonly SecurityQuestionState[];
const SHEET_PROBLEMS = ["unreadable", "no_questions", "text_too_long"] as const satisfies readonly NonNullable<SheetPreview["problem"]>[];
const FILE_PROBLEMS = ["not_excel", "unsafe", "no_answer_cells", "no_storage"] as const satisfies readonly FileProblem[];
const SOURCES = ["library", "policy", "draft"] as const satisfies readonly NonNullable<SecurityQuestion["source"]>[];

const LIBRARY_MATCHES = ["same_answer", "other_answer", "similar", "archived"] as const satisfies readonly NonNullable<ReadAnswer["library"]>["kind"][];
const LEFT_OUT_REASONS = ["no_answer", "too_long", "theirs"] as const satisfies readonly LeftOutQuestion["reason"][];

/** The type of the customer's file when it is a PDF. */
export const PDF_TYPE = "application/pdf";

function isId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value);
}

function isPerson(value: unknown) {
  return isRecord(value) && typeof value.id === "string" && isPersonOf(value, value.id);
}

function isAbsent(value: unknown): value is null | undefined {
  return value === undefined || value === null;
}

function isQuestionnaire(value: unknown): value is SecurityQuestionnaire {
  return isRecord(value) && isId(value.id) && isCustomerText(value.title) && isCustomerText(value.requester)
    && (value.requesterEmail === null || isNonBlankString(value.requesterEmail))
    && (isAbsent(value.dueOn) || isControlDate(value.dueOn))
    && isPerson(value.createdBy) && isTimestamp(value.createdAt) && isOneOf(STATUSES, value.status)
    && (isAbsent(value.completedBy) || isPerson(value.completedBy))
    && (value.status === "completed") === isTimestamp(value.completedAt)
    && isNonNegativeSafeInteger(value.questionCount) && isNonNegativeSafeInteger(value.approvedCount)
    && isNonNegativeSafeInteger(value.suggestedCount)
    && value.approvedCount + value.suggestedCount <= value.questionCount
    && typeof value.overdue === "boolean"
    && (value.originalName === null || isCustomerText(value.originalName)) && isFileProblem(value.originalProblem);
}

function isFileProblem(value: unknown): value is FileProblem | null {
  return value === null || isOneOf(FILE_PROBLEMS, value);
}

/** The customer's own words or names, which may be only a space or a character that shows as nothing. */
function isCustomerText(value: unknown): value is string {
  return typeof value === "string" && value !== "";
}

function isShownText(value: unknown): value is string | null {
  return value === null || isCustomerText(value);
}

function isAnswerPlace(value: unknown): value is SecurityQuestion["answerPlace"] {
  if (value === null) return true;
  if (!isRecord(value)) return false;
  if (value.kind === "below") return isPositiveSafeInteger(value.question) && isShownText(value.heading);
  if (!isShownText(value.replaces)) return false;
  if (value.kind === "field") {
    return isCustomerText(value.name) && isPositiveSafeInteger(value.page) && (value.maxLength === null || isPositiveSafeInteger(value.maxLength));
  }
  if (!isShownText(value.header) || !isShownText(value.commentHeader)) return false;
  if (value.kind === "cell") {
    return isCustomerText(value.sheet) && isNonBlankString(value.cell) && isOptionalText(value.commentCell) && typeof value.hidden === "boolean";
  }
  return value.kind === "table_cell" && isCustomerText(value.table) && isPositiveSafeInteger(value.row) && isColumn(value.column)
    && (value.commentColumn === null || isColumn(value.commentColumn));
}

function isQuestion(value: unknown): value is SecurityQuestion {
  return isRecord(value) && isPositiveSafeInteger(value.position)
    && (isAbsent(value.section) || isCustomerText(value.section)) && isCustomerText(value.question)
    && (isAbsent(value.answer) || isNonBlankString(value.answer)) && isOneOf(STATES, value.state)
    && (value.state === "open") === isAbsent(value.answer)
    && Array.isArray(value.choices) && value.choices.every(isCustomerText)
    && (value.choice === null || (isCustomerText(value.choice) && value.choices.includes(value.choice))) && isAnswerPlace(value.answerPlace)
    && (isAbsent(value.source) || isOneOf(SOURCES, value.source))
    && (isAbsent(value.sourceAnswerId) || isId(value.sourceAnswerId))
    && (isAbsent(value.sourcePolicyId) || isId(value.sourcePolicyId))
    && (isAbsent(value.sourcePolicyRevision) || isPositiveSafeInteger(value.sourcePolicyRevision))
    && (isAbsent(value.sourceTitle) || isNonBlankString(value.sourceTitle))
    && isAnswerOrigin(value.sourceOrigin)
    && Array.isArray(value.matchedTopics) && value.matchedTopics.every(isNonBlankString)
    && (value.source === "draft"
      ? Array.isArray(value.draftSources) && value.draftSources.every(isDraftingSource)
      : isAbsent(value.draftSources))
    && (isAbsent(value.answerLanguage) || isNonBlankString(value.answerLanguage))
    && isNonNegativeSafeInteger(value.revision)
    && (isAbsent(value.updatedBy) || isPerson(value.updatedBy))
    && (isAbsent(value.updatedAt) || isTimestamp(value.updatedAt));
}

function isAnswer(value: unknown): value is QuestionnaireAnswer {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.question) && isNonBlankString(value.answer)
    && isNonNegativeSafeInteger(value.revision) && isPerson(value.updatedBy) && isTimestamp(value.updatedAt)
    && isAnswerOrigin(value.origin);
}

/** Where a question of an answered file stands. */
function hasPlace(value: Record<string, unknown>) {
  return typeof value.sheet === "string" && (value.row === null || isPositiveSafeInteger(value.row));
}

function isReadAnswer(value: unknown): value is ReadAnswer {
  return isRecord(value) && isPositiveSafeInteger(value.position) && hasPlace(value)
    && isShownText(value.section) && isCustomerText(value.question) && isCustomerText(value.answer)
    && typeof value.isUnsure === "boolean" && typeof value.isNumberUnsure === "boolean" && (value.repeats === null || isPositiveSafeInteger(value.repeats))
    && Array.isArray(value.otherAnswers) && value.otherAnswers.every(isPositiveSafeInteger)
    && (value.library === null || (isRecord(value.library) && isOneOf(LIBRARY_MATCHES, value.library.kind)
      && (value.library.kind === "archived" ? value.library.entry === null : isAnswer(value.library.entry))));
}

function isLeftOut(value: unknown): value is LeftOutQuestion {
  return isRecord(value) && hasPlace(value) && isCustomerText(value.question) && isOneOf(LEFT_OUT_REASONS, value.reason);
}

function isColumn(value: unknown): value is number {
  return isNonNegativeSafeInteger(value) && value < 100;
}

function isOptionalText(value: unknown) {
  return value === null || isNonBlankString(value);
}

function isSheetPreview(value: unknown): value is SheetPreview {
  return isRecord(value) && typeof value.name === "string"
    && (value.tableNumber === null || isPositiveSafeInteger(value.tableNumber))
    && (value.headerRow === null || isPositiveSafeInteger(value.headerRow))
    && (value.questionColumn === null || isColumn(value.questionColumn))
    && (value.sectionColumn === null || isColumn(value.sectionColumn))
    && (value.answerColumn === null || isColumn(value.answerColumn))
    && (value.commentColumn === null || isColumn(value.commentColumn))
    && Array.isArray(value.columns) && value.columns.every((column) => isRecord(column) && isColumn(column.column)
      && (column.header === null || isCustomerText(column.header)) && (column.sample === null || isCustomerText(column.sample)))
    && isNonNegativeSafeInteger(value.questionCount) && isNonNegativeSafeInteger(value.withoutCell) && value.withoutCell <= value.questionCount
    && isNonNegativeSafeInteger(value.answerCount) && value.answerCount <= value.questionCount
    && Array.isArray(value.questions) && value.questions.every(isCustomerText)
    && (value.problem === null || isOneOf(SHEET_PROBLEMS, value.problem))
    && typeof value.readByDefault === "boolean";
}

function isFormPreview(value: unknown): value is FormPreview {
  return isRecord(value) && isPositiveSafeInteger(value.questionCount) && isNonNegativeSafeInteger(value.withoutField)
    && value.withoutField <= value.questionCount && isNonNegativeSafeInteger(value.unnamedFields);
}

function decodeDetail(payload: Record<string, unknown>): QuestionnaireDetail {
  const { questionnaire, questions } = payload;
  if (!isQuestionnaire(questionnaire) || !Array.isArray(questions) || !questions.every(isQuestion)) {
    throw new Error("Invalid security questionnaire");
  }
  return { questionnaire, questions };
}

function decodeFilled(payload: Record<string, unknown>): QuestionnaireDetail & { filled: number } {
  if (!isNonNegativeSafeInteger(payload.filled)) throw new Error("Invalid suggestions");
  return { ...decodeDetail(payload), filled: payload.filled };
}

function body(access: WorkspaceAccess, method: "POST" | "PUT", input: object, signal: AbortSignal): RequestInit {
  return {
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...input }),
    signal,
  };
}

export async function listQuestionnaires(access: WorkspaceAccess, status: SecurityQuestionnaireStatus,
  before: string | null, signal: AbortSignal): Promise<QuestionnairePage> {
  const query = new URLSearchParams({ status });
  if (before) query.set("before", before);
  const { questionnaires, nextBefore } = await requestControlPayload(`${questionnairesPath}?${query}`, access, { signal });
  if (!Array.isArray(questionnaires) || !questionnaires.every(isQuestionnaire) || (nextBefore != null && !isId(nextBefore))) {
    throw new Error("Invalid security questionnaire page");
  }
  return { items: questionnaires, nextBefore: nextBefore ?? null };
}

export async function readQuestionnaire(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<QuestionnaireDetail> {
  return decodeDetail(await requestControlPayload(`${questionnairesPath}/${encodeURIComponent(id)}`, access, { signal }));
}

export async function createQuestionnaire(access: WorkspaceAccess, input: NewQuestionnaire, requestId: string,
  signal: AbortSignal): Promise<QuestionnaireDetail> {
  return decodeDetail(await requestControlPayload(questionnairesPath, access, body(access, "POST", { ...input, requestId }, signal)));
}

/**
 * Reads a file's sheets and where their questions are, or what the fields of a PDF ask; nothing is stored. A
 * questionnaire that was `answered` before is read for its answers too, and with `pdfText` the file is the text of a PDF.
 */
export async function previewQuestionnaire(access: WorkspaceAccess, file: string, signal: AbortSignal,
  { answered = false, pdfText = false } = {}): Promise<{ sheets: SheetPreview[]; form: FormPreview | null; fileProblem: FileProblem | null }> {
  const { sheets, form, fileProblem } = await requestControlPayload(`${questionnairesPath}/preview`, access, body(access, "POST", { file, answered, pdfText }, signal));
  if (!Array.isArray(sheets) || !sheets.every(isSheetPreview) || !(form === null || isFormPreview(form)) || !isFileProblem(fileProblem)) {
    throw new Error("Invalid questionnaire preview");
  }
  return { sheets, form, fileProblem };
}

export async function answerQuestion(access: WorkspaceAccess, id: string, position: number, input: QuestionAnswerInput,
  signal: AbortSignal): Promise<QuestionnaireDetail> {
  const path = `${questionnairesPath}/${encodeURIComponent(id)}/questions/${position}`;
  return decodeDetail(await requestControlPayload(path, access, body(access, "PUT", input, signal)));
}

/** Fills every unanswered question it can from the answer library or an in-force policy; returns how many it filled. */
export async function suggestAnswers(access: WorkspaceAccess, id: string,
  signal: AbortSignal): Promise<QuestionnaireDetail & { filled: number }> {
  const path = `${questionnairesPath}/${encodeURIComponent(id)}/suggestions`;
  return decodeFilled(await requestControlPayload(path, access, body(access, "POST", {}, signal)));
}

/** Drafts one unanswered question with the workspace's AI model; `filled` is 0 when no record matches it. */
export async function draftQuestion(access: WorkspaceAccess, id: string, position: number, revision: number,
  signal: AbortSignal): Promise<QuestionnaireDetail & { filled: number }> {
  const path = `${questionnairesPath}/${encodeURIComponent(id)}/questions/${position}/draft`;
  return decodeFilled(await requestControlPayload(path, access, body(access, "POST", { revision }, signal)));
}

export async function completeQuestionnaire(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<QuestionnaireDetail> {
  const path = `${questionnairesPath}/${encodeURIComponent(id)}/complete`;
  return decodeDetail(await requestControlPayload(path, access, body(access, "POST", {}, signal)));
}

export async function manageVisitorQuestionnaire(access: WorkspaceAccess, id: string,
  action: Schemas["VisitorAction"], signal: AbortSignal): Promise<SecurityQuestionnaire | null> {
  const path = `${questionnairesPath}/${encodeURIComponent(id)}/visitor-action`;
  const { questionnaire } = await requestControlPayload(path, access, body(access, "POST", { action }, signal));
  if (action === "decline" && questionnaire === null) return null;
  if (action === "erase_contact" && isQuestionnaire(questionnaire) && questionnaire.id === id
    && questionnaire.status === "completed" && questionnaire.requesterEmail === null) return questionnaire;
  throw new Error("Invalid visitor action result");
}

/**
 * The approved answers as CSV, or written into the customer's own file. `separator` is for the reader's own spreadsheet
 * program; a file for the customer keeps the server's comma.
 */
export async function exportQuestionnaire(access: WorkspaceAccess, id: string, format: "csv" | "file",
  signal: AbortSignal, separator?: ReturnType<typeof csvSeparator>): Promise<{ blob: Blob; filename: string }> {
  if (access.role !== "operator") throw new ControlScopeError();
  const path = `${questionnairesPath}/${encodeURIComponent(id)}/${format === "file" ? "answered-file" : `export${separator ? `?separator=${separator}` : ""}`}`;
  const response = await fetch(path, { cache: "no-store", signal });
  if (!response.ok) {
    const payload: unknown = await response.json().catch(() => undefined);
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  }
  const blob = await response.blob();
  return { blob, filename: parseContentDispositionFilename(response.headers.get("Content-Disposition"), format === "file"
    ? translate("questionnaires.answeredFilename", { id, extension: blob.type === PDF_TYPE ? "pdf" : blob.type.includes("wordprocessingml") ? "docx" : "xlsx" })
    : translate("questionnaires.filename", { id })) };
}

export async function listAnswers(access: WorkspaceAccess, q: string, before: string | null,
  signal: AbortSignal): Promise<AnswerPage> {
  const query = new URLSearchParams();
  if (q) query.set("q", q);
  if (before) query.set("before", before);
  const suffix = query.toString() ? `?${query}` : "";
  const { answers, nextBefore } = await requestControlPayload(`${answersPath}${suffix}`, access, { signal });
  if (!Array.isArray(answers) || !answers.every(isAnswer) || (nextBefore != null && !isId(nextBefore))) {
    throw new Error("Invalid answer library page");
  }
  return { items: answers, nextBefore: nextBefore ?? null };
}

function decodeAnswer(payload: Record<string, unknown>): QuestionnaireAnswer {
  if (!isAnswer(payload.answer)) throw new Error("Invalid library answer");
  return payload.answer;
}

export async function createAnswer(access: WorkspaceAccess, input: { question: string; answer: string }, requestId: string,
  signal: AbortSignal): Promise<QuestionnaireAnswer> {
  return decodeAnswer(await requestControlPayload(answersPath, access, body(access, "POST", { ...input, requestId }, signal)));
}

/** The answers of a questionnaire the company answered before, compared with the library; nothing is stored. */
export async function previewAnswers(access: WorkspaceAccess, file: AnsweredFile, signal: AbortSignal): Promise<AnswersPreview> {
  const { answers, leftOut, digest } = await requestControlPayload(`${answersPath}/import/preview`, access, body(access, "POST", file, signal));
  if (!Array.isArray(answers) || !answers.every(isReadAnswer) || !Array.isArray(leftOut) || !leftOut.every(isLeftOut) || !isNonBlankString(digest)) {
    throw new Error("Invalid answers preview");
  }
  return { answers, leftOut, digest };
}

/** Puts the accepted answers of a previewed questionnaire into the library; returns how many. */
export async function importAnswers(access: WorkspaceAccess, file: AnsweredFile,
  input: Omit<Schemas["ImportQuestionnaireAnswers"], "questionnaire">, signal: AbortSignal): Promise<number> {
  const { added, replaced } = await requestControlPayload(`${answersPath}/import`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ questionnaire: { workspaceId: access.workspaceId, memberId: access.memberId, ...file }, ...input }),
    signal,
  });
  if (!isNonNegativeSafeInteger(added) || !isNonNegativeSafeInteger(replaced)) throw new Error("Invalid answers import");
  return added + replaced;
}

function decodeAnswerImport({ import: found }: Record<string, unknown>, id: string): QuestionnaireAnswerImport {
  if (isRecord(found) && found.id === id && isNonBlankString(found.givenTo) && isControlDate(found.answeredOn)
    && isNonBlankString(found.givenInFile) && isPositiveSafeInteger(found.revision) && isNonNegativeSafeInteger(found.removed)
    && isNonNegativeSafeInteger(found.restored) && isNonNegativeSafeInteger(found.kept) && isNonNegativeSafeInteger(found.inUse)) {
    return found as QuestionnaireAnswerImport;
  }
  throw new Error("Invalid answer import");
}

const importPath = (id: string) => `${answersPath}/imports/${encodeURIComponent(id)}`;

/** An import into the library, with what undoing it would do now. */
export async function readAnswerImport(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<QuestionnaireAnswerImport> {
  return decodeAnswerImport(await requestControlPayload(importPath(id), access, { signal }), id);
}

export async function correctAnswerImport(access: WorkspaceAccess, id: string,
  input: { revision: number; givenTo: string; answeredOn: string }, signal: AbortSignal): Promise<QuestionnaireAnswerImport> {
  return decodeAnswerImport(await requestControlPayload(importPath(id), access, body(access, "PUT", input, signal)), id);
}

export async function undoAnswerImport(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<QuestionnaireAnswerImport> {
  return decodeAnswerImport(await requestControlPayload(`${importPath(id)}/undo`, access, body(access, "POST", {}, signal)), id);
}

export async function reviseAnswer(access: WorkspaceAccess, id: string,
  input: { revision: number; question: string; answer: string }, signal: AbortSignal): Promise<QuestionnaireAnswer> {
  const path = `${answersPath}/${encodeURIComponent(id)}`;
  return decodeAnswer(await requestControlPayload(path, access, body(access, "PUT", input, signal)));
}

export async function archiveAnswer(access: WorkspaceAccess, id: string, revision: number, signal: AbortSignal): Promise<void> {
  const path = `${answersPath}/${encodeURIComponent(id)}/archive`;
  if (access.role !== "operator") throw new ControlScopeError();
  const response = await fetch(path, { ...body(access, "POST", { revision }, signal), cache: "no-store" });
  if (!response.ok) {
    const payload: unknown = await response.json().catch(() => undefined);
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  }
}
