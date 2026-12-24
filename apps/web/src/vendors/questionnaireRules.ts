import { translate } from "./labels";
import type { WorkspaceAccess } from "../api";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { reachesSection } from "../workspace-session/capabilities";
import type { ReviewQuestion, VendorReviewQuestionsResponse } from "./transport";

/** Answer value held for one questionnaire question: string for scalar fields, string[] for multi-choice. */
export type QuestionnaireAnswerValue = string | string[];

/** Map from question ID (`VRQ-...`) to the recorded answer value. */
export type QuestionnaireAnswers = Record<string, QuestionnaireAnswerValue>;

/** Finding carried from the questionnaire flow into the Record review drawer. */
export interface ReviewFindingDraft {
  title: string;
  description?: string | null;
  riskId?: string | null;
}

/** A question whose recorded answer meets its finding rule. */
export interface TriggeredFindingRule {
  questionId: string;
  domainId: string;
  questionText: string;
  answerDisplay: string;
  findingTrigger: string;
  suggestedTitle: string;
  suggestedDescription: string;
}

const ANSWERS_PREFIX = "answers.";
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;
const CONTROL_CHAR_PATTERN = /[\u0000-\u001f\u007f]/;

/**
 * Gating questions whose yes/no answer reveals follow-ups rather than auto-triggering a finding.
 * Any additional question referenced by `answers.<id>` in a customized set is also treated as a gate.
 */
const SHIPPED_GATE_IDS: ReadonlySet<string> = new Set(["VRQ-SUB-01", "VRQ-PRI-09", "VRQ-AI-01"]);

/** Yes/no questions where `"yes"` (rather than `"no"`) meets the finding rule. */
const YES_TRIGGER_QUESTION_IDS: ReadonlySet<string> = new Set(["VRQ-LOG-07"]);

/** Single-choice option IDs that meet each question's finding rule. */
const SINGLE_CHOICE_TRIGGER_OPTIONS: Readonly<Record<string, ReadonlySet<string>>> = {
  "VRQ-IAM-01": new Set(["password_only"]),
  "VRQ-DAT-04": new Set(["unmanaged_or_embedded"]),
  "VRQ-AI-03": new Set(["retained_indefinitely_or_human_reviewed"]),
};

/** Whether the signed-in session meets the route guard for `GET /api/vendors/{id}/review-questions`. */
export function canReadReviewQuestions(access: WorkspaceAccess): boolean {
  return reachesSection(access, "vendorReviewQuestions");
}

/** Question IDs referenced by `conditionalOn.field === "answers.<id>"` across a question list. */
export function extractGateQuestionIds(questions: readonly ReviewQuestion[]): string[] {
  const gates = new Set<string>();
  for (const question of questions) {
    const field = question.conditionalOn?.field;
    if (field && field.startsWith(ANSWERS_PREFIX)) {
      const gateId = field.slice(ANSWERS_PREFIX.length).trim();
      if (gateId) gates.add(gateId);
    }
  }
  return [...gates];
}

function isValidGateAnswerValue(question: ReviewQuestion | undefined, value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || trimmed.includes(",") || CONTROL_CHAR_PATTERN.test(trimmed)) return false;
  if (!question) return true;
  switch (question.answerType) {
    case "yes_no":
      return trimmed === "yes" || trimmed === "no";
    case "yes_no_na":
      return trimmed === "yes" || trimmed === "no" || trimmed === "na";
    case "single_choice":
    case "multi_choice":
      return Boolean(question.options?.some((option) => option.id === trimmed));
    case "short_text":
    case "date":
    case "document_or_url":
      return true;
  }
}

/**
 * Extracts only answered conditional-gate parameters suitable for `?answers=QUESTION_ID:VALUE,...`
 * so free-text commas or multi-choice arrays never produce a `400` response.
 */
export function extractGateAnswerParams(
  questions: readonly ReviewQuestion[],
  knownGateIds: ReadonlySet<string>,
  answers: Readonly<QuestionnaireAnswers>,
): Record<string, string> {
  const byId = new Map(questions.map((question) => [question.id, question]));
  const params: Record<string, string> = {};
  for (const gateId of knownGateIds) {
    const raw = answers[gateId];
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (isValidGateAnswerValue(byId.get(gateId), trimmed)) {
      params[gateId] = trimmed;
    }
  }
  return params;
}

/** The option of a multiple-choice question that says none of the others applies. */
export const NONE_OPTION = "none";

/** The options ticked after a change: "None" clears the others, and any other option clears "None". */
export function withExclusiveNone(previous: readonly string[], next: readonly string[]): string[] {
  if (!next.includes(NONE_OPTION) || next.length === 1) return [...next];
  return previous.includes(NONE_OPTION) ? next.filter((option) => option !== NONE_OPTION) : [NONE_OPTION];
}

/** Formats a recorded answer into human-readable text for display and export. */
export function formatAnswerLabel(
  question: ReviewQuestion,
  value: QuestionnaireAnswerValue | undefined,
): string {
  if (value === undefined) return "";
  if (Array.isArray(value)) {
    const labelsById = new Map((question.options ?? []).map((option) => [option.id, option.label]));
    return value
      .filter((entry) => entry.trim().length > 0)
      .map((entry) => labelsById.get(entry) ?? entry)
      .join(", ");
  }
  const trimmed = value.trim();
  if (!trimmed) return "";
  if (question.answerType === "yes_no" || question.answerType === "yes_no_na") {
    if (trimmed === "yes") return translate("yes");
    if (trimmed === "no") return translate("no");
    if (trimmed === "na") return translate("notApplicable");
  }
  if (question.answerType === "single_choice") {
    const option = question.options?.find((item) => item.id === trimmed);
    return option?.label ?? trimmed;
  }
  return trimmed;
}

/** True when at least one question has a non-empty recorded answer. */
export function hasAnyAnswer(answers: Readonly<QuestionnaireAnswers>): boolean {
  return Object.values(answers).some((value) =>
    Array.isArray(value) ? value.length > 0 : value.trim().length > 0,
  );
}

/**
 * True when an `answers.<id>` follow-up condition is satisfied by `answers` (or waits for an
 * unanswered gate). When `includedIds` is supplied, a gate question omitted from earlier scope
 * also excludes its follow-up, matching `QuestionSet::for_vendor` on the server.
 */
export function conditionAllowsAnswer(
  condition: ReviewQuestion["conditionalOn"],
  answers: Readonly<QuestionnaireAnswers>,
  includedIds?: ReadonlySet<string>,
): boolean {
  if (!condition || !condition.field.startsWith(ANSWERS_PREFIX)) return true;
  const gateId = condition.field.slice(ANSWERS_PREFIX.length);
  if (includedIds && !includedIds.has(gateId)) return false;
  const gateValue = answers[gateId];
  if (typeof gateValue !== "string") return true;
  const trimmed = gateValue.trim();
  if (!trimmed) return true;
  if (condition.operator === "eq" && typeof condition.value === "string") {
    return trimmed === condition.value;
  }
  if (condition.operator === "in" && Array.isArray(condition.value)) {
    return condition.value.includes(trimmed);
  }
  return true;
}

/**
 * Drops answers and rule exclusions whose question ID is outside `questions` or whose
 * `answers.<id>` follow-up gate is closed by the current answers.
 */
export function pruneDraftForQuestions(
  questions: readonly ReviewQuestion[],
  answers: Readonly<QuestionnaireAnswers>,
  excludedRuleIds: ReadonlySet<string>,
): { answers: QuestionnaireAnswers; excludedRuleIds: Set<string> } {
  const includedIds = new Set<string>();
  const nextAnswers: QuestionnaireAnswers = {};
  const nextExcluded = new Set<string>();
  for (const question of questions) {
    if (!conditionAllowsAnswer(question.conditionalOn, nextAnswers, includedIds)) {
      continue;
    }
    includedIds.add(question.id);
    const value = answers[question.id];
    if (value !== undefined) {
      nextAnswers[question.id] = value;
    }
    if (excludedRuleIds.has(question.id)) {
      nextExcluded.add(question.id);
    }
  }
  return { answers: nextAnswers, excludedRuleIds: nextExcluded };
}

/** Counts non-empty answers that belong to `questions` and pass their `answers.*` gates. */
export function countInScopeAnswers(
  questions: readonly ReviewQuestion[],
  answers: Readonly<QuestionnaireAnswers>,
): number {
  const { answers: inScope } = pruneDraftForQuestions(questions, answers, new Set());
  return Object.values(inScope).filter((value) =>
    Array.isArray(value) ? value.length > 0 : value.trim().length > 0,
  ).length;
}

/** Clamps text to at most `maxCodePoints` Unicode scalar values on a word boundary when possible. */
function clampCodePoints(value: string, maxCodePoints: number): string {
  const chars = [...value.trim()];
  if (chars.length <= maxCodePoints) return chars.join("");
  const slice = chars.slice(0, Math.max(0, maxCodePoints - 1)).join("");
  const lastSpace = slice.lastIndexOf(" ");
  const cut = lastSpace >= Math.floor(maxCodePoints * 0.6) ? slice.slice(0, lastSpace) : slice;
  return `${cut.trimEnd().replace(/[,;:.?!-]+$/, "")}…`;
}

/** Prefers the shipped concise finding title, falling back to a word-boundary shortened title. */
function suggestedFindingTitle(question: ReviewQuestion): string {
  const explicit = question.findingTitle?.trim();
  if (explicit) return clampCodePoints(explicit, TITLE_MAX);
  return clampCodePoints(question.text, TITLE_MAX);
}

/** Whether a question's date answer is compared with today in UTC by its finding rule, which its field then says. */
export function dateAnswerIsComparedToToday(
  question: ReviewQuestion,
  tier: VendorReviewQuestionsResponse["tier"] | null,
): boolean {
  return question.answerType === "date" && question.id === "VRQ-GOV-04" && tier === "high";
}

function answerTriggersRule(
  question: ReviewQuestion,
  value: QuestionnaireAnswerValue | undefined,
  tier: VendorReviewQuestionsResponse["tier"],
  todayUtc: string,
  gateIds: ReadonlySet<string>,
): boolean {
  if (value === undefined) return false;
  if (SHIPPED_GATE_IDS.has(question.id) || gateIds.has(question.id)) return false;

  switch (question.answerType) {
    case "yes_no":
    case "yes_no_na": {
      if (typeof value !== "string" || !value.trim()) return false;
      if (YES_TRIGGER_QUESTION_IDS.has(question.id)) return value === "yes";
      return value === "no";
    }
    case "single_choice": {
      if (typeof value !== "string" || !value.trim()) return false;
      return Boolean(SINGLE_CHOICE_TRIGGER_OPTIONS[question.id]?.has(value));
    }
    case "multi_choice": {
      if (!Array.isArray(value) || value.length === 0) return false;
      if (question.id === "VRQ-GOV-02") return tier === "high" && value.includes(NONE_OPTION);
      if (question.id === "VRQ-PRI-10") return value.includes(NONE_OPTION);
      return false;
    }
    case "date": {
      if (typeof value !== "string" || !ISO_DATE.test(value)) return false;
      return dateAnswerIsComparedToToday(question, tier) && value < todayUtc;
    }
    case "short_text":
    case "document_or_url":
      return false;
  }
}

/**
 * Evaluates all active questions in the API response against the entered answers and returns every
 * question whose answer triggers a finding rule.
 */
export function evaluateTriggeredFindingRules(
  questionSet: VendorReviewQuestionsResponse,
  answers: Readonly<QuestionnaireAnswers>,
  todayUtc: string,
  knownGateIds?: ReadonlySet<string>,
  t = translate,
): TriggeredFindingRule[] {
  const gateIds = new Set<string>(knownGateIds ?? []);
  for (const id of extractGateQuestionIds(questionSet.questions)) gateIds.add(id);

  const triggered: TriggeredFindingRule[] = [];
  for (const question of questionSet.questions) {
    const raw = answers[question.id];
    if (!answerTriggersRule(question, raw, questionSet.tier, todayUtc, gateIds)) continue;
    const answerDisplay = formatAnswerLabel(question, raw);
    const suggestedTitle = suggestedFindingTitle(question);
    const suggestedDescription = clampCodePoints(
      t("answerRule", { answer: answerDisplay, rule: question.findingTrigger }),
      TEXT_MAX,
    );
    triggered.push({
      questionId: question.id,
      domainId: question.domain,
      questionText: question.text,
      answerDisplay,
      findingTrigger: question.findingTrigger,
      suggestedTitle,
      suggestedDescription,
    });
  }
  return triggered;
}
