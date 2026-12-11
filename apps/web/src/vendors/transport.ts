import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { ApiError, readApiError } from "../shared/apiError";
import { isNonEmptyString, isOneOf, isRecord, isStringArray } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";

export type Vendor = components["schemas"]["Vendor"];
export type VendorOwnerRef = components["schemas"]["PersonRef"];
export type VendorPage = Omit<components["schemas"]["VendorPage"], "owners"> & { owners?: VendorOwnerRef[] };
export type VendorDetail = components["schemas"]["VendorDetail"];
export type VendorReview = components["schemas"]["VendorReview"];
export type VendorFinding = components["schemas"]["VendorFinding"];
export type VendorRevisionPage = components["schemas"]["VendorRevisionPage"];
export type Tiering = components["schemas"]["Tiering"];
export type TierRule = components["schemas"]["TierRule"];
export type ExaminedKind = components["schemas"]["ExaminedKind"];
export type DataShared = components["schemas"]["DataShared"];
export type ProcessingRole = components["schemas"]["ProcessingRole"];
export type VendorStatus = components["schemas"]["VendorStatus"];
export type VendorTier = components["schemas"]["Tier"];
export type VendorChange = components["schemas"]["VendorChange"];
export type DataDisposition = components["schemas"]["DataDisposition"];
export type ReviewDecision = components["schemas"]["VendorReviewDecision"];
export type VendorFields = components["schemas"]["VendorFields"];
export type VendorView = "all" | "subprocessors";
export type VendorCatalog = components["schemas"]["VendorCatalogResponse"];
export type CatalogVendor = components["schemas"]["CatalogVendor"];
export type CatalogLegalEntity = components["schemas"]["CatalogLegalEntity"];
export type CatalogCertification = components["schemas"]["CatalogCertification"];
export type VendorCategory = components["schemas"]["VendorCategory"];
export type VendorReviewQuestionsResponse = components["schemas"]["VendorReviewQuestionsResponse"];
export type ReviewQuestion = components["schemas"]["ReviewQuestion"];
export type QuestionDomain = components["schemas"]["QuestionDomain"];
export type QuestionCondition = components["schemas"]["QuestionCondition"];
export type QuestionOption = components["schemas"]["QuestionOption"];
export type QuestionSource = components["schemas"]["QuestionSource"];
export type AnswerType = components["schemas"]["AnswerType"];
export type ConditionOperator = components["schemas"]["ConditionOperator"];
export type ExaminedDocument = components["schemas"]["ExaminedDocument"];

export type QuestionnaireDraftAnswer = string | string[];

export interface VendorQuestionnaireDraft {
  answers: Record<string, QuestionnaireDraftAnswer>;
  excludedRuleIds: string[];
  questionnaire: ExaminedDocument | null;
  updatedAt: string;
  updatedBy: VendorOwnerRef;
}

export interface VendorQuestionnaireDraftResponse {
  access: WorkspaceAccess;
  vendorId: string;
  draft: VendorQuestionnaireDraft | null;
}

export interface SaveVendorQuestionnaireDraftInput {
  answers: Record<string, QuestionnaireDraftAnswer>;
  excludedRuleIds: string[];
  questionnaire: { documentId: string; version: number } | null;
}

export const dataSharedLabels: Record<DataShared, string> = {
  none: "No company data",
  internal: "Internal data",
  personal: "Personal data",
  special_category: "Special categories of personal data",
};

export const processingRoleLabels: Record<ProcessingRole, string> = {
  none: "Not a processor",
  processor: "Processor",
  subprocessor: "Subprocessor",
};

export const examinedKindNouns: Record<ExaminedKind, string> = {
  report: "a report",
  questionnaire: "a questionnaire",
  certificate: "a certificate with its document",
};

export const statusLabels: Record<VendorStatus, string> = {
  proposed: "Proposed",
  approved: "Approved",
  in_use: "In use",
  ended: "Ended",
};

export const tierLabels: Record<VendorTier, string> = { low: "Low", medium: "Medium", high: "High" };

export const decisionLabels: Record<ReviewDecision, string> = {
  continue: "Continue",
  continue_with_conditions: "Continue with conditions",
  end_relationship: "End the relationship",
};

export const dispositionLabels: Record<DataDisposition, string> = {
  returned: "Data returned",
  deleted: "Data deleted",
};

export const changeLabels: Record<VendorChange, string> = {
  created: "Proposed",
  edited: "Details changed",
  tiered: "Tier questions answered",
  approved: "Approved",
  in_use: "Marked in use",
  reviewed: "Review recorded",
  ended: "Offboarded",
};

async function readJson<T>(response: Response): Promise<T> {
  if (response.ok) return await response.json() as T;
  throw await readApiError(response);
}

export interface VendorQuery {
  view: VendorView;
  search: string;
  status?: readonly VendorStatus[];
  tier?: readonly (VendorTier | "none")[];
  owner?: readonly string[];
  catalogVendorId?: string;
}

export async function listVendors(query: VendorQuery, before: string | null, signal: AbortSignal): Promise<VendorPage> {
  const params = new URLSearchParams();
  if (query.view !== "all") params.set("view", query.view);
  if (query.search.trim()) params.set("search", query.search.trim());
  if (query.status && query.status.length > 0) params.set("status", query.status.join(","));
  if (query.tier && query.tier.length > 0) params.set("tier", query.tier.join(","));
  if (query.owner && query.owner.length > 0) params.set("owner", query.owner.join(","));
  if (query.catalogVendorId?.trim()) params.set("catalogVendorId", query.catalogVendorId.trim().toLowerCase());
  if (before) params.set("before", before);
  const suffix = params.size > 0 ? `?${params}` : "";
  return readJson(await fetch(`/api/vendors${suffix}`, { cache: "no-store", signal: withRequestTimeout(signal) }));
}

/** The starter catalog of common vendors that ships with the server: one response, never paged. */
export async function readVendorCatalog(signal: AbortSignal): Promise<VendorCatalog> {
  const catalog = await readJson<VendorCatalog>(await fetch("/api/vendors/catalog", { cache: "no-store", signal: withRequestTimeout(signal) }));
  // An answer without its list of vendors is a failed read, which the picker offers to read again.
  if (!Array.isArray((catalog as Partial<VendorCatalog> | null)?.vendors)) throw new Error("The vendor catalog has no list of vendors.");
  return catalog;
}

export async function loadVendor(id: string, signal: AbortSignal): Promise<VendorDetail> {
  return readJson(await fetch(`/api/vendors/${encodeURIComponent(id)}`, { cache: "no-store", signal: withRequestTimeout(signal) }));
}

/** One page of older revisions; `before` is the vendor's `revisionsNextBefore` or the previous page's `nextBefore`. */
export async function listRevisions(id: string, before: string, signal: AbortSignal): Promise<VendorRevisionPage> {
  const params = new URLSearchParams({ before });
  return readJson(await fetch(`/api/vendors/${encodeURIComponent(id)}/revisions?${params}`, { cache: "no-store", signal: withRequestTimeout(signal) }));
}

const VALID_TIERS: readonly VendorTier[] = ["low", "medium", "high"];
const VALID_DATA_SHARED: readonly DataShared[] = ["none", "internal", "personal", "special_category"];
const VALID_EXAMINED_KINDS: readonly ExaminedKind[] = ["report", "questionnaire", "certificate"];
const VALID_ANSWER_TYPES: readonly AnswerType[] = [
  "short_text",
  "yes_no",
  "yes_no_na",
  "single_choice",
  "multi_choice",
  "date",
  "document_or_url",
];
const VALID_CONDITION_OPERATORS: readonly ConditionOperator[] = ["eq", "in"];
const CONTROL_CHAR_PATTERN = /[\u0000-\u001f\u007f]/;

function decodeQuestionDomain(value: unknown): QuestionDomain {
  if (!isRecord(value) || !isNonEmptyString(value.id) || !isNonEmptyString(value.title) || typeof value.description !== "string") {
    throw new ApiError(500);
  }
  return { id: value.id, title: value.title, description: value.description };
}

function decodeQuestionOption(value: unknown): QuestionOption {
  if (!isRecord(value) || !isNonEmptyString(value.id) || !isNonEmptyString(value.label)) {
    throw new ApiError(500);
  }
  return { id: value.id, label: value.label };
}

function decodeQuestionCondition(value: unknown): QuestionCondition | null {
  if (value === null || value === undefined) return null;
  if (
    !isRecord(value)
    || !isNonEmptyString(value.field)
    || !isOneOf(VALID_CONDITION_OPERATORS, value.operator)
    || typeof value.note !== "string"
  ) {
    throw new ApiError(500);
  }
  const conditionValue = value.value;
  if (typeof conditionValue !== "string" && !isStringArray(conditionValue)) {
    throw new ApiError(500);
  }
  return {
    field: value.field,
    operator: value.operator,
    value: conditionValue,
    note: value.note,
  };
}

function decodeQuestionSource(value: unknown): QuestionSource {
  if (!isRecord(value) || !isNonEmptyString(value.title) || !isNonEmptyString(value.url) || !isNonEmptyString(value.dateRead)) {
    throw new ApiError(500);
  }
  return { title: value.title, url: value.url, dateRead: value.dateRead };
}

function decodeFrameworkRequirements(value: unknown): Record<string, string[]> {
  if (!isRecord(value)) throw new ApiError(500);
  const requirements: Record<string, string[]> = {};
  for (const [framework, codes] of Object.entries(value)) {
    if (!isStringArray(codes)) throw new ApiError(500);
    requirements[framework] = codes;
  }
  return requirements;
}

function isTierArray(value: unknown): value is VendorTier[] {
  return Array.isArray(value) && value.every((tier) => isOneOf(VALID_TIERS, tier));
}

function isExaminedKindArray(value: unknown): value is ExaminedKind[] {
  return Array.isArray(value) && value.every((kind) => isOneOf(VALID_EXAMINED_KINDS, kind));
}

function decodeReviewQuestion(value: unknown): ReviewQuestion {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || !isNonEmptyString(value.domain)
    || !isNonEmptyString(value.text)
    || !isOneOf(VALID_ANSWER_TYPES, value.answerType)
    || !isTierArray(value.requiredForTiers)
    || typeof value.evidenceExpected !== "string"
    || typeof value.findingTrigger !== "string"
    || !isStringArray(value.starterControls)
    || !Array.isArray(value.sources)
  ) {
    throw new ApiError(500);
  }
  const options = value.options === undefined
    ? undefined
    : Array.isArray(value.options)
      ? value.options.map(decodeQuestionOption)
      : (() => { throw new ApiError(500); })();

  return {
    id: value.id,
    domain: value.domain,
    text: value.text,
    answerType: value.answerType,
    ...(options !== undefined ? { options } : {}),
    requiredForTiers: value.requiredForTiers,
    conditionalOn: decodeQuestionCondition(value.conditionalOn),
    evidenceExpected: value.evidenceExpected,
    findingTrigger: value.findingTrigger,
    starterControls: value.starterControls,
    frameworkRequirements: decodeFrameworkRequirements(value.frameworkRequirements),
    sources: value.sources.map(decodeQuestionSource),
  };
}

/** Decodes an untrusted `GET /api/vendors/{id}/review-questions` payload at the transport boundary. */
export function decodeVendorReviewQuestions(value: unknown): VendorReviewQuestionsResponse {
  if (
    !isRecord(value)
    || !isRecord(value.access)
    || !isNonEmptyString(value.vendorId)
    || !isOneOf(VALID_TIERS, value.tier)
    || !isOneOf(VALID_DATA_SHARED, value.dataShared)
    || !isExaminedKindArray(value.reviewMustExamineOneOf)
    || typeof value.sourceNote !== "string"
    || typeof value.licenceNote !== "string"
    || !Array.isArray(value.domains)
    || !Array.isArray(value.questions)
  ) {
    throw new ApiError(500);
  }
  return {
    access: value.access as VendorReviewQuestionsResponse["access"],
    vendorId: value.vendorId,
    tier: value.tier,
    dataShared: value.dataShared,
    reviewMustExamineOneOf: value.reviewMustExamineOneOf,
    sourceNote: value.sourceNote,
    licenceNote: value.licenceNote,
    domains: value.domains.map(decodeQuestionDomain),
    questions: value.questions.map(decodeReviewQuestion),
  };
}

/**
 * Encodes answered gate questions into the comma-separated `QUESTION_ID:VALUE` query format
 * accepted by `GET /api/vendors/{id}/review-questions?answers=...`.
 */
export function encodeReviewQuestionAnswers(answers: Readonly<Record<string, string>>): string {
  return Object.entries(answers)
    .map(([id, raw]) => [id.trim(), raw.trim()] as const)
    .filter(([id, value]) => id.length > 0 && value.length > 0 && !value.includes(",") && !CONTROL_CHAR_PATTERN.test(value))
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([id, value]) => `${id}:${value}`)
    .join(",");
}

/** Reads the tier- and condition-matched review questionnaire for one vendor. */
export async function loadVendorReviewQuestions(
  vendorId: string,
  gateAnswers: Readonly<Record<string, string>>,
  signal: AbortSignal,
): Promise<VendorReviewQuestionsResponse> {
  const encoded = encodeReviewQuestionAnswers(gateAnswers);
  const query = encoded ? `?${new URLSearchParams({ answers: encoded })}` : "";
  const payload = await readJson<unknown>(
    await fetch(`/api/vendors/${encodeURIComponent(vendorId)}/review-questions${query}`, {
      cache: "no-store",
      signal: withRequestTimeout(signal),
    }),
  );
  return decodeVendorReviewQuestions(payload);
}

function decodeExaminedDocument(value: unknown): ExaminedDocument {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.documentId)
    || typeof value.version !== "number"
    || !Number.isInteger(value.version)
    || value.version < 1
    || !isNonEmptyString(value.title)
    || !isNonEmptyString(value.fileName)
  ) {
    throw new ApiError(500);
  }
  const uploadedThrough = value.uploadedThrough;
  if (uploadedThrough !== undefined && typeof uploadedThrough !== "string") {
    throw new ApiError(500);
  }
  return {
    documentId: value.documentId,
    version: value.version,
    title: value.title,
    fileName: value.fileName,
    ...(uploadedThrough !== undefined ? { uploadedThrough } : {}),
  };
}

function decodeQuestionnaireDraftAnswers(value: unknown): Record<string, QuestionnaireDraftAnswer> {
  if (!isRecord(value)) throw new ApiError(500);
  const answers: Record<string, QuestionnaireDraftAnswer> = {};
  for (const [id, raw] of Object.entries(value)) {
    if (typeof raw === "string") {
      answers[id] = raw;
    } else if (isStringArray(raw)) {
      answers[id] = raw;
    } else {
      throw new ApiError(500);
    }
  }
  return answers;
}

function decodePersonRef(value: unknown): VendorOwnerRef {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || typeof value.displayName !== "string"
    || (value.active !== undefined && typeof value.active !== "boolean")
  ) {
    throw new ApiError(500);
  }
  return {
    id: value.id,
    displayName: value.displayName,
    ...(value.active !== undefined ? { active: value.active } : {}),
  };
}

/** Decodes an untrusted `/api/vendors/{id}/review-questions/draft` payload at the transport boundary. */
export function decodeVendorQuestionnaireDraftResponse(value: unknown): VendorQuestionnaireDraftResponse {
  if (!isRecord(value) || !isRecord(value.access) || !isNonEmptyString(value.vendorId)) {
    throw new ApiError(500);
  }
  let draft: VendorQuestionnaireDraft | null;
  if (value.draft === null) {
    draft = null;
  } else if (
    isRecord(value.draft)
    && isStringArray(value.draft.excludedRuleIds)
    && isNonEmptyString(value.draft.updatedAt)
  ) {
    const questionnaire = value.draft.questionnaire === null || value.draft.questionnaire === undefined
      ? null
      : decodeExaminedDocument(value.draft.questionnaire);
    draft = {
      answers: decodeQuestionnaireDraftAnswers(value.draft.answers),
      excludedRuleIds: value.draft.excludedRuleIds,
      questionnaire,
      updatedAt: value.draft.updatedAt,
      updatedBy: decodePersonRef(value.draft.updatedBy),
    };
  } else {
    throw new ApiError(500);
  }
  return {
    access: value.access as unknown as WorkspaceAccess,
    vendorId: value.vendorId,
    draft,
  };
}

/** Reads the server-saved in-progress questionnaire draft for one vendor. */
export async function loadVendorQuestionnaireDraft(
  vendorId: string,
  signal: AbortSignal,
): Promise<VendorQuestionnaireDraftResponse> {
  const payload = await readJson<unknown>(
    await fetch(`/api/vendors/${encodeURIComponent(vendorId)}/review-questions/draft`, {
      cache: "no-store",
      signal: withRequestTimeout(signal),
    }),
  );
  return decodeVendorQuestionnaireDraftResponse(payload);
}

/** Saves or replaces the server-side in-progress questionnaire draft for one vendor. */
export async function saveVendorQuestionnaireDraft(
  access: WorkspaceAccess,
  vendorId: string,
  input: SaveVendorQuestionnaireDraftInput,
  signal?: AbortSignal,
): Promise<VendorQuestionnaireDraftResponse> {
  const payload = await readJson<unknown>(
    await fetch(`/api/vendors/${encodeURIComponent(vendorId)}/review-questions/draft`, {
      method: "PUT",
      cache: "no-store",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        answers: input.answers,
        excludedRuleIds: input.excludedRuleIds,
        questionnaire: input.questionnaire,
      }),
      signal: signal ? withRequestTimeout(signal) : undefined,
    }),
  );
  return decodeVendorQuestionnaireDraftResponse(payload);
}

/** Clears the server-side in-progress questionnaire draft for one vendor. */
export async function clearVendorQuestionnaireDraft(
  vendorId: string,
  signal?: AbortSignal,
): Promise<VendorQuestionnaireDraftResponse> {
  const payload = await readJson<unknown>(
    await fetch(`/api/vendors/${encodeURIComponent(vendorId)}/review-questions/draft`, {
      method: "DELETE",
      cache: "no-store",
      signal: signal ? withRequestTimeout(signal) : undefined,
    }),
  );
  return decodeVendorQuestionnaireDraftResponse(payload);
}

/** The write actions on one vendor, each a new revision. */
export type VendorAction = "revisions" | "tier" | "approval" | "use" | "offboarding" | "reviews";

async function post<T>(path: string, body: Record<string, unknown>, signal: AbortSignal): Promise<T> {
  return readJson(await fetch(path, {
    method: "POST",
    cache: "no-store",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal: withRequestTimeout(signal),
  }));
}

export function createVendor(
  access: WorkspaceAccess,
  requestId: string,
  fields: VendorFields & { catalogVendorId?: string | null },
  signal: AbortSignal,
) {
  return post<components["schemas"]["VendorResponse"]>("/api/vendors", {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...fields,
  }, signal);
}

export function changeVendor(
  access: WorkspaceAccess,
  vendor: Vendor,
  action: VendorAction,
  requestId: string,
  body: Record<string, unknown>,
  signal: AbortSignal,
) {
  return post<{ vendor: Vendor }>(`/api/vendors/${encodeURIComponent(vendor.id)}/${action}`, {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, expectedRevision: vendor.revision, ...body,
  }, signal);
}

/** Refusal reasons the review drawer shows on the field they belong to instead of in the banner. */
export const reviewFieldReasons: readonly string[] = ["review_date_in_future", "review_evidence_required"];

/** Words for the server's refusal reasons that a person can act on. */
export const reasonMessages: Record<string, string> = {
  dpa_reference_required: "This vendor receives personal data. Add the data processing agreement reference, or record why there is none.",
  revision_changed: "The vendor changed since you opened it. Reload it and try again.",
  vendor_ended: "This vendor has been offboarded and can no longer change.",
  vendor_not_proposed: "This vendor already has an approval decision.",
  approval_required: "Approve the vendor before marking it in use.",
  tier_required: "Answer the tier questions before recording a review.",
  role_not_allowed: "Your role cannot change vendors.",
  review_date_in_future: "The review date cannot be after today.",
  review_evidence_required: "The review must examine what this vendor's tier requires.",
};
