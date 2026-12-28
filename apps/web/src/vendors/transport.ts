import { translate } from "./labels";
import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import type { components, paths } from "../generated/schema";
import { ApiError, readApiError } from "../shared/apiError";
import {
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isNullableBoolean,
  isNullableString,
  isOneOf,
  isPositiveSafeInteger,
  isRecord,
  isStringArray,
  isTimestamp,
} from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { providerDisplay } from "../connectors/providerDisplay";
import { postOwnerBatch, type OwnerBatchOutcome } from "../controls/ownerBatchTransport";

export type Vendor = components["schemas"]["Vendor"];
export type VendorRisk = components["schemas"]["VendorRisk"];
export type VendorRiskScores = components["schemas"]["RiskScores"];
export type VendorRiskTreatment = components["schemas"]["RiskTreatmentStrategy"];
export type VendorOwnerRef = components["schemas"]["PersonRef"];
export type VendorPage = Omit<components["schemas"]["VendorPage"], "owners" | "hasMore"> & {
  owners?: VendorOwnerRef[];
  /** Whether another page follows; a payload without the field reads it from `nextBefore`. */
  hasMore?: boolean;
};
/** The register's order; every order but `newest` pages by page number instead of the cursor. */
export type VendorSort = NonNullable<NonNullable<paths["/api/vendors"]["get"]["parameters"]["query"]>["sort"]>;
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
export type VendorSignalSummary = components["schemas"]["VendorSignalSummary"];
export type ReviewSignals = components["schemas"]["ReviewSignals"];
export type VendorView = "all" | "subprocessors";
export type VendorCatalog = components["schemas"]["VendorCatalogResponse"];
export type VendorSuggestions = components["schemas"]["VendorSuggestions"];
export type VendorSuggestion = components["schemas"]["VendorSuggestion"];
export type VendorAppList = components["schemas"]["VendorAppList"];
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

export type QuestionnaireDraftAnswer = components["schemas"]["QuestionnaireDraftAnswer"];
export type VendorQuestionnaireDraft = components["schemas"]["VendorQuestionnaireDraft"];
export type VendorQuestionnaireDraftResponse = components["schemas"]["VendorQuestionnaireDraftResponse"];
export type SaveVendorQuestionnaireDraftInput = Pick<
  components["schemas"]["SaveVendorQuestionnaireDraft"],
  "answers" | "excludedRuleIds" | "questionnaire"
>;

export const dataSharedLabels: Record<DataShared, string> = {
  get none() { return translate("noCompanyData"); },
  get internal() { return translate("internalData"); },
  get personal() { return translate("personalData"); },
  get special_category() { return translate("specialCategoriesOfPersonalData"); },
};

export const processingRoleLabels: Record<ProcessingRole, string> = {
  get none() { return translate("notAProcessor"); },
  get processor() { return translate("processor"); },
  get subprocessor() { return translate("subprocessor"); },
};

/**
 * Whether a proposed vendor still lacks what its tier and approval need: the data it receives, its role and where it
 * processes data. The first setup proposes vendors without them.
 */
export function lacksDetails(vendor: Vendor): boolean {
  return vendor.status === "proposed" && (vendor.dataShared === null || vendor.processingRole === null || vendor.country === null);
}

export const examinedKindNouns: Record<ExaminedKind, string> = {
  get report() { return translate("reportNoun"); },
  get questionnaire() { return translate("questionnaireNoun"); },
  get certificate() { return translate("certificateNoun"); },
};

export const statusLabels: Record<VendorStatus, string> = {
  get proposed() { return translate("proposed"); },
  get approved() { return translate("approved"); },
  get in_use() { return translate("inUse"); },
  get ended() { return translate("ended"); },
};

export const tierLabels: Record<VendorTier, string> = {
  get low() { return translate("low"); },
  get medium() { return translate("medium"); },
  get high() { return translate("high"); },
};

/** How often a tier's vendors are reviewed, as the tier drawer and its confirmation say it. */
export const reviewIntervalLabels: Record<components["schemas"]["ReviewInterval"], string> = {
  get monthly() { return translate("everyMonth"); },
  get quarterly() { return translate("everyQuarter"); },
  get half_yearly() { return translate("everyHalfYear"); },
  get yearly() { return translate("everyYear"); },
};

export const decisionLabels: Record<ReviewDecision, string> = {
  get continue() { return translate("continue"); },
  get continue_with_conditions() { return translate("continueWithConditions"); },
  get end_relationship() { return translate("endTheRelationship"); },
};

export const dispositionLabels: Record<DataDisposition, string> = {
  get returned() { return translate("dataReturned"); },
  get deleted() { return translate("dataDeleted"); },
};

export const changeLabels: Record<VendorChange, string> = {
  get created() { return translate("proposed"); },
  get edited() { return translate("detailsChanged"); },
  get tiered() { return translate("tierQuestionsAnswered"); },
  get approved() { return translate("approved"); },
  get in_use() { return translate("markedInUse"); },
  get reviewed() { return translate("reviewRecorded"); },
  get ended() { return translate("ended"); },
  get reopened() { return translate("reopened"); },
};

async function readJson(response: Response): Promise<unknown> {
  if (response.ok) return await response.json();
  throw await readApiError(response);
}

/**
 * Every value of a union, from a record keyed by all of them: a value added to the API contract fails to compile here
 * until it is listed, so a decoder never refuses a value the contract allows. Label maps serve where there is one.
 */
function everyValue<T extends string>(values: Record<T, unknown>): readonly T[] {
  return Object.keys(values) as T[];
}

const VALID_TIERS = everyValue(tierLabels);
const VALID_DATA_SHARED = everyValue(dataSharedLabels);
const VALID_PROCESSING_ROLES = everyValue(processingRoleLabels);
const VALID_STATUSES = everyValue(statusLabels);
const VALID_CHANGES = everyValue(changeLabels);
const VALID_DISPOSITIONS = everyValue(dispositionLabels);
const VALID_DECISIONS = everyValue(decisionLabels);
const VALID_EXAMINED_KINDS = everyValue(examinedKindNouns);
const VALID_REVIEW_STATES = everyValue<components["schemas"]["ReviewState"]>({
  not_scheduled: true, upcoming: true, due_soon: true, overdue: true,
});
const VALID_CERTIFICATE_STATES = everyValue<components["schemas"]["CertificateState"]>({
  no_certificate: true, valid: true, expiring: true, expired: true,
});
const VALID_REVIEW_INTERVALS = everyValue<components["schemas"]["ReviewInterval"]>({
  monthly: true, quarterly: true, half_yearly: true, yearly: true,
});
const VALID_REMEDIATION_STATUSES = everyValue<components["schemas"]["FindingRemediationStatus"]>({
  open: true, fixed: true, verified: true,
});
const VALID_SEVERITIES = everyValue<components["schemas"]["Severity"]>({ critical: true, high: true, medium: true, low: true });
const VALID_VENDOR_CATEGORIES = everyValue<VendorCategory>({
  "ai-providers": true,
  "analytics-and-product": true,
  "cloud-infrastructure": true,
  "communication-and-email-delivery": true,
  "crm-support-and-marketing": true,
  "data-and-databases": true,
  "developer-and-code": true,
  "e-signature-and-documents": true,
  "identity-and-access": true,
  "monitoring-and-incident": true,
  "payments-and-finance": true,
  "people-hr-and-recruiting": true,
  "productivity-and-collaboration": true,
  "security-and-endpoint": true,
});
const VALID_CERTIFICATION_ACCESS = everyValue<components["schemas"]["CertificationAccess"]>({
  public: true, "trust-portal": true, "on-request": true, gated: true,
});
const VALID_ANSWER_TYPES = everyValue<AnswerType>({
  short_text: true,
  yes_no: true,
  yes_no_na: true,
  single_choice: true,
  multi_choice: true,
  date: true,
  document_or_url: true,
});
const VALID_CONDITION_OPERATORS = everyValue<ConditionOperator>({ eq: true, in: true });
const CONTROL_CHAR_PATTERN = /[\u0000-\u001f\u007f]/;

function decodeAccess(value: unknown): WorkspaceAccess {
  try {
    return decodeWorkspaceAccess(value);
  } catch {
    throw new ApiError(500);
  }
}

function decodeTierAnswers(value: unknown): Record<string, string> | null {
  if (value === null) return null;
  if (!isRecord(value)) throw new ApiError(500);
  const answers: Record<string, string> = {};
  for (const [key, item] of Object.entries(value)) {
    if (typeof item !== "string") throw new ApiError(500);
    answers[key] = item;
  }
  return answers;
}

const VALID_RISK_LEVELS = new Set(["low", "medium", "high"]);
const VALID_RISK_TREATMENTS = new Set(["mitigate", "accept", "avoid", "transfer"]);
const levelScore = { low: 1, medium: 3, high: 5 } as const;

function isScore(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 5;
}

function decodeRiskScores(value: unknown): VendorRiskScores | null {
  if (value === undefined || value === null) return null;
  if (!isRecord(value) || !isScore(value.likelihood) || !isScore(value.impact)) throw new ApiError(500);
  return { likelihood: value.likelihood, impact: value.impact };
}

/** The vendor's risk; a server from before scores existed sends only the bands, which read as both scores 1, 3 or 5. */
function decodeVendorRisk(value: unknown): VendorRisk | undefined {
  if (value === undefined) return undefined;
  if (!isRecord(value)
    || (value.inherent !== null && !isOneOf(VALID_RISK_LEVELS, value.inherent))
    || (value.residual !== null && !isOneOf(VALID_RISK_LEVELS, value.residual))
    || (value.treatment != null && !isOneOf(VALID_RISK_TREATMENTS, value.treatment))) throw new ApiError(500);
  const inherent = value.inherent as VendorRisk["inherent"];
  const residual = value.residual as VendorRisk["residual"];
  const fallback = (level: VendorRisk["inherent"]) => (level ? { likelihood: levelScore[level], impact: levelScore[level] } : null);
  return {
    inherent,
    residual,
    inherentScores: decodeRiskScores(value.inherentScores) ?? fallback(inherent),
    residualScores: decodeRiskScores(value.residualScores) ?? fallback(residual),
    treatment: (value.treatment ?? null) as VendorRiskTreatment | null,
  };
}

function decodeVendor(value: unknown): Vendor {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || typeof value.name !== "string"
    || typeof value.service !== "string"
    || !isNullableString(value.country)
    || typeof value.ownerMemberId !== "string"
    || typeof value.createdByMemberId !== "string"
    || typeof value.revisedByMemberId !== "string"
    || !isOneOf(VALID_STATUSES, value.status)
    || (value.dataShared !== null && !isOneOf(VALID_DATA_SHARED, value.dataShared))
    || (value.processingRole !== null && !isOneOf(VALID_PROCESSING_ROLES, value.processingRole))
    || !isOneOf(VALID_REVIEW_STATES, value.reviewState)
    || !isOneOf(VALID_CERTIFICATE_STATES, value.certificateState)
    || !isOneOf(VALID_CHANGES, value.change)
    || (value.tier !== null && !isOneOf(VALID_TIERS, value.tier))
    || (value.dataDisposition !== null && !isOneOf(VALID_DISPOSITIONS, value.dataDisposition))
    || !isPositiveSafeInteger(value.revision)
    || !isTimestamp(value.createdAt)
    || !isTimestamp(value.revisedAt)
    || !isNullableString(value.approvalConditions)
    || !isNullableString(value.approvedByMemberId)
    || !isNullableString(value.approvedOn)
    || !isNullableString(value.catalogVendorId)
    || !isNullableString(value.certificateExpiresOn)
    || !isNullableString(value.certificateName)
    || !isNullableString(value.contractReference)
    || !isNullableString(value.contractSignedOn)
    || !isNullableString(value.dispositionConfirmation)
    || (value.reopenReason !== undefined && !isNullableString(value.reopenReason))
    || !isNullableString(value.dpaExemptionReason)
    || !isNullableString(value.dpaReference)
    || !isNullableString(value.dpaSignedOn)
    || !isNullableString(value.dpaUrl)
    || !isNullableString(value.endedOn)
    || !isNullableString(value.lastReviewedOn)
    || !isNullableString(value.legalEntity)
    || !isNullableString(value.nextReviewOn)
    || !isNullableString(value.securityPageUrl)
    || !isNullableString(value.subprocessorsUrl)
    || !isNullableString(value.tierAssessedOn)
    || !isNullableString(value.trustPageUrl)
    || !isNullableString(value.website)
    || (value.certificateDocumented !== undefined && typeof value.certificateDocumented !== "boolean")
  ) {
    throw new ApiError(500);
  }
  return {
    id: value.id,
    name: value.name,
    service: value.service,
    country: value.country,
    ownerMemberId: value.ownerMemberId,
    owner: decodePersonRef(value.owner),
    createdByMemberId: value.createdByMemberId,
    revisedByMemberId: value.revisedByMemberId,
    revisedBy: decodePersonRef(value.revisedBy),
    approvedBy: value.approvedBy === null ? null : decodePersonRef(value.approvedBy),
    status: value.status,
    dataShared: value.dataShared,
    processingRole: value.processingRole,
    reviewState: value.reviewState,
    certificateState: value.certificateState,
    ...(typeof value.certificateDocumented === "boolean" ? { certificateDocumented: value.certificateDocumented } : {}),
    change: value.change,
    tier: value.tier,
    dataDisposition: value.dataDisposition,
    revision: value.revision,
    createdAt: value.createdAt,
    revisedAt: value.revisedAt,
    tierAnswers: decodeTierAnswers(value.tierAnswers),
    approvalConditions: value.approvalConditions,
    approvedByMemberId: value.approvedByMemberId,
    approvedOn: value.approvedOn,
    catalogVendorId: value.catalogVendorId,
    certificateExpiresOn: value.certificateExpiresOn,
    certificateName: value.certificateName,
    contractReference: value.contractReference,
    contractSignedOn: value.contractSignedOn,
    dispositionConfirmation: value.dispositionConfirmation,
    ...(typeof value.reopenReason === "string" ? { reopenReason: value.reopenReason } : {}),
    dpaExemptionReason: value.dpaExemptionReason,
    dpaReference: value.dpaReference,
    dpaSignedOn: value.dpaSignedOn,
    dpaUrl: value.dpaUrl,
    endedOn: value.endedOn,
    lastReviewedOn: value.lastReviewedOn,
    legalEntity: value.legalEntity,
    nextReviewOn: value.nextReviewOn,
    securityPageUrl: value.securityPageUrl,
    subprocessorsUrl: value.subprocessorsUrl,
    tierAssessedOn: value.tierAssessedOn,
    trustPageUrl: value.trustPageUrl,
    website: value.website,
    ...(value.publicSignals != null ? { publicSignals: decodeSignalSummary(value.publicSignals) } : {}),
    ...(value.risk !== undefined ? { risk: decodeVendorRisk(value.risk) } : {}),
  };
}

/** Decodes a vendor's signal summary, or undefined when the payload carries none. */
export function decodeSignalSummary(value: unknown): VendorSignalSummary | undefined {
  if (value === undefined || value === null) return undefined;
  if (!isRecord(value) || !isNonNegativeSafeInteger(value.met) || !isNonNegativeSafeInteger(value.total) || value.met > value.total) {
    throw new ApiError(500);
  }
  const { readAt } = value;
  if (readAt !== null && !isTimestamp(readAt)) throw new ApiError(500);
  return { met: value.met, total: value.total, readAt };
}

function decodeTierOption(value: unknown): components["schemas"]["TierOption"] {
  if (!isRecord(value) || !isNonEmptyString(value.id) || typeof value.label !== "string" || !isOneOf(VALID_TIERS, value.tier)) {
    throw new ApiError(500);
  }
  return { id: value.id, label: value.label, tier: value.tier };
}

function decodeTierQuestion(value: unknown): components["schemas"]["TierQuestion"] {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || typeof value.text !== "string"
    || typeof value.source !== "string"
    || (value.help !== undefined && typeof value.help !== "string")
    || !Array.isArray(value.options)
  ) {
    throw new ApiError(500);
  }
  return {
    id: value.id,
    text: value.text,
    source: value.source,
    options: value.options.map(decodeTierOption),
    ...(value.help !== undefined ? { help: value.help } : {}),
  };
}

function decodeTierRule(value: unknown): TierRule {
  if (
    !isRecord(value)
    || !isOneOf(VALID_TIERS, value.id)
    || !isOneOf(VALID_REVIEW_INTERVALS, value.reviewInterval)
    || !isExaminedKindArray(value.reviewMustExamineOneOf)
    || typeof value.source !== "string"
  ) {
    throw new ApiError(500);
  }
  return {
    id: value.id,
    reviewInterval: value.reviewInterval,
    reviewMustExamineOneOf: value.reviewMustExamineOneOf,
    source: value.source,
  };
}

function decodeTiering(value: unknown): Tiering {
  if (
    !isRecord(value)
    || !isPositiveSafeInteger(value.formatVersion)
    || typeof value.note !== "string"
    || !isRecord(value.dataShared)
    || typeof value.dataShared.source !== "string"
    || !isRecord(value.dataShared.tiers)
    || !Array.isArray(value.questions)
    || !Array.isArray(value.tiers)
  ) {
    throw new ApiError(500);
  }
  const tiersMap: Record<string, VendorTier> = {};
  for (const [key, tier] of Object.entries(value.dataShared.tiers)) {
    if (!isOneOf(VALID_TIERS, tier)) throw new ApiError(500);
    tiersMap[key] = tier;
  }
  return {
    formatVersion: value.formatVersion,
    note: value.note,
    dataShared: { source: value.dataShared.source, tiers: tiersMap },
    questions: value.questions.map(decodeTierQuestion),
    tiers: value.tiers.map(decodeTierRule),
  };
}

function decodeFindingRemediation(value: unknown): components["schemas"]["FindingRemediation"] {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || !isOneOf(VALID_REMEDIATION_STATUSES, value.status)
    || (value.severity !== null && !isOneOf(VALID_SEVERITIES, value.severity))
    || !isNullableString(value.dueOn)
    || typeof value.unowned !== "boolean"
    || typeof value.overdue !== "boolean"
    || !isNullableString(value.closureNote)
  ) {
    throw new ApiError(500);
  }
  return {
    id: value.id,
    status: value.status,
    severity: value.severity,
    dueOn: value.dueOn,
    owner: value.owner === null ? null : decodePersonRef(value.owner),
    unowned: value.unowned,
    overdue: value.overdue,
    closureNote: value.closureNote,
  };
}

function decodeVendorFinding(value: unknown): VendorFinding {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || typeof value.title !== "string"
    || !isNullableString(value.description)
    || !isNullableString(value.riskId)
    || !isNullableString(value.riskTitle)
  ) {
    throw new ApiError(500);
  }
  return {
    id: value.id,
    title: value.title,
    description: value.description,
    riskId: value.riskId,
    riskTitle: value.riskTitle,
    remediation: value.remediation === null ? null : decodeFindingRemediation(value.remediation),
  };
}

function decodeVendorCertificate(value: unknown): components["schemas"]["VendorCertificate"] {
  if (!isRecord(value) || typeof value.name !== "string" || typeof value.expiresOn !== "string") {
    throw new ApiError(500);
  }
  return {
    name: value.name,
    expiresOn: value.expiresOn,
    document: value.document === null ? null : decodeExaminedDocument(value.document),
  };
}

/** What a review kept of the vendor's public signals; null when it kept none. */
function decodeReviewSignals(value: unknown): ReviewSignals | null {
  if (value === undefined || value === null) return null;
  if (!isRecord(value)) throw new ApiError(500);
  const { met, total, readAt } = value;
  if (!isNonNegativeSafeInteger(met) || !isNonNegativeSafeInteger(total) || met > total) throw new ApiError(500);
  if (readAt === null) return { met, total, readAt };
  if (!isTimestamp(readAt)) throw new ApiError(500);
  return { met, total, readAt };
}


function decodeVendorReview(value: unknown): VendorReview {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || !isNonEmptyString(value.vendorId)
    || !isPositiveSafeInteger(value.vendorRevision)
    || typeof value.reviewedOn !== "string"
    || !isTimestamp(value.recordedAt)
    || typeof value.reviewerMemberId !== "string"
    || !isOneOf(VALID_DECISIONS, value.decision)
    || !isNullableString(value.decisionNotes)
    || !isNonNegativeSafeInteger(value.documentsNotShared)
    || (value.questionnaireAnswerCount !== undefined && !isNonNegativeSafeInteger(value.questionnaireAnswerCount))
    || !Array.isArray(value.findings)
  ) {
    throw new ApiError(500);
  }
  return {
    id: value.id,
    vendorId: value.vendorId,
    vendorRevision: value.vendorRevision,
    reviewedOn: value.reviewedOn,
    recordedAt: value.recordedAt,
    reviewerMemberId: value.reviewerMemberId,
    reviewer: decodePersonRef(value.reviewer),
    decision: value.decision,
    decisionNotes: value.decisionNotes,
    publicSignals: decodeReviewSignals(value.publicSignals),
    documentsNotShared: value.documentsNotShared,
    report: value.report === null ? null : decodeExaminedDocument(value.report),
    questionnaire: value.questionnaire === null ? null : decodeExaminedDocument(value.questionnaire),
    ...(typeof value.questionnaireAnswerCount === "number" ? { questionnaireAnswerCount: value.questionnaireAnswerCount } : {}),
    certificate: value.certificate === null ? null : decodeVendorCertificate(value.certificate),
    findings: value.findings.map(decodeVendorFinding),
  };
}

function decodeCatalogLegalEntity(value: unknown): CatalogLegalEntity {
  if (
    !isRecord(value)
    || typeof value.name !== "string"
    || !isNullableString(value.country)
    || !isNullableString(value.role)
    || !isNullableString(value.sourceUrl)
    || !isNullableString(value.dateRead)
  ) {
    throw new ApiError(500);
  }
  return {
    name: value.name,
    country: value.country,
    role: value.role,
    sourceUrl: value.sourceUrl,
    dateRead: value.dateRead,
  };
}

function decodeCatalogCertification(value: unknown): CatalogCertification {
  if (
    !isRecord(value)
    || typeof value.type !== "string"
    || value.basis !== "stated_by_vendor"
    || (value.access !== null && !isOneOf(VALID_CERTIFICATION_ACCESS, value.access))
    || !isNullableString(value.scope)
    || !isNullableString(value.periodOrExpiry)
    || typeof value.sourceUrl !== "string"
    || typeof value.dateRead !== "string"
  ) {
    throw new ApiError(500);
  }
  return {
    type: value.type,
    basis: value.basis,
    access: value.access,
    scope: value.scope,
    periodOrExpiry: value.periodOrExpiry,
    sourceUrl: value.sourceUrl,
    dateRead: value.dateRead,
  };
}

function decodeCatalogHosting(value: unknown): components["schemas"]["CatalogHosting"] {
  if (
    !isRecord(value)
    || !isNullableString(value.dateRead)
    || !isNullableBoolean(value.euDataResidencyOffered)
    || !isNullableString(value.regions)
    || !isNullableString(value.sourceUrl)
  ) {
    throw new ApiError(500);
  }
  return {
    dateRead: value.dateRead,
    euDataResidencyOffered: value.euDataResidencyOffered,
    regions: value.regions,
    sourceUrl: value.sourceUrl,
  };
}

function decodeCatalogVendor(value: unknown): CatalogVendor {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || typeof value.name !== "string"
    || typeof value.service !== "string"
    || !isOneOf(VALID_VENDOR_CATEGORIES, value.category)
    || typeof value.website !== "string"
    || typeof value.lastChecked !== "string"
    || !Array.isArray(value.legalEntities)
    || !Array.isArray(value.certifications)
    || !isStringArray(value.typicalDataAccess)
    || !isNullableString(value.parent)
    || !isNullableString(value.dpaUrl)
    || !isNullableString(value.privacyPolicyUrl)
    || !isNullableString(value.securityContact)
    || !isNullableString(value.securityPageUrl)
    || !isNullableString(value.statusPageUrl)
    || !isNullableString(value.subprocessorsUrl)
    || !isNullableString(value.trustPageUrl)
  ) {
    throw new ApiError(500);
  }
  return {
    id: value.id,
    name: value.name,
    service: value.service,
    category: value.category,
    website: value.website,
    lastChecked: value.lastChecked,
    legalEntities: value.legalEntities.map(decodeCatalogLegalEntity),
    certifications: value.certifications.map(decodeCatalogCertification),
    typicalDataAccess: value.typicalDataAccess,
    hosting: value.hosting === null ? null : decodeCatalogHosting(value.hosting),
    parent: value.parent,
    dpaUrl: value.dpaUrl,
    privacyPolicyUrl: value.privacyPolicyUrl,
    securityContact: value.securityContact,
    securityPageUrl: value.securityPageUrl,
    statusPageUrl: value.statusPageUrl,
    subprocessorsUrl: value.subprocessorsUrl,
    trustPageUrl: value.trustPageUrl,
  };
}

function decodeVendorPage(value: unknown): VendorPage {
  if (
    !isRecord(value)
    || !Array.isArray(value.vendors)
    || !isNullableString(value.nextBefore)
    || !isNonNegativeSafeInteger(value.total)
    || (value.owners !== undefined && !Array.isArray(value.owners))
    || (value.hasMore !== undefined && typeof value.hasMore !== "boolean")
  ) {
    throw new ApiError(500);
  }
  return {
    access: decodeAccess(value.access),
    tiering: decodeTiering(value.tiering),
    vendors: value.vendors.map(decodeVendor),
    total: value.total,
    nextBefore: value.nextBefore,
    hasMore: typeof value.hasMore === "boolean" ? value.hasMore : value.nextBefore !== null,
    ...(value.owners !== undefined ? { owners: value.owners.map(decodePersonRef) } : {}),
  };
}

function decodeVendorCatalog(value: unknown): VendorCatalog {
  // An answer without its list of vendors is a failed read, which the picker offers to read again.
  if (!isRecord(value) || !Array.isArray(value.vendors)) {
    throw new Error("The vendor catalog has no list of vendors.");
  }
  if (!isPositiveSafeInteger(value.formatVersion) || typeof value.note !== "string") {
    throw new ApiError(500);
  }
  return {
    access: decodeAccess(value.access),
    formatVersion: value.formatVersion,
    note: value.note,
    vendors: value.vendors.map(decodeCatalogVendor),
  };
}

function decodeVendorDetail(value: unknown): VendorDetail {
  if (
    !isRecord(value)
    || !Array.isArray(value.reviews)
    || !Array.isArray(value.revisions)
    || !isNullableString(value.revisionsNextBefore)
  ) {
    throw new ApiError(500);
  }
  return {
    access: decodeAccess(value.access),
    tiering: decodeTiering(value.tiering),
    vendor: decodeVendor(value.vendor),
    reviews: value.reviews.map(decodeVendorReview),
    revisions: value.revisions.map(decodeVendor),
    revisionsNextBefore: value.revisionsNextBefore,
  };
}

function decodeVendorRevisionPage(value: unknown): VendorRevisionPage {
  if (!isRecord(value) || !Array.isArray(value.revisions) || !isNullableString(value.nextBefore)) {
    throw new ApiError(500);
  }
  return {
    access: decodeAccess(value.access),
    revisions: value.revisions.map(decodeVendor),
    nextBefore: value.nextBefore,
  };
}

function decodeVendorResponse(value: unknown): components["schemas"]["VendorResponse"] {
  if (!isRecord(value)) throw new ApiError(500);
  return {
    access: decodeAccess(value.access),
    vendor: decodeVendor(value.vendor),
  };
}

export interface VendorQuery {
  view: VendorView;
  search: string;
  status?: readonly VendorStatus[];
  tier?: readonly (VendorTier | "none")[];
  owner?: readonly string[];
  catalogVendorId?: string;
  sort?: VendorSort;
}

/** The register's filters and order, as its address and the CSV download name them. */
export function vendorListParams(query: VendorQuery): URLSearchParams {
  const params = new URLSearchParams();
  if (query.view !== "all") params.set("view", query.view);
  if (query.search.trim()) params.set("search", query.search.trim());
  if (query.status && query.status.length > 0) params.set("status", query.status.join(","));
  if (query.tier && query.tier.length > 0) params.set("tier", query.tier.join(","));
  if (query.owner && query.owner.length > 0) params.set("owner", query.owner.join(","));
  if (query.catalogVendorId?.trim()) params.set("catalogVendorId", query.catalogVendorId.trim().toLowerCase());
  if (query.sort && query.sort !== "newest") params.set("sort", query.sort);
  return params;
}

/** One page of vendors: the cursor pages the default newest order, `page` (from 1) every other order. */
export async function listVendors(query: VendorQuery, before: string | null, signal: AbortSignal, page = 1): Promise<VendorPage> {
  const params = vendorListParams(query);
  if (before) params.set("before", before);
  else if (page > 1) params.set("page", String(page));
  const suffix = params.size > 0 ? `?${params}` : "";
  return decodeVendorPage(await readJson(await fetch(`/api/vendors${suffix}`, { cache: "no-store", signal: withRequestTimeout(signal) })));
}

/** The starter catalog of common vendors that ships with the server: one response, never paged. */
export async function readVendorCatalog(signal: AbortSignal): Promise<VendorCatalog> {
  return decodeVendorCatalog(await readJson(await fetch("/api/vendors/catalog", { cache: "no-store", signal: withRequestTimeout(signal) })));
}

const VALID_SUGGESTION_REASONS = everyValue<components["schemas"]["VendorSuggestionReason"]>({
  connected: true, sign_in_app: true, sends_mail: true,
});
const VALID_APP_LIST_STATES = everyValue<components["schemas"]["VendorAppListState"]>({
  read: true, not_granted: true, failed: true, not_read_yet: true,
});

function isProvider(value: unknown): value is VendorAppList["provider"] {
  return typeof value === "string" && Object.hasOwn(providerDisplay, value);
}

function decodeSuggestion(value: unknown): VendorSuggestion {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.key)
    || !isNonEmptyString(value.name)
    || !isNullableString(value.catalogVendorId)
    || !Array.isArray(value.sources)
  ) {
    throw new ApiError(500);
  }
  return {
    key: value.key,
    name: value.name,
    catalogVendorId: value.catalogVendorId,
    sources: value.sources.map((source: unknown) => {
      if (!isRecord(source) || !isOneOf(VALID_SUGGESTION_REASONS, source.reason) || !isProvider(source.provider)
        || !isNullableString(source.domain)) throw new ApiError(500);
      return { reason: source.reason, provider: source.provider, domain: source.domain };
    }),
  };
}

function decodeVendorSuggestions(value: unknown): VendorSuggestions {
  if (!isRecord(value) || !Array.isArray(value.suggestions) || !Array.isArray(value.dismissed) || !Array.isArray(value.appLists)
    || !Array.isArray(value.unreadDomains) || !value.unreadDomains.every(isNonEmptyString)) {
    throw new ApiError(500);
  }
  return {
    access: decodeAccess(value.access),
    suggestions: value.suggestions.map(decodeSuggestion),
    dismissed: value.dismissed.map(decodeSuggestion),
    appLists: value.appLists.map((list: unknown) => {
      if (!isRecord(list) || !isProvider(list.provider) || !isOneOf(VALID_APP_LIST_STATES, list.state)) throw new ApiError(500);
      return { provider: list.provider, state: list.state };
    }),
    unreadDomains: value.unreadDomains,
  };
}

export async function readVendorSuggestions(signal: AbortSignal): Promise<VendorSuggestions> {
  return decodeVendorSuggestions(await readJson(await fetch("/api/vendors/suggestions", { cache: "no-store", signal: withRequestTimeout(signal) })));
}

export async function loadVendor(id: string, signal: AbortSignal): Promise<VendorDetail> {
  return decodeVendorDetail(await readJson(await fetch(`/api/vendors/${encodeURIComponent(id)}`, { cache: "no-store", signal: withRequestTimeout(signal) })));
}

/** One page of older revisions; `before` is the vendor's `revisionsNextBefore` or the previous page's `nextBefore`. */
export async function listRevisions(id: string, before: string, signal: AbortSignal): Promise<VendorRevisionPage> {
  const params = new URLSearchParams({ before });
  return decodeVendorRevisionPage(
    await readJson(await fetch(`/api/vendors/${encodeURIComponent(id)}/revisions?${params}`, { cache: "no-store", signal: withRequestTimeout(signal) })),
  );
}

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
    || (value.findingTitle !== undefined && typeof value.findingTitle !== "string")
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
    ...(typeof value.findingTitle === "string" ? { findingTitle: value.findingTitle } : {}),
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
    access: decodeAccess(value.access),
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
  const payload = await readJson(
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
    || (value.title !== undefined && !isNonEmptyString(value.title))
    || (value.fileName !== undefined && !isNonEmptyString(value.fileName))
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
    || (value.canOpen !== undefined && typeof value.canOpen !== "boolean")
  ) {
    throw new ApiError(500);
  }
  return {
    id: value.id,
    displayName: value.displayName,
    ...(value.active !== undefined ? { active: value.active } : {}),
    ...(value.canOpen !== undefined ? { canOpen: value.canOpen } : {}),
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
    access: decodeAccess(value.access),
    vendorId: value.vendorId,
    draft,
  };
}

/** Reads the server-saved in-progress questionnaire draft for one vendor. */
export async function loadVendorQuestionnaireDraft(
  vendorId: string,
  signal: AbortSignal,
): Promise<VendorQuestionnaireDraftResponse> {
  const payload = await readJson(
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
  const payload = await readJson(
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
      signal: withRequestTimeout(signal),
    }),
  );
  return decodeVendorQuestionnaireDraftResponse(payload);
}

/** Clears the server-side in-progress questionnaire draft for one vendor. */
export async function clearVendorQuestionnaireDraft(
  vendorId: string,
  signal?: AbortSignal,
): Promise<VendorQuestionnaireDraftResponse> {
  const payload = await readJson(
    await fetch(`/api/vendors/${encodeURIComponent(vendorId)}/review-questions/draft`, {
      method: "DELETE",
      cache: "no-store",
      signal: withRequestTimeout(signal),
    }),
  );
  return decodeVendorQuestionnaireDraftResponse(payload);
}

/** The write actions on one vendor, each a new revision. */
export type VendorAction = "revisions" | "tier" | "approval" | "use" | "offboarding" | "reviews" | "owner" | "reopen";

async function post(path: string, body: Record<string, unknown>, signal: AbortSignal): Promise<unknown> {
  return readJson(await fetch(path, {
    method: "POST",
    cache: "no-store",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal: withRequestTimeout(signal),
  }));
}

/** Dismisses a suggestion or restores a dismissed one, and answers every suggestion as it now stands. */
export async function decideVendorSuggestion(
  access: WorkspaceAccess,
  key: string,
  action: "dismiss" | "restore",
  signal: AbortSignal,
): Promise<VendorSuggestions> {
  return decodeVendorSuggestions(await post(`/api/vendors/suggestions/${action}`, {
    workspaceId: access.workspaceId, memberId: access.memberId, key,
  }, signal));
}

export async function createVendor(
  access: WorkspaceAccess,
  requestId: string,
  fields: VendorFields & { catalogVendorId?: string | null; suggestionKey?: string; onlyIfNew?: boolean },
  signal: AbortSignal,
): Promise<components["schemas"]["VendorResponse"]> {
  return decodeVendorResponse(await post("/api/vendors", {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...fields,
  }, signal));
}

export async function changeVendor(
  access: WorkspaceAccess,
  vendor: Vendor,
  action: VendorAction,
  requestId: string,
  body: Record<string, unknown>,
  signal: AbortSignal,
): Promise<{ vendor: Vendor }> {
  const payload = await post(`/api/vendors/${encodeURIComponent(vendor.id)}/${action}`, {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, expectedRevision: vendor.revision, ...body,
  }, signal);
  if (!isRecord(payload)) throw new ApiError(500);
  return { vendor: decodeVendor(payload.vendor) };
}

export type VendorRiskInput = {
  inherentScores: VendorRiskScores | null;
  residualScores: VendorRiskScores | null;
  treatment: VendorRiskTreatment | null;
};

/** Records the vendor's inherent and residual scores and its treatment in a new revision that keeps every other field. */
export async function assessVendorRisk(
  access: WorkspaceAccess, vendor: Vendor, requestId: string, risk: VendorRiskInput, signal: AbortSignal,
): Promise<{ vendor: Vendor }> {
  const fields: VendorFields = {
    name: vendor.name,
    service: vendor.service,
    ownerMemberId: vendor.ownerMemberId,
    dataShared: vendor.dataShared,
    processingRole: vendor.processingRole,
    country: vendor.country,
    contractReference: vendor.contractReference,
    contractSignedOn: vendor.contractSignedOn,
    dpaReference: vendor.dpaReference,
    dpaSignedOn: vendor.dpaSignedOn,
    legalEntity: vendor.legalEntity,
    website: vendor.website,
    trustPageUrl: vendor.trustPageUrl,
    securityPageUrl: vendor.securityPageUrl,
    dpaUrl: vendor.dpaUrl,
    subprocessorsUrl: vendor.subprocessorsUrl,
    risk,
  };
  return changeVendor(access, vendor, "revisions", requestId, { ...fields, dpaExemptionReason: vendor.dpaExemptionReason }, signal);
}

/** Moves up to one page of vendors to one owner, each in a new revision; ended vendors and ones already theirs are skipped. */
export function reassignVendorOwners(
  access: WorkspaceAccess,
  ids: readonly string[],
  ownerMemberId: string,
  requestId: string,
  signal: AbortSignal,
): Promise<OwnerBatchOutcome<"unchanged" | "ended">> {
  return postOwnerBatch({
    path: "/api/vendors/reassign-owner",
    idsField: "vendorIds",
    reasons: ["unchanged", "ended"],
    access,
    ids,
    ownerMemberId,
    requestId,
    signal,
  });
}

/** Refusal reasons the review drawer shows on the field they belong to instead of in the banner. */
export const reviewFieldReasons: readonly string[] = ["review_date_in_future", "review_evidence_required"];

/** Words for the server's refusal reasons that a person can act on. */
export const reasonMessages: Record<string, string> = {
  get dpa_reference_required() { return translate("dpa_reference_required"); },
  get revision_changed() { return translate("revision_changed"); },
  get vendor_ended() { return translate("vendor_ended"); },
  get vendor_not_ended() { return translate("vendor_not_ended"); },
  get vendor_not_proposed() { return translate("vendor_not_proposed"); },
  get approval_required() { return translate("approval_required"); },
  get tier_required() { return translate("tier_required"); },
  get vendor_details_required() { return translate("vendor_details_required"); },
  get role_not_allowed() { return translate("role_not_allowed"); },
  get review_date_in_future() { return translate("review_date_in_future"); },
  get review_evidence_required() { return translate("review_evidence_required"); },
};

type TransferPage = components["schemas"]["TransferAssessments"];
export type Transfer = TransferPage["records"][number];
export type TransferInput = Omit<components["schemas"]["RecordTransferAssessment"],
  "workspaceId" | "memberId" | "requestId" | "expectedRevision">;

function transferPath(id: string) {
  return `/api/vendors/${encodeURIComponent(id)}/transfer-assessments`;
}

export async function loadTransfers(id: string, before: string | undefined, signal: AbortSignal): Promise<TransferPage> {
  const url = transferPath(id) + (before ? `?before=${encodeURIComponent(before)}` : "");
  const page = await readJson(await fetch(url, { cache: "no-store", signal: withRequestTimeout(signal) }));
  if (!isRecord(page) || !Array.isArray(page.records) || !isStringArray(page.destinations)
    || !page.destinations.every(code => /^[A-Z]{2}$/.test(code))
    || !isNullableString(page.nextBefore ?? null)) throw new ApiError(500);
  const records = page.records.map((item: unknown): Transfer => {
    if (!isRecord(item) || !isNonEmptyString(item.id) || !isPositiveSafeInteger(item.vendorRevision)
      || typeof item.destination !== "string" || !/^[A-Z]{2}$/.test(item.destination)
      || !isNonEmptyString(item.description) || !isNonEmptyString(item.mechanism)
      || !isNonEmptyString(item.risks) || !isNonEmptyString(item.safeguards)
      || !isNonEmptyString(item.residualRisk) || !isTimestamp(item.recordedAt)
      || (item.decision !== "proceed" && item.decision !== "suspend")) throw new ApiError(500);
    return {
      id: item.id, destination: item.destination, description: item.description, mechanism: item.mechanism,
      risks: item.risks, safeguards: item.safeguards, residualRisk: item.residualRisk, decision: item.decision,
      vendorRevision: item.vendorRevision, recordedAt: item.recordedAt, recordedBy: decodePersonRef(item.recordedBy),
    };
  });
  return { records, destinations: page.destinations, nextBefore: typeof page.nextBefore === "string" ? page.nextBefore : null };
}

export async function recordTransfer(
  access: WorkspaceAccess, vendor: Vendor, requestId: string, input: TransferInput, signal: AbortSignal,
) {
  const id = await post(transferPath(vendor.id), {
    ...input, requestId, workspaceId: access.workspaceId, memberId: access.memberId, expectedRevision: vendor.revision,
  }, signal);
  if (!isNonEmptyString(id)) throw new ApiError(500);
}
