import { translate as commonText } from "../i18n/common";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { formatNumber, i18n } from "../i18n";
import type { WorkspaceAccess } from "../api";
import { ASSET_KINDS, type AssetKind } from "../assets/transport";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, isControlDate, requestControlResponse } from "../controls/transport";
import { isCheckId } from "../evidence/exceptionRoute";
import type { components, paths } from "../generated/schema";
import { peopleOf, personOf, type OptionalPeople } from "../people/personRecord";
import { decodeScopeEntrySummary, isProgramRecordId } from "../program-scope/transport";
import { ApiError } from "../shared/apiError";
import {
  isHandoverNote,
  isNonNegativeSafeInteger,
  isOneOf,
  isPositiveSafeInteger,
  isRecord, isRecordActorId,
  isTimestamp,
  isTrimmedText,
  trimProgramText,
} from "../shared/decoders";
import { LINKED_ITEMS_MAX, REGISTER_PAGE_SIZE, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { todayUtc } from "../shared/reviewDates";
import { hasFieldProblems, type FieldProblems } from "../ui/feedback";
import type { PersonRecord } from "../ui/Person";
import {
  decodeRiskAcceptance, decodeRiskOwnerAcceptance, riskApproverRefusals, RiskAcceptanceShapeError,
  type RiskAcceptance, type RiskAcceptanceReason, type RiskOwnerAcceptance,
} from "./acceptance";

type Endpoint = paths["/api/program/risks"];
type Revisions = paths["/api/program/risks/{id}/revisions"];
type OwnerAcceptanceEndpoint = paths["/api/program/risks/{id}/owner-acceptance"];
type ProposeAcceptanceEndpoint = paths["/api/program/risks/{id}/acceptances"];
type WithdrawAcceptanceEndpoint = paths["/api/program/risks/{id}/acceptances/{acceptance_id}/withdraw"];
type TreatmentItemsEndpoint = paths["/api/program/risks/{id}/treatment-items"];
type TreatmentItemUpdateEndpoint = paths["/api/program/risks/{id}/treatment-items/{item_id}"];
type TreatmentItemCompleteEndpoint = paths["/api/program/risks/{id}/treatment-items/{item_id}/complete"];
type TreatmentItemCancelEndpoint = paths["/api/program/risks/{id}/treatment-items/{item_id}/cancel"];
type RecordRiskReviewRequest = components["schemas"]["RecordProgramRiskReview"];
type CloseRiskEndpoint = paths["/api/program/risks/{id}/close"];
type ReopenRiskEndpoint = paths["/api/program/risks/{id}/reopen"];
type BulkReassignRiskOwnerEndpoint = paths["/api/program/risks/reassign-owner"];
type Create = Endpoint["post"]["requestBody"]["content"]["application/json"];
type Revise = Revisions["post"]["requestBody"]["content"]["application/json"];
type CloseRiskRequest = CloseRiskEndpoint["post"]["requestBody"]["content"]["application/json"];
type ReopenRiskRequest = ReopenRiskEndpoint["post"]["requestBody"]["content"]["application/json"];
type CompleteTreatmentItemRequest = TreatmentItemCompleteEndpoint["post"]["requestBody"]["content"]["application/json"];
type CancelTreatmentItemRequest = TreatmentItemCancelEndpoint["post"]["requestBody"]["content"]["application/json"];
type BulkReassignRiskOwner = BulkReassignRiskOwnerEndpoint["post"]["requestBody"]["content"]["application/json"];
export type ReassignedRisk = components["schemas"]["ReassignedRisk"];
export type SkippedRiskOwner = components["schemas"]["SkippedRiskOwner"];
export type BulkRiskOwnerOutcome = components["schemas"]["BulkRiskOwnerOutcome"];
export type BulkRiskOwnerResult = { status: 200 | 201 } & BulkRiskOwnerOutcome;
type OwnerAcceptanceRequest = OwnerAcceptanceEndpoint["post"]["requestBody"]["content"]["application/json"];
type ProposeAcceptanceRequest = ProposeAcceptanceEndpoint["post"]["requestBody"]["content"]["application/json"];
type WithdrawAcceptanceRequest = WithdrawAcceptanceEndpoint["post"]["requestBody"]["content"]["application/json"];
type CreateTreatmentItemRequest = TreatmentItemsEndpoint["post"]["requestBody"]["content"]["application/json"];
type UpdateTreatmentItemRequest = TreatmentItemUpdateEndpoint["put"]["requestBody"]["content"]["application/json"];
type ListedRisk = Endpoint["get"]["responses"][200]["content"]["application/json"]["risks"][number];
export type TreatmentItemCounts = components["schemas"]["TreatmentItemCounts"];
export type RiskTreatmentItemStatus = components["schemas"]["RiskTreatmentItemStatus"];
type RiskListQueryParams = NonNullable<Endpoint["get"]["parameters"]["query"]>;
export type RiskTreatmentFilter = NonNullable<RiskListQueryParams["treatment"]>;
export type RiskStatusFilter = NonNullable<RiskListQueryParams["status"]>;
export type RiskRatingFilter = NonNullable<RiskListQueryParams["rating"]>;
export type RiskSort = NonNullable<RiskListQueryParams["sort"]>;
export type RiskClosure = OptionalPeople<components["schemas"]["RiskClosure"], "closedBy">;
/** When the risk is reviewed next and who reviewed it last. */
export type RiskReviewSchedule = Omit<components["schemas"]["RiskReviewSchedule"], "lastReview"> & {
  lastReview: OptionalPeople<components["schemas"]["LastRiskReview"], "reviewedBy"> | null;
};
export type RiskReviewKind = components["schemas"]["RiskReviewKind"];
export type RiskReviewRecord = OptionalPeople<components["schemas"]["RiskReviewRecord"], "recordedBy">;
export type RiskRevisionHandover = components["schemas"]["RiskRevisionHandover"];
export type RiskAssetLinkEvent = components["schemas"]["RiskAssetLinkEvent"] & { kind: AssetKind };
export type RiskLifecycleEventKind = components["schemas"]["RiskLifecycleEventKind"];
export type RiskLifecycleEvent = OptionalPeople<components["schemas"]["RiskLifecycleEvent"], "recordedBy">;
export type RiskTreatmentItem = OptionalPeople<
  Omit<components["schemas"]["RiskTreatmentItem"], "cancelledAt" | "cancelledByMemberId" | "cancelledBy">,
  "owner" | "createdBy" | "updatedBy"
> & {
  cancelledAt?: string | null;
  cancelledByMemberId?: string | null;
  cancelledBy?: PersonRecord | null;
};
export type RiskTreatmentItemPage = {
  items: RiskTreatmentItem[];
  nextAfter: string | null;
};
export type RiskListFilters = {
  q?: string;
  owner?: string;
  treatment?: RiskTreatmentFilter;
  status?: RiskStatusFilter;
  rating?: RiskRatingFilter;
  sort?: RiskSort;
};
/** How many risks the Open and Closed lists hold under the search and filters; absent from older servers. */
export type RiskListCounts = { open: number; closed: number };
export type RiskListPage = {
  items: Risk[];
  nextBefore: string | null;
  hasMore: boolean;
  owners: PersonRecord[];
  counts?: RiskListCounts;
};
export type RiskTreatmentItemInput = {
  title: string;
  description: string | null;
  ownerMemberId: string;
  dueOn: string;
  status: RiskTreatmentItemStatus;
  controlId: string | null;
};
export const riskExceptionStates = ["pending", "approved", "rejected", "withdrawn", "expired", "lapsed", "undecidable"] as const;
export type RiskExceptionState = (typeof riskExceptionStates)[number];
/** A check exception that names the risk. */
export type RiskException = {
  id: string; checkId: string; checkTitle: string; state: RiskExceptionState; expiresAt: string;
  /** Approved without an independent approver; false while it is undecided. */
  singleOperator: boolean;
};
export type Risk = OptionalPeople<
  Omit<ListedRisk, "exceptions" | "acceptance" | "ownerAcceptance" | "closure" | "review">,
  "owner" | "createdBy" | "revisedBy"
> & {
  exceptions: RiskException[];
  /** The newest acceptance at or before this revision; null when none was proposed. */
  acceptance: RiskAcceptance | null;
  /** The risk owner's acceptance of the residual risk for this revision; null until accepted. */
  ownerAcceptance: RiskOwnerAcceptance | null;
  /** Set while the risk is closed; null when active. */
  closure?: RiskClosure | null;
  /** Its review dates; absent from a server that does not keep them. */
  review?: RiskReviewSchedule;
};
/** A proposal to accept the risk's current revision, as the proposal form collects it. */
export type AcceptanceProposal = {
  reasonCode: RiskAcceptanceReason;
  reason: string;
  reviewOn: string;
  includeOwnerSignOff?: true;
};
/** An approver's decision on a pending acceptance; only the proposer or the risk owner marks an approval as their own. */
export type AcceptanceDecision = { decision: "approved" | "rejected"; reason: string; singleOperator?: true };
export type Scenario = components["schemas"]["RiskScenario"];
export const MAX_SCENARIOS = 10;

function validScenario(value: unknown): value is Scenario {
  return isRecord(value) && isTrimmedText(value.threat, TITLE_MAX)
    && isTrimmedText(value.vulnerability, TITLE_MAX) && isTrimmedText(value.asset, TITLE_MAX);
}

export type RiskDefinition = {
  scenarios: Scenario[];
  title: string;
  riskStatement: string;
  ownerMemberId: string;
  scopeEntryIds: string[];
  likelihood: RiskScore | null;
  impact: RiskScore | null;
  residualLikelihood: RiskScore | null;
  residualImpact: RiskScore | null;
  treatment: Risk["treatment"];
  annexACodes: string[];
  /** The UTC day of the next review, or null for none planned. */
  nextReviewOn: string | null;
};
export type RiskScopeSelection = Risk["scopeEntries"][number] & { description?: string };
type RiskWriteResult = { status: 200 | 201; risk: Risk };
export type RiskLevel = NonNullable<Risk["likelihood"]>;
type TreatmentStrategy = NonNullable<Risk["treatment"]>["strategy"];
type RiskDraft = Omit<
  RiskDefinition,
  "likelihood" | "impact" | "residualLikelihood" | "residualImpact" | "treatment" | "annexACodes" | "nextReviewOn"
> & {
  likelihood: string | null;
  impact: string | null;
  residualLikelihood?: string | null;
  residualImpact?: string | null;
  strategy: string | null;
  rationale: string;
  annexACodes?: readonly string[];
  nextReviewOn?: string | null;
};

const risksPath = "/api/program/risks";
export const riskLevels: Record<RiskLevel, string> = {
  get low() { return translate("risks.low"); },
  get medium() { return translate("risks.medium"); },
  get high() { return translate("risks.high"); },
};
/** The five-point likelihood and impact scale. */
export const RISK_SCORES = [1, 2, 3, 4, 5] as const;
export type RiskScore = (typeof RISK_SCORES)[number];
export const likelihoodScores: Record<RiskScore, string> = {
  get 1() { return translate("risks.rare"); },
  get 2() { return translate("risks.unlikely"); },
  get 3() { return translate("risks.possible"); },
  get 4() { return translate("risks.likely"); },
  get 5() { return translate("risks.almostCertain"); },
};
export const impactScores: Record<RiskScore, string> = {
  get 1() { return translate("risks.negligible"); },
  get 2() { return translate("risks.minor"); },
  get 3() { return translate("risks.moderate"); },
  get 4() { return translate("risks.major"); },
  get 5() { return translate("risks.severe"); },
};
/** The score a rating made before scores existed stands for. */
const levelScores: Record<RiskLevel, RiskScore> = { low: 1, medium: 3, high: 5 };

/** The band of a score: 1-2 low, 3 medium, 4-5 high. */
export function scoreLevel(score: RiskScore): RiskLevel {
  return score <= 2 ? "low" : score === 3 ? "medium" : "high";
}

export function isRiskScore(value: unknown): value is RiskScore {
  return typeof value === "number" && (RISK_SCORES as readonly number[]).includes(value);
}

type ScoredRisk = Pick<Risk, "likelihood" | "impact" | "residualLikelihood" | "residualImpact"
  | "likelihoodScore" | "impactScore" | "residualLikelihoodScore" | "residualImpactScore">;
export type RiskScores = Record<"likelihood" | "impact" | "residualLikelihood" | "residualImpact", RiskScore | null>;

function scoreOf(score: number | null | undefined, level: RiskLevel | null | undefined): RiskScore | null {
  if (isRiskScore(score)) return score;
  return level ? levelScores[level] : null;
}

/** A risk's four scores; a server from before scores existed reads as the score its band stands for. */
export function riskScoresOf(risk: Partial<ScoredRisk>): RiskScores {
  return {
    likelihood: scoreOf(risk.likelihoodScore, risk.likelihood),
    impact: scoreOf(risk.impactScore, risk.impact),
    residualLikelihood: scoreOf(risk.residualLikelihoodScore, risk.residualLikelihood),
    residualImpact: scoreOf(risk.residualImpactScore, risk.residualImpact),
  };
}
export const treatmentStrategies: Record<TreatmentStrategy, string> = {
  get mitigate() { return translate("risks.mitigate"); },
  get accept() { return translate("risks.accept"); },
  get avoid() { return translate("risks.avoid"); },
  get transfer() { return translate("risks.transfer"); },
};
export const treatmentItemStatuses: Record<RiskTreatmentItemStatus, string> = {
  get open() { return commonText("lifecycle.treatment_item.open"); },
  get in_progress() { return translate("risks.inProgress"); },
  get completed() { return translate("risks.completed"); },
};

const ANNEX_A_DOMAINS: readonly { prefix: string; count: number }[] = [
  { prefix: "A.5", count: 37 },
  { prefix: "A.6", count: 8 },
  { prefix: "A.7", count: 14 },
  { prefix: "A.8", count: 34 },
];
/** Canonical ISO/IEC 27001:2022 Annex A leaf control identifiers (`A.5.1`–`A.8.34`, 93 total). */
export const ANNEX_A_CODES: readonly string[] = ANNEX_A_DOMAINS.flatMap(({ prefix, count }) =>
  Array.from({ length: count }, (_, index) => `${prefix}.${index + 1}`),
);
const ANNEX_A_CODE_SET: ReadonlySet<string> = new Set(ANNEX_A_CODES);

export function isAnnexACode(value: unknown): value is string {
  return isOneOf(ANNEX_A_CODE_SET, value);
}

function compareAscii(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function riskLevel(value: unknown): value is RiskLevel | null {
  return value === null || (typeof value === "string" && Object.hasOwn(riskLevels, value));
}

/** A form value: an empty choice, or one of the five scores as text. */
function draftScore(value: string | null): RiskScore | null | undefined {
  if (value === null) return null;
  const score = Number(value);
  return isRiskScore(score) && String(score) === value ? score : undefined;
}

/** A score field the server sends: absent on an older server, else null or a score in the given band. */
function decodedScore(value: unknown, level: RiskLevel | null): boolean {
  return value === undefined || (value === null ? level === null : isRiskScore(value) && scoreLevel(value) === level);
}

function treatmentStrategy(value: unknown): value is TreatmentStrategy {
  return typeof value === "string" && Object.hasOwn(treatmentStrategies, value);
}

function treatmentItemStatus(value: unknown): value is RiskTreatmentItemStatus {
  return typeof value === "string" && Object.hasOwn(treatmentItemStatuses, value);
}

function riskExceptionState(value: unknown): value is RiskExceptionState {
  return typeof value === "string" && (riskExceptionStates as readonly string[]).includes(value);
}

/** The risk form's fields that a check can name. */
export type RiskField =
  | "title"
  | "scenarios"
  | "riskStatement"
  | "owner"
  | "scope"
  | "likelihood"
  | "impact"
  | "residualLikelihood"
  | "residualImpact"
  | "rationale"
  | "annexACodes"
  | "nextReviewOn";

/** Whether the server takes this day as a next review: any day after today in UTC. */
export function isFutureReviewDate(value: unknown): value is string {
  return isControlDate(value) && value > todayUtc();
}

export function normalizeRisk(draft: RiskDraft): { value: RiskDefinition } | { errors: FieldProblems<RiskField> } {
  const { ownerMemberId, strategy } = draft;
  const likelihood = draftScore(draft.likelihood);
  const impact = draftScore(draft.impact);
  const residualLikelihood = draftScore(draft.residualLikelihood ?? null);
  const residualImpact = draftScore(draft.residualImpact ?? null);
  const title = trimProgramText(draft.title);
  const riskStatement = trimProgramText(draft.riskStatement);
  const rationale = trimProgramText(draft.rationale);
  const errors: FieldProblems<RiskField> = {};
  if (!isTrimmedText(title, TITLE_MAX)) {
    errors.title = translate("risks.invalidTitle", { limit: formatInlineCount(TITLE_MAX) });
  }
  if (!isTrimmedText(riskStatement, TEXT_MAX)) {
    errors.riskStatement = translate("risks.invalidStatement", { limit: formatNumber(TEXT_MAX) });
  }
  if (!isValidMemberId(ownerMemberId)) {
    errors.owner = translate("risks.chooseRiskOwner");
  }
  if (draft.scopeEntryIds.length > LINKED_ITEMS_MAX || !draft.scopeEntryIds.every(isProgramRecordId)) {
    errors.scope = translate("risks.scopeLimit", { limit: formatInlineCount(LINKED_ITEMS_MAX) });
  }
  if (likelihood === undefined) {
    errors.likelihood = translate("risks.chooseLikelihood");
  }
  if (impact === undefined) {
    errors.impact = translate("risks.chooseImpact");
  }
  if (residualLikelihood === undefined) {
    errors.residualLikelihood = translate("risks.chooseResidualLikelihood");
  }
  if (residualImpact === undefined) {
    errors.residualImpact = translate("risks.chooseResidualImpact");
  }
  const scenarios = draft.scenarios.map(({ threat, vulnerability, asset }) => ({
    threat: trimProgramText(threat), vulnerability: trimProgramText(vulnerability), asset: trimProgramText(asset),
  }));
  if (scenarios.length > MAX_SCENARIOS || !scenarios.every(validScenario)) {
    errors.scenarios = i18n.t("riskHistory.invalid");
  }
  const rawAnnexA = draft.annexACodes ?? [];
  const trimmedAnnexA: string[] = [];
  for (const raw of rawAnnexA) {
    const code = raw.trim();
    if (!code) continue;
    if (!isAnnexACode(code)) {
      errors.annexACodes = translate("risks.unknownAnnex", { code });
      break;
    }
    trimmedAnnexA.push(code);
  }
  const annexACodes = [...new Set(trimmedAnnexA)].sort(compareAscii);
  if (!errors.annexACodes && annexACodes.length > ANNEX_A_CODES.length) {
    errors.annexACodes = translate("risks.invalidAnnex");
  }
  let treatment: Risk["treatment"] = null;
  if (strategy !== null) {
    if (!treatmentStrategy(strategy) || !isTrimmedText(rationale, TEXT_MAX)) {
      errors.rationale = translate("risks.invalidTreatment", { limit: formatNumber(TEXT_MAX) });
    } else {
      treatment = { strategy, rationale };
    }
  }
  const nextReviewOn = draft.nextReviewOn ?? null;
  if (nextReviewOn !== null && !isFutureReviewDate(nextReviewOn)) {
    errors.nextReviewOn = translate("risks.invalidReviewDate");
  }
  if (hasFieldProblems(errors) || likelihood === undefined || impact === undefined
    || residualLikelihood === undefined || residualImpact === undefined) {
    return { errors };
  }
  const scopeEntryIds = [...new Set(draft.scopeEntryIds)].sort((left, right) => Number(BigInt(left) - BigInt(right)));
  return {
    value: {
      title,
      riskStatement,
      scenarios,
      ownerMemberId,
      scopeEntryIds,
      likelihood,
      impact,
      residualLikelihood,
      residualImpact,
      treatment,
      annexACodes,
      nextReviewOn,
    },
  };
}

function record(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) throw new ControlScopeError();
  return value;
}

function decodeTreatment(value: unknown): Risk["treatment"] {
  if (value === null) return null;
  const { strategy, rationale } = record(value);
  if (!treatmentStrategy(strategy) || !isTrimmedText(rationale, TEXT_MAX)) throw new ControlScopeError();
  return { strategy, rationale };
}

function decodeRiskException(value: unknown): RiskException {
  const { id, checkId, checkTitle, state, expiresAt, singleOperator } = record(value);
  if (!isProgramRecordId(id) || !isCheckId(checkId) || typeof checkTitle !== "string" || !checkTitle.trim()
    || checkTitle.includes("\0") || !riskExceptionState(state)
    || !isTimestamp(expiresAt)
    || typeof singleOperator !== "boolean" || (singleOperator && state !== "approved" && state !== "expired")) throw new ControlScopeError();
  return { id, checkId, checkTitle, state, expiresAt, singleOperator };
}

/** A payload from before risks listed their exceptions has no field; that reads as none. */
function decodeRiskExceptions(value: unknown): RiskException[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) throw new ControlScopeError();
  return value.map(decodeRiskException);
}

/** A payload from before risks carried their acceptance has no field; that reads as none. */
function decodeAcceptance(value: unknown, revision: number): RiskAcceptance | null {
  try {
    return decodeRiskAcceptance(value, revision);
  } catch (failure) {
    if (failure instanceof RiskAcceptanceShapeError) throw new ControlScopeError();
    throw failure;
  }
}

/** A payload from before owner acceptance existed has no field; that reads as none. */
function decodeOwnerAcceptance(value: unknown, revision: number): RiskOwnerAcceptance | null {
  try {
    return decodeRiskOwnerAcceptance(value, revision);
  } catch (failure) {
    if (failure instanceof RiskAcceptanceShapeError) throw new ControlScopeError();
    throw failure;
  }
}

function decodeTreatmentItemCounts(value: unknown): TreatmentItemCounts | undefined {
  if (value === undefined) return undefined;
  const raw = record(value);
  const { total, open, inProgress, completed, overdue } = raw;
  if (
    !isNonNegativeSafeInteger(total)
    || !isNonNegativeSafeInteger(open)
    || !isNonNegativeSafeInteger(inProgress)
    || !isNonNegativeSafeInteger(completed)
    || !isNonNegativeSafeInteger(overdue)
  ) {
    throw new ControlScopeError();
  }
  return { total, open, inProgress, completed, overdue };
}

function decodeAnnexACodes(value: unknown): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > ANNEX_A_CODES.length || !value.every(isAnnexACode)) {
    throw new ControlScopeError();
  }
  return value;
}

function decodeClosure(value: unknown): RiskClosure | null {
  if (value === undefined || value === null) return null;
  const raw = record(value);
  const { closedAt, closedByMemberId, reason } = raw;
  if (!isTimestamp(closedAt) || !isRecordActorId(closedByMemberId) || !isTrimmedText(reason, TEXT_MAX)) {
    throw new ControlScopeError();
  }
  const closedBy = personOf(raw.closedBy, closedByMemberId);
  if (closedBy === undefined) throw new ControlScopeError();
  return { closedAt, closedByMemberId, reason, ...(closedBy ? { closedBy } : {}) };
}

/** A payload from before every risk had a review date has no field; that reads as absent. */
function decodeReviewSchedule(value: unknown): RiskReviewSchedule | undefined {
  if (value === undefined) return undefined;
  const { nextReviewOn, dueOn, lastReview } = record(value);
  if ((nextReviewOn !== null && !isControlDate(nextReviewOn)) || (dueOn !== null && !isControlDate(dueOn))) {
    throw new ControlScopeError();
  }
  return { nextReviewOn, dueOn, lastReview: lastReview === null ? null : decodeLastReview(lastReview) };
}

function decodeLastReview(value: unknown): NonNullable<RiskReviewSchedule["lastReview"]> {
  const raw = record(value);
  const { reviewedAt, reviewedByMemberId, note } = raw;
  if (!isTimestamp(reviewedAt) || !isRecordActorId(reviewedByMemberId) || (note !== null && !isTrimmedText(note, TEXT_MAX))) {
    throw new ControlScopeError();
  }
  const reviewedBy = personOf(raw.reviewedBy, reviewedByMemberId);
  if (reviewedBy === undefined) throw new ControlScopeError();
  return { reviewedAt, reviewedByMemberId, note, ...(reviewedBy ? { reviewedBy } : {}) };
}

function decodeAssetLink(value: unknown): RiskAssetLinkEvent {
  const raw = record(value);
  if (!isProgramRecordId(raw.id) || !isProgramRecordId(raw.assetId) || typeof raw.linked !== "boolean" || typeof raw.name !== "string"
    || !isOneOf(ASSET_KINDS, raw.kind)
    || !isTimestamp(raw.recordedAt) || !isRecord(raw.recordedBy) || typeof raw.recordedBy.id !== "string"
    || !personOf(raw.recordedBy, raw.recordedBy.id)) {
    throw new ControlScopeError();
  }
  return raw as unknown as RiskAssetLinkEvent;
}

function decodeReviewRecord(value: unknown): RiskReviewRecord {
  const raw = record(value);
  const { id, riskRevision, kind, note, nextReviewOn, recordedAt, recordedByMemberId, withRevision } = raw;
  if (!isProgramRecordId(id) || !isPositiveSafeInteger(riskRevision) || (kind !== "reviewed" && kind !== "scheduled")
    || (note !== null && !isTrimmedText(note, TEXT_MAX)) || (nextReviewOn !== null && !isControlDate(nextReviewOn))
    || !isTimestamp(recordedAt) || !isRecordActorId(recordedByMemberId) || typeof withRevision !== "boolean") {
    throw new ControlScopeError();
  }
  const recordedBy = personOf(raw.recordedBy, recordedByMemberId);
  if (recordedBy === undefined) throw new ControlScopeError();
  return {
    id, riskRevision, kind, note, nextReviewOn, recordedAt, recordedByMemberId, withRevision,
    ...(recordedBy ? { recordedBy } : {}),
  };
}

function decodeRevisionHandover(value: unknown): RiskRevisionHandover {
  const raw = record(value);
  if (!isPositiveSafeInteger(raw.revision) || !isHandoverNote(raw)) throw new ControlScopeError();
  return { revision: raw.revision, reason: raw.reason };
}

function decodeLifecycleEvent(value: unknown): RiskLifecycleEvent {
  const raw = record(value);
  const { id, riskRevision, kind, reason, recordedAt, recordedByMemberId } = raw;
  if (
    !isProgramRecordId(id)
    || typeof riskRevision !== "number"
    || !Number.isInteger(riskRevision)
    || riskRevision < 1
    || riskRevision > 2147483647
    || (kind !== "closed" && kind !== "reopened")
    || !isTrimmedText(reason, TEXT_MAX)
    || !isTimestamp(recordedAt)
    || !isRecordActorId(recordedByMemberId)
  ) {
    throw new ControlScopeError();
  }
  const recordedBy = personOf(raw.recordedBy, recordedByMemberId);
  if (recordedBy === undefined) throw new ControlScopeError();
  return {
    id,
    riskRevision,
    kind,
    reason,
    recordedAt,
    recordedByMemberId,
    ...(recordedBy ? { recordedBy } : {}),
  };
}

function decodeOwnerRef(value: unknown): PersonRecord {
  const raw = record(value);
  const { id, displayName, active } = raw;
  if (!isValidMemberId(id) || typeof displayName !== "string" || (active !== undefined && typeof active !== "boolean")) {
    throw new ControlScopeError();
  }
  return active === undefined ? { id, displayName } : { id, displayName, active };
}

function decodeTreatmentControlCount(value: unknown): number | undefined {
  if (value === undefined) return undefined;
  if (!isNonNegativeSafeInteger(value)) throw new ControlScopeError();
  return value;
}

function decodeRisk(value: unknown): Risk {
  const raw = record(value);
  const {
    id, title, riskStatement, ownerMemberId, ownerActive, scopeEntries, likelihood, impact, treatment, createdAt, createdByMemberId,
    revision, revisedAt, revisedByMemberId, exceptions,
  } = raw;
  const residualLikelihood = raw.residualLikelihood === undefined ? null : raw.residualLikelihood;
  const residualImpact = raw.residualImpact === undefined ? null : raw.residualImpact;
  const people = peopleOf(raw, { owner: "ownerMemberId", createdBy: "createdByMemberId", revisedBy: "revisedByMemberId" });
  if (!people) throw new ControlScopeError();
  if (!isProgramRecordId(id) || !isTrimmedText(title, TITLE_MAX) || !isTrimmedText(riskStatement, TEXT_MAX)
    || !isValidMemberId(ownerMemberId) || typeof ownerActive !== "boolean" || !isRecordActorId(createdByMemberId)
    || !isTimestamp(createdAt)
    || typeof revision !== "number" || !Number.isInteger(revision) || revision < 1 || revision > 2147483647
    || !isTimestamp(revisedAt) || !isRecordActorId(revisedByMemberId)
    || (revision === 1 && (revisedAt !== createdAt || revisedByMemberId !== createdByMemberId))
    || !riskLevel(likelihood) || !riskLevel(impact)
    || !riskLevel(residualLikelihood) || !riskLevel(residualImpact)
    || !decodedScore(raw.likelihoodScore, likelihood) || !decodedScore(raw.impactScore, impact)
    || !decodedScore(raw.residualLikelihoodScore, residualLikelihood)
    || !decodedScore(raw.residualImpactScore, residualImpact)
    || !Array.isArray(scopeEntries) || scopeEntries.length > LINKED_ITEMS_MAX
    || (raw.draft !== undefined && typeof raw.draft !== "boolean")
    || (raw.suggested !== undefined && typeof raw.suggested !== "boolean")) {
    throw new ControlScopeError();
  }
  const scenarios: unknown = raw.scenarios === undefined ? [] : raw.scenarios;
  if (!Array.isArray(scenarios) || scenarios.length > MAX_SCENARIOS || !scenarios.every(validScenario)) {
    throw new ControlScopeError();
  }
  const annexACodes = decodeAnnexACodes(raw.annexACodes);
  const treatmentItemCounts = decodeTreatmentItemCounts(raw.treatmentItemCounts);
  const treatmentControlCount = decodeTreatmentControlCount(raw.treatmentControlCount);
  const closure = decodeClosure(raw.closure);
  const review = decodeReviewSchedule(raw.review);
  const entries = scopeEntries.map(decodeScopeEntrySummary);
  let last = 0n;
  for (const entry of entries) {
    const entryId = BigInt(entry.id);
    if (entryId <= last) throw new ControlScopeError();
    last = entryId;
  }
  return {
    ...people,
    id, title, riskStatement, ownerMemberId, ownerActive, scopeEntries: entries, scenarios,
    likelihood, impact, residualLikelihood, residualImpact, annexACodes,
    ...(isRiskScore(raw.likelihoodScore) ? { likelihoodScore: raw.likelihoodScore } : {}),
    ...(isRiskScore(raw.impactScore) ? { impactScore: raw.impactScore } : {}),
    ...(isRiskScore(raw.residualLikelihoodScore) ? { residualLikelihoodScore: raw.residualLikelihoodScore } : {}),
    ...(isRiskScore(raw.residualImpactScore) ? { residualImpactScore: raw.residualImpactScore } : {}),
    ...(treatmentItemCounts ? { treatmentItemCounts } : {}),
    ...(treatmentControlCount !== undefined ? { treatmentControlCount } : {}),
    closure,
    treatment: decodeTreatment(treatment), createdAt, createdByMemberId,
    revision, revisedAt, revisedByMemberId, exceptions: decodeRiskExceptions(exceptions),
    ...(raw.draft === true ? { draft: true } : {}),
    ...(raw.suggested === true ? { suggested: true } : {}),
    ...(review ? { review } : {}),
    acceptance: decodeAcceptance(raw.acceptance, revision),
    ownerAcceptance: decodeOwnerAcceptance(raw.ownerAcceptance, revision),
  };
}

/** The list's filters and order, as its address and the CSV download name them. */
export function riskListParams(filters: RiskListFilters): URLSearchParams {
  const params = new URLSearchParams();
  const trimmed = filters.q?.trim() ?? "";
  if (trimmed) params.set("q", trimmed);
  if (filters.owner) params.set("owner", filters.owner);
  if (filters.treatment) params.set("treatment", filters.treatment);
  if (filters.status) params.set("status", filters.status);
  if (filters.rating) params.set("rating", filters.rating);
  if (filters.sort && filters.sort !== "newest") params.set("sort", filters.sort);
  return params;
}

export async function listRisks(
  access: WorkspaceAccess,
  pageParam: string | number | null,
  signal: AbortSignal,
  filtersOrQuery: RiskListFilters | string = {},
  pageSize: number = REGISTER_PAGE_SIZE,
): Promise<RiskListPage> {
  const filters: RiskListFilters = typeof filtersOrQuery === "string"
    ? { q: filtersOrQuery }
    : filtersOrQuery;
  const params = riskListParams(filters);
  const sort = params.get("sort");
  if (typeof pageParam === "string") {
    params.set("before", pageParam);
  } else if (typeof pageParam === "number" && pageParam > 1) {
    params.set("page", String(pageParam));
  }
  if (pageSize !== REGISTER_PAGE_SIZE) params.set("pageSize", String(pageSize));
  const queryString = params.toString();
  const path = queryString ? `${risksPath}?${queryString}` : risksPath;
  const { payload, status } = await requestControlResponse(path, access, { signal });
  const { risks, nextBefore } = payload;
  if (status !== 200 || !Array.isArray(risks) || risks.length > pageSize) throw new ControlScopeError();
  const items = risks.map(decodeRisk);
  if (!sort && typeof pageParam !== "number") {
    let bound = pageParam === null ? null : BigInt(pageParam);
    for (const item of items) {
      const itemId = BigInt(item.id);
      if (bound !== null && itemId >= bound) throw new ControlScopeError();
      bound = itemId;
    }
    const last = items.at(-1);
    if (nextBefore !== null && (!last || nextBefore !== last.id)) throw new ControlScopeError();
  } else if (nextBefore !== null) {
    throw new ControlScopeError();
  }
  const hasMore = payload.hasMore === undefined
    ? nextBefore !== null
    : typeof payload.hasMore === "boolean"
      ? payload.hasMore
      : (() => { throw new ControlScopeError(); })();
  const owners = payload.owners === undefined
    ? []
    : Array.isArray(payload.owners)
      ? payload.owners.map(decodeOwnerRef)
      : (() => { throw new ControlScopeError(); })();
  const counts = payload.counts === undefined ? undefined : decodeListCounts(payload.counts);
  return { items, nextBefore, hasMore, owners, ...(counts ? { counts } : {}) };
}

function decodeListCounts(value: unknown): RiskListCounts {
  if (!isRecord(value) || !isNonNegativeSafeInteger(value.open) || !isNonNegativeSafeInteger(value.closed)) {
    throw new ControlScopeError();
  }
  return { open: value.open, closed: value.closed };
}

function isReassignedRisk(value: unknown): value is ReassignedRisk {
  return isRecord(value)
    && isProgramRecordId(value.id)
    && typeof value.revision === "number"
    && Number.isInteger(value.revision)
    && value.revision >= 2
    && value.revision <= 2147483647;
}

function isSkippedRiskOwner(value: unknown): value is SkippedRiskOwner {
  return isRecord(value)
    && isProgramRecordId(value.id)
    && (value.reason === "unchanged" || value.reason === "closed");
}

function decodeBulkRiskOwnerOutcome(
  payload: Record<string, unknown>,
  access: WorkspaceAccess,
  sentRiskIds: readonly string[],
): BulkRiskOwnerOutcome {
  const { updated, skipped } = payload;
  if (!Array.isArray(updated) || !Array.isArray(skipped)) {
    throw new ControlScopeError();
  }
  const known = new Set(sentRiskIds);
  const seen = new Set<string>();
  const decodedUpdated: ReassignedRisk[] = [];
  for (const item of updated) {
    if (!isReassignedRisk(item) || !known.has(item.id) || seen.has(item.id)) {
      throw new ControlScopeError();
    }
    seen.add(item.id);
    decodedUpdated.push({ id: item.id, revision: item.revision });
  }
  const decodedSkipped: SkippedRiskOwner[] = [];
  for (const item of skipped) {
    if (!isSkippedRiskOwner(item) || !known.has(item.id) || seen.has(item.id)) {
      throw new ControlScopeError();
    }
    seen.add(item.id);
    decodedSkipped.push({ id: item.id, reason: item.reason });
  }
  return { access, updated: decodedUpdated, skipped: decodedSkipped };
}

export async function reassignRiskOwners(
  access: WorkspaceAccess,
  riskIds: readonly string[],
  ownerMemberId: string,
  requestId: string,
  signal: AbortSignal,
): Promise<BulkRiskOwnerResult> {
  const body: BulkReassignRiskOwner = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    riskIds: [...riskIds],
    ownerMemberId,
  };
  const { payload, status } = await requestControlResponse(`${risksPath}/reassign-owner`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const outcome = decodeBulkRiskOwnerOutcome(payload, access, riskIds);
  return { status, ...outcome };
}

function riskPath(id: string) {
  return `${risksPath}/${encodeURIComponent(id)}`;
}

/** Reads a single risk's latest revision directly by ID. */
export async function readRisk(access: WorkspaceAccess, riskId: string, signal: AbortSignal): Promise<Risk> {
  if (!isProgramRecordId(riskId)) throw new ControlScopeError();
  const { payload, status } = await requestControlResponse(riskPath(riskId), access, { signal });
  if (status !== 200) throw new ControlScopeError();
  const latest = decodeRisk(payload.risk);
  if (latest.id !== riskId) throw new ControlScopeError();
  return latest;
}

export async function listRiskVendorFindings(
  access: WorkspaceAccess,
  riskId: string,
  signal: AbortSignal,
): Promise<components["schemas"]["RiskVendorFinding"][]> {
  if (!isProgramRecordId(riskId)) throw new ControlScopeError();
  const { payload, status } = await requestControlResponse(`${riskPath(riskId)}/vendor-findings`, access, { signal });
  if (status !== 200 || !Array.isArray(payload.findings)) throw new ControlScopeError();
  return payload.findings.map((finding: unknown) => {
    if (!isRecord(finding)) throw new ControlScopeError();
    const { id, title, vendorId, vendorName, reviewId, reviewedOn } = finding;
    if (!isProgramRecordId(id) || !isProgramRecordId(vendorId) || !isProgramRecordId(reviewId)
      || !isTrimmedText(title, TITLE_MAX) || !isTrimmedText(vendorName, TITLE_MAX) || !isControlDate(reviewedOn)) {
      throw new ControlScopeError();
    }
    return { id, title, vendorId, vendorName, reviewId, reviewedOn };
  });
}

function revisionsPath(id: string) {
  return `${risksPath}/${encodeURIComponent(id)}/revisions`;
}

export function sameRiskOrigin(current: Risk, other: Risk) {
  return current.id === other.id && current.createdAt === other.createdAt && current.createdByMemberId === other.createdByMemberId;
}

export async function listRiskRevisions(access: WorkspaceAccess, current: Risk, before: string | null, signal: AbortSignal) {
  const query = before === null ? "" : `?${new URLSearchParams({ before })}`;
  const { payload, status } = await requestControlResponse(revisionsPath(current.id) + query, access, { signal });
  const { revisions, nextBefore } = payload;
  if (status !== 200 || !Array.isArray(revisions) || revisions.length > REGISTER_PAGE_SIZE) throw new ControlScopeError();
  const snapshots = revisions.map(decodeRisk);
  let bound = before === null ? Infinity : Number(before);
  for (const snapshot of snapshots) {
    if (snapshot.revision >= bound || !sameRiskOrigin(current, snapshot)) throw new ControlScopeError();
    bound = snapshot.revision;
  }
  const last = snapshots.at(-1);
  if (nextBefore !== null && (!last || nextBefore !== String(last.revision))) throw new ControlScopeError();
  const rawEvents = payload.lifecycleEvents;
  const lifecycleEvents = rawEvents === undefined
    ? []
    : Array.isArray(rawEvents)
      ? rawEvents.map(decodeLifecycleEvent)
      : (() => { throw new ControlScopeError(); })();
  const rawHandovers = payload.handovers;
  const handovers = rawHandovers === undefined
    ? []
    : Array.isArray(rawHandovers)
      ? rawHandovers.map(decodeRevisionHandover)
      : (() => { throw new ControlScopeError(); })();
  if (payload.reviews !== undefined && !Array.isArray(payload.reviews)) throw new ControlScopeError();
  const reviews = (payload.reviews ?? []).map(decodeReviewRecord);
  if (payload.assetLinks !== undefined && !Array.isArray(payload.assetLinks)) throw new ControlScopeError();
  const assetLinks = (payload.assetLinks ?? []).map(decodeAssetLink);
  return { revisions: snapshots, nextBefore, lifecycleEvents, handovers, reviews, assetLinks };
}

export async function closeRisk(
  access: WorkspaceAccess,
  current: Risk,
  reason: string,
  requestId: string,
  signal: AbortSignal,
): Promise<Risk> {
  const body: CloseRiskRequest = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    expectedRevision: current.revision,
    reason,
  };
  const { payload, status } = await requestControlResponse(`${riskPath(current.id)}/close`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200) throw new ControlScopeError();
  const risk = decodeRisk(payload.risk);
  if (!sameRiskOrigin(current, risk) || !risk.closure) throw new ControlScopeError();
  return risk;
}

export async function reopenRisk(
  access: WorkspaceAccess,
  current: Risk,
  reason: string,
  requestId: string,
  signal: AbortSignal,
): Promise<Risk> {
  const body: ReopenRiskRequest = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    expectedRevision: current.revision,
    reason,
  };
  const { payload, status } = await requestControlResponse(`${riskPath(current.id)}/reopen`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200) throw new ControlScopeError();
  const risk = decodeRisk(payload.risk);
  if (!sameRiskOrigin(current, risk) || risk.closure) throw new ControlScopeError();
  return risk;
}

/** Records a review of the risk, or only the day of the next one, without a new revision. */
export async function recordRiskReview(
  access: WorkspaceAccess,
  current: Risk,
  input: { kind: RiskReviewKind; note: string | null; nextReviewOn: string | null },
  requestId: string,
  signal: AbortSignal,
): Promise<Risk> {
  const body: RecordRiskReviewRequest = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    expectedRevision: current.revision,
    ...input,
  };
  const { payload, status } = await requestControlResponse(`${riskPath(current.id)}/reviews`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200) throw new ControlScopeError();
  const risk = decodeRisk(payload.risk);
  if (!sameRiskOrigin(current, risk) || !risk.review) throw new ControlScopeError();
  return risk;
}

function band(score: RiskScore | null) {
  return score === null ? null : scoreLevel(score);
}

function riskPayloadFields(input: RiskDefinition, previous?: Risk) {
  const includeResidualLikelihood = input.residualLikelihood !== null || (previous?.residualLikelihood ?? null) !== null;
  const includeResidualImpact = input.residualImpact !== null || (previous?.residualImpact ?? null) !== null;
  const includeAnnexACodes = input.annexACodes.length > 0 || (previous?.annexACodes?.length ?? 0) > 0;
  return {
    title: input.title,
    riskStatement: input.riskStatement,
    ...(input.scenarios.length || previous?.scenarios.length ? { scenarios: input.scenarios } : {}),
    ownerMemberId: input.ownerMemberId,
    scopeEntryIds: input.scopeEntryIds,
    likelihood: band(input.likelihood),
    impact: band(input.impact),
    likelihoodScore: input.likelihood,
    impactScore: input.impact,
    treatment: input.treatment,
    ...(includeResidualLikelihood
      ? { residualLikelihood: band(input.residualLikelihood), residualLikelihoodScore: input.residualLikelihood } : {}),
    ...(includeResidualImpact
      ? { residualImpact: band(input.residualImpact), residualImpactScore: input.residualImpact } : {}),
    ...(includeAnnexACodes ? { annexACodes: input.annexACodes } : {}),
    nextReviewOn: input.nextReviewOn,
  };
}

async function writeRisk(
  path: string, access: WorkspaceAccess, input: RiskDefinition, body: Create | Revise, signal: AbortSignal,
): Promise<RiskWriteResult> {
  const { payload, status } = await requestControlResponse(path, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const risk = decodeRisk(payload.risk);
  const scores = riskScoresOf(risk);
  const returnedCodes = risk.annexACodes ?? [];
  if (risk.revisedByMemberId !== access.memberId || risk.ownerMemberId !== input.ownerMemberId
    || (status === 201 && !risk.ownerActive) || risk.title !== input.title || risk.riskStatement !== input.riskStatement
    || scores.likelihood !== input.likelihood || scores.impact !== input.impact
    || scores.residualLikelihood !== input.residualLikelihood
    || scores.residualImpact !== input.residualImpact
    || risk.scenarios.length !== input.scenarios.length
    || risk.scenarios.some(({ threat, vulnerability, asset }, index) => {
      const sent = input.scenarios[index];
      return !sent || sent.threat !== threat || sent.vulnerability !== vulnerability || sent.asset !== asset;
    })
    || returnedCodes.length !== input.annexACodes.length
    || returnedCodes.some((code, index) => code !== input.annexACodes[index])
    || risk.treatment?.strategy !== input.treatment?.strategy || risk.treatment?.rationale !== input.treatment?.rationale
    || risk.scopeEntries.length !== input.scopeEntryIds.length
    || risk.scopeEntries.some((entry, index) => entry.id !== input.scopeEntryIds[index])) throw new ControlScopeError();
  return { status, risk };
}

export async function createRisk(access: WorkspaceAccess, input: RiskDefinition, requestId: string, signal: AbortSignal) {
  const body: Create = { ...riskPayloadFields(input), workspaceId: access.workspaceId, memberId: access.memberId, requestId };
  const result = await writeRisk(risksPath, access, input, body, signal);
  if (result.risk.revision !== 1 || result.risk.createdByMemberId !== access.memberId) throw new ControlScopeError();
  return result;
}

export async function reviseRisk(
  access: WorkspaceAccess, current: Risk, input: RiskDefinition, requestId: string, signal: AbortSignal,
) {
  const body: Revise = {
    ...riskPayloadFields(input, current),
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    expectedRevision: current.revision,
    ...(current.review ? { expectedNextReviewOn: current.review.nextReviewOn } : {}),
  };
  const result = await writeRisk(revisionsPath(current.id), access, input, body, signal);
  if (!sameRiskOrigin(current, result.risk) || result.risk.revision !== current.revision + 1) throw new ControlScopeError();
  return result;
}

function acceptancesPath(id: string) {
  return `${risksPath}/${encodeURIComponent(id)}/acceptances`;
}

/** Writes an acceptance and reads back the risk at the revision it was written for. */
async function writeAcceptance(path: string, access: WorkspaceAccess, current: Risk, body: object, signal: AbortSignal) {
  const { payload, status } = await requestControlResponse(path, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const risk = decodeRisk(payload.risk);
  if (!sameRiskOrigin(current, risk) || risk.revision !== current.revision || !risk.acceptance
    || risk.acceptance.riskRevision !== current.revision) throw new ControlScopeError();
  return { risk, acceptance: risk.acceptance };
}

/**
 * Proposes accepting the risk's current revision; when `includeOwnerSignOff` is set, records the
 * risk owner's residual-risk sign-off in the same server transaction.
 */
export async function proposeRiskAcceptance(
  access: WorkspaceAccess, current: Risk, input: AcceptanceProposal, requestId: string, signal: AbortSignal,
): Promise<Risk> {
  const body: ProposeAcceptanceRequest = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    expectedRevision: current.revision,
    reasonCode: input.reasonCode,
    reason: input.reason,
    reviewOn: input.reviewOn,
    ...(input.includeOwnerSignOff === true ? { includeOwnerSignOff: true } : {}),
  };
  const { risk, acceptance } = await writeAcceptance(acceptancesPath(current.id), access, current, body, signal)
    .catch((failure: unknown) => {
      if (failure instanceof ApiError && failure.status === 403 && failure.code === "not_risk_owner") {
        throw new NotRiskOwnerError();
      }
      throw failure;
    });
  if (acceptance.proposedByMemberId !== access.memberId || acceptance.reasonCode !== input.reasonCode
    || acceptance.reason !== input.reason || acceptance.reviewOn !== input.reviewOn) throw new ControlScopeError();
  if (input.includeOwnerSignOff === true && (
    risk.ownerMemberId !== access.memberId
    || !risk.ownerAcceptance
    || risk.ownerAcceptance.riskRevision !== current.revision
    || risk.ownerAcceptance.acceptedByMemberId !== access.memberId
  )) {
    throw new ControlScopeError();
  }
  return risk;
}

/**
 * The server refused this member as approver of the acceptance: a refusal of the decision, which the form shows at
 * the choice it refuses, not a refusal of the session.
 */
export class RiskApproverRefusal extends Error {
  constructor(readonly code: keyof typeof riskApproverRefusals) {
    super(code);
  }
}

/** Records an approver's decision on the risk's pending acceptance. */
export async function decideRiskAcceptance(
  access: WorkspaceAccess, current: Risk, acceptanceId: string, input: AcceptanceDecision, requestId: string, signal: AbortSignal,
): Promise<Risk> {
  const body = { workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input };
  const path = `${acceptancesPath(current.id)}/${encodeURIComponent(acceptanceId)}/decision`;
  const { risk, acceptance } = await writeAcceptance(path, access, current, body, signal).catch((failure: unknown) => {
    if (failure instanceof ApiError && failure.status === 403 && failure.code && Object.hasOwn(riskApproverRefusals, failure.code)) {
      throw new RiskApproverRefusal(failure.code as keyof typeof riskApproverRefusals);
    }
    throw failure;
  });
  const { decision } = acceptance;
  if (acceptance.id !== acceptanceId || !decision || decision.decision !== input.decision || decision.reason !== input.reason
    || decision.decidedByMemberId !== access.memberId || decision.singleOperator !== (input.singleOperator === true)) {
    throw new ControlScopeError();
  }
  return risk;
}

/** The server refused this member because they are not the acceptance proposal's proposer. */
export class NotAcceptanceProposerError extends Error {
  constructor() {
    super("not_acceptance_proposer");
  }
}

/** Withdraws a pending acceptance proposal as its proposer. */
export async function withdrawRiskAcceptance(
  access: WorkspaceAccess, current: Risk, acceptanceId: string, requestId: string, signal: AbortSignal,
): Promise<Risk> {
  const body: WithdrawAcceptanceRequest = { workspaceId: access.workspaceId, memberId: access.memberId, requestId };
  const path = `${acceptancesPath(current.id)}/${encodeURIComponent(acceptanceId)}/withdraw`;
  const { risk, acceptance } = await writeAcceptance(path, access, current, body, signal).catch((failure: unknown) => {
    if (failure instanceof ApiError && failure.status === 403 && failure.code === "not_acceptance_proposer") {
      throw new NotAcceptanceProposerError();
    }
    throw failure;
  });
  if (acceptance.id !== acceptanceId || acceptance.state !== "withdrawn" || acceptance.decision !== null
    || !acceptance.withdrawal || acceptance.withdrawal.withdrawnByMemberId !== access.memberId) {
    throw new ControlScopeError();
  }
  return risk;
}

/** The server refused this member because they are not the risk's current owner. */
export class NotRiskOwnerError extends Error {
  constructor() {
    super("not_risk_owner");
  }
}

/** Records the risk owner's acceptance of the residual risk on the current revision. */
export async function acceptResidualRiskAsOwner(
  access: WorkspaceAccess, current: Risk, requestId: string, signal: AbortSignal,
): Promise<Risk> {
  const path = `${risksPath}/${encodeURIComponent(current.id)}/owner-acceptance`;
  const body: OwnerAcceptanceRequest = {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, expectedRevision: current.revision,
  };
  const { payload, status } = await requestControlResponse(path, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  }).catch((failure: unknown) => {
    if (failure instanceof ApiError && failure.status === 403 && failure.code === "not_risk_owner") {
      throw new NotRiskOwnerError();
    }
    throw failure;
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const risk = decodeRisk(payload.risk);
  if (!sameRiskOrigin(current, risk) || risk.revision !== current.revision
    || risk.ownerMemberId !== access.memberId
    || !risk.ownerAcceptance || risk.ownerAcceptance.riskRevision !== current.revision
    || risk.ownerAcceptance.acceptedByMemberId !== access.memberId) {
    throw new ControlScopeError();
  }
  return risk;
}

function treatmentItemsPath(riskId: string) {
  return `${risksPath}/${encodeURIComponent(riskId)}/treatment-items`;
}

function decodeTreatmentItem(value: unknown, expectedRiskId?: string): RiskTreatmentItem {
  const raw = record(value);
  const {
    id, riskId, title, description, ownerMemberId, ownerActive, dueOn, status, overdue,
    controlId, controlTitle, revision, createdAt, createdByMemberId, updatedAt, updatedByMemberId, completedAt,
  } = raw;
  const rawCancelledAt = raw.cancelledAt === undefined ? null : raw.cancelledAt;
  const rawCancelledByMemberId = raw.cancelledByMemberId === undefined ? null : raw.cancelledByMemberId;
  const people = peopleOf(raw, { owner: "ownerMemberId", createdBy: "createdByMemberId", updatedBy: "updatedByMemberId" });
  if (!people) throw new ControlScopeError();
  const cancelledBy = rawCancelledByMemberId === null
    ? (raw.cancelledBy === undefined || raw.cancelledBy === null ? null : undefined)
    : personOf(raw.cancelledBy, typeof rawCancelledByMemberId === "string" ? rawCancelledByMemberId : null);
  if (cancelledBy === undefined) throw new ControlScopeError();
  if (!isProgramRecordId(id) || !isProgramRecordId(riskId)
    || (expectedRiskId !== undefined && riskId !== expectedRiskId)
    || !isTrimmedText(title, TITLE_MAX)
    || (description !== null && !isTrimmedText(description, TEXT_MAX))
    || !isValidMemberId(ownerMemberId) || typeof ownerActive !== "boolean"
    || !isControlDate(dueOn) || !treatmentItemStatus(status) || typeof overdue !== "boolean"
    || (controlId !== null && !isProgramRecordId(controlId))
    || (controlTitle !== null && typeof controlTitle !== "string")
    || (controlId === null && controlTitle !== null)
    || typeof revision !== "number" || !Number.isInteger(revision) || revision < 1 || revision > 2147483647
    || !isTimestamp(createdAt)
    || !isValidMemberId(createdByMemberId)
    || !isTimestamp(updatedAt)
    || !isValidMemberId(updatedByMemberId)
    || (completedAt !== null && !isTimestamp(completedAt))
    || (rawCancelledAt !== null && !isTimestamp(rawCancelledAt))
    || (rawCancelledByMemberId !== null && !isValidMemberId(rawCancelledByMemberId))
    || ((rawCancelledAt === null) !== (rawCancelledByMemberId === null))) {
    throw new ControlScopeError();
  }
  return {
    ...people,
    id,
    riskId,
    title,
    description,
    ownerMemberId,
    ownerActive,
    dueOn,
    status,
    overdue,
    controlId,
    controlTitle,
    revision,
    createdAt,
    createdByMemberId,
    updatedAt,
    updatedByMemberId,
    completedAt,
    cancelledAt: rawCancelledAt,
    cancelledByMemberId: rawCancelledByMemberId,
    cancelledBy,
  };
}

export async function listRiskTreatmentItems(
  access: WorkspaceAccess,
  riskId: string,
  after: string | null,
  signal: AbortSignal,
): Promise<RiskTreatmentItemPage> {
  if (!isProgramRecordId(riskId)) throw new ControlScopeError();
  const query = after === null ? "" : `?${new URLSearchParams({ after })}`;
  const { payload, status } = await requestControlResponse(treatmentItemsPath(riskId) + query, access, { signal });
  const { items, nextAfter } = payload;
  if (status !== 200 || !Array.isArray(items) || items.length > REGISTER_PAGE_SIZE
    || (nextAfter !== null && (typeof nextAfter !== "string" || nextAfter.length === 0))) {
    throw new ControlScopeError();
  }
  return {
    items: items.map((entry) => decodeTreatmentItem(entry, riskId)),
    nextAfter,
  };
}

export async function createRiskTreatmentItem(
  access: WorkspaceAccess,
  riskId: string,
  input: RiskTreatmentItemInput,
  requestId: string,
  signal: AbortSignal,
): Promise<{ status: 200 | 201; item: RiskTreatmentItem }> {
  if (!isProgramRecordId(riskId)) throw new ControlScopeError();
  const body: CreateTreatmentItemRequest = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    title: input.title,
    description: input.description,
    ownerMemberId: input.ownerMemberId,
    dueOn: input.dueOn,
    status: input.status,
    controlId: input.controlId,
  };
  const { payload, status } = await requestControlResponse(treatmentItemsPath(riskId), access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const item = decodeTreatmentItem(payload.item, riskId);
  if (item.title !== input.title || item.ownerMemberId !== input.ownerMemberId
    || item.dueOn !== input.dueOn || item.status !== input.status || item.controlId !== input.controlId) {
    throw new ControlScopeError();
  }
  return { status, item };
}

export async function updateRiskTreatmentItem(
  access: WorkspaceAccess,
  riskId: string,
  itemId: string,
  expectedRevision: number,
  input: RiskTreatmentItemInput,
  signal: AbortSignal,
): Promise<RiskTreatmentItem> {
  if (!isProgramRecordId(riskId) || !isProgramRecordId(itemId)) throw new ControlScopeError();
  const body: UpdateTreatmentItemRequest = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    expectedRevision,
    title: input.title,
    description: input.description,
    ownerMemberId: input.ownerMemberId,
    dueOn: input.dueOn,
    status: input.status,
    controlId: input.controlId,
  };
  const path = `${treatmentItemsPath(riskId)}/${encodeURIComponent(itemId)}`;
  const { payload, status } = await requestControlResponse(path, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200) throw new ControlScopeError();
  const item = decodeTreatmentItem(payload.item, riskId);
  if (item.id !== itemId || item.revision !== expectedRevision + 1) {
    throw new ControlScopeError();
  }
  return item;
}

/** One item of a treatment plan, for its owner too when they cannot read the risk. */
export async function readRiskTreatmentItem(
  access: WorkspaceAccess,
  riskId: string,
  itemId: string,
  signal: AbortSignal,
): Promise<RiskTreatmentItem> {
  if (!isProgramRecordId(riskId) || !isProgramRecordId(itemId)) throw new ControlScopeError();
  const path = `${treatmentItemsPath(riskId)}/${encodeURIComponent(itemId)}`;
  const { payload } = await requestControlResponse(path, access, { signal });
  const item = decodeTreatmentItem(payload.item, riskId);
  if (item.id !== itemId) throw new ControlScopeError();
  return item;
}

/** Completes an item as read at `expectedRevision`; completing it again changes nothing. */
export async function completeRiskTreatmentItem(
  access: WorkspaceAccess,
  riskId: string,
  itemId: string,
  expectedRevision: number,
  signal: AbortSignal,
): Promise<RiskTreatmentItem> {
  if (!isProgramRecordId(riskId) || !isProgramRecordId(itemId)) throw new ControlScopeError();
  const body: CompleteTreatmentItemRequest = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    expectedRevision,
  };
  const path = `${treatmentItemsPath(riskId)}/${encodeURIComponent(itemId)}/complete`;
  const { payload } = await requestControlResponse(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  const item = decodeTreatmentItem(payload.item, riskId);
  if (item.id !== itemId || item.status !== "completed") throw new ControlScopeError();
  return item;
}

export async function cancelRiskTreatmentItem(
  access: WorkspaceAccess,
  riskId: string,
  itemId: string,
  expectedRevision: number,
  requestId: string,
  signal: AbortSignal,
): Promise<RiskTreatmentItem> {
  if (!isProgramRecordId(riskId) || !isProgramRecordId(itemId)) throw new ControlScopeError();
  const body: CancelTreatmentItemRequest = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    expectedRevision,
    requestId,
  };
  const path = `${treatmentItemsPath(riskId)}/${encodeURIComponent(itemId)}/cancel`;
  const { payload, status } = await requestControlResponse(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200) throw new ControlScopeError();
  const item = decodeTreatmentItem(payload.item, riskId);
  if (item.id !== itemId || !item.cancelledAt || item.revision !== expectedRevision + 1) {
    throw new ControlScopeError();
  }
  return item;
}
