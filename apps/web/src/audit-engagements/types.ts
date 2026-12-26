import type { WorkspaceAccess } from "../api";
import type { Statement } from "../applicability-statements/transport";
import type { CheckException, CoveringException } from "../check-exceptions/transport";
import type { components, paths } from "../generated/schema";
import type {
  SelectedInternalAudit,
  SelectedManagementReview,
  SelectedNonconformity,
} from "../internal-audits/types";
import type { OptionalPeople } from "../people/personRecord";
import type { RiskAcceptance, RiskOwnerAcceptance } from "../risk-register/acceptance";
import type { Risk } from "../risk-register/transport";
import { ApiError } from "../shared/apiError";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import type {
  PolicyRosterCounts,
  PolicyRosterResponse,
  PolicyRosterRow,
  PolicyRosterSelection,
  PolicyTimelineVersion,
  PolicyVersionSelection,
  SelectedPolicy,
  SelectedPolicyDetail,
  SelectedPolicyRosterDetail,
  SelectedPolicyRosterSummary,
} from "./assurance";
import type { WindowSample, WindowSampleInput } from "./githubWindowTransport";

export type {
  PolicyRosterCounts,
  PolicyRosterResponse,
  PolicyRosterRow,
  PolicyRosterSelection,
  PolicyTimelineVersion,
  PolicyVersionSelection,
  SelectedPolicy,
  SelectedPolicyDetail,
  SelectedPolicyRosterDetail,
  SelectedPolicyRosterSummary,
};

export type AuditEngagement = OptionalPeople<components["schemas"]["AuditEngagement"], "createdBy" | "revokedBy">;
/** How many engagements the Open and Closed lists hold under the search; absent from older servers. */
export type EngagementListCounts = components["schemas"]["EngagementListCounts"];
export type AuditEngagementPage =
  Omit<paths["/api/audit-engagements"]["get"]["responses"][200]["content"]["application/json"], "engagements" | "counts">
  & { engagements: AuditEngagement[]; counts?: EngagementListCounts };
export type AuditEngagementDetail =
  Omit<paths["/api/audit-engagements/{id}"]["get"]["responses"][200]["content"]["application/json"],
    "engagement" | "applicabilityStatement" | "policies" | "policyRosters" | "reviewSummary" | "risks" | "internalAudits" | "managementReviews" | "nonconformities" | "controls" | "iso27001Soa" | "riskSnapshots" | "responsibilitiesShared" | "frameworkReadiness" | "requirementsNotApplicable" | "requirementsExcludedInStatement" | "featuresNotInMenu" | "feedbackCount" | "recordFeedback">
  & {
    engagement: AuditEngagement;
    applicabilityStatement?: Statement;
    githubWindowSample?: WindowSample;
    policies?: SelectedPolicy[];
    policyRosters?: SelectedPolicyRosterSummary[];
    controls?: SelectedControl[];
    iso27001Soa?: Iso27001SoaHeader;
    riskSnapshots?: RiskAssessmentSnapshotHeader[];
    /** The engagement shows the program responsibilities to its audit team; absent from older servers. */
    responsibilitiesShared?: boolean;
    frameworkReadiness?: EngagementFrameworkReadiness | null;
    /** Requirements of the framework that do not apply; absent when every one does, and from older servers. */
    requirementsNotApplicable?: NotApplicableRequirement[];
    /** How many the approved Statement of Applicability excludes; absent when it excludes none, and from older servers. */
    requirementsExcludedInStatement?: number;
    /** The features the workspace has switched off in its menu now; absent when all are on, and from older servers. */
    featuresNotInMenu?: { area: string; name: string }[];
    /** The level of the framework the workspace works towards; absent when every requirement counts. */
    frameworkLevel?: AuditedLevel;
    hasFeedback?: boolean;
    /** Every event the feedback ledger lists across its pages; absent from older servers. */
    feedbackCount?: number;
    reviewSummary?: ReviewSummary;
    /** The newest disposition on every record and each open follow-up, however long the ledger is; absent from older servers. */
    recordFeedback?: RecordFeedback;
    risks?: SelectedRisk[];
    internalAudits?: SelectedInternalAudit[];
    managementReviews?: SelectedManagementReview[];
    nonconformities?: SelectedNonconformity[];
  };
export type AuditedLevel = components["schemas"]["AuditedLevel"];
export type NotApplicableRequirement = components["schemas"]["NotApplicableRequirement"];
export type SelectedControl = components["schemas"]["SelectedControl"];
export type PinnedControlApplicability = components["schemas"]["PinnedControlApplicability"];
export type EngagementFrameworkReadiness = components["schemas"]["EngagementFrameworkReadiness"];
export type ReviewEvidenceKind = components["schemas"]["ReviewEvidenceKind"];
export type ReviewKindSummary = components["schemas"]["ReviewKindSummary"];
export type AuditEngagementPolicyResponse =
  paths["/api/audit-engagements/{id}/policies/{policy_id}/revisions/{revision}"]["get"]["responses"][200]["content"]["application/json"];
export type AuditEngagementPolicyRosterResponse =
  paths["/api/audit-engagements/{id}/policy-rosters/{roster_id}"]["get"]["responses"][200]["content"]["application/json"];
/**
 * A risk the engagement selected, as the detail reads it back: the risk at the revision it was selected, with the
 * newest independent acceptance at or before that revision and the risk owner's residual-risk acceptance for that
 * revision. The auditor reads it; no one changes it from the engagement.
 */
export type SelectedRisk =
  Pick<Risk, "id" | "title" | "riskStatement" | "revision" | "ownerMemberId" | "owner" | "likelihood" | "impact" | "treatment">
  & { acceptance: RiskAcceptance | null; ownerAcceptance: RiskOwnerAcceptance | null };
/** The selected checks and reports counted by the reviewer's latest disposition on each. */
export type ReviewSummary = components["schemas"]["ReviewSummary"];
export type AuditSelection = components["schemas"]["AuditSelection"];
/** A selection as the engagement detail reads it back, with the title people know it by. */
export type PinnedSelection = components["schemas"]["PinnedSelection"];
export type ManualEvidenceSelection = components["schemas"]["ManualEvidenceSelection"];
/** Manual evidence as the engagement detail reads it back, with the titles people know it by. */
export type PinnedManualEvidenceSelection = components["schemas"]["PinnedManualEvidence"];
export type AuditManualEvidence = components["schemas"]["AuditManualEvidence"];
export type EvidenceRequestUploadSelection = components["schemas"]["EvidenceRequestUploadSelection"];
export type SelectedDocumentVersion = components["schemas"]["SelectedDocumentVersion"];
/** A document version the engagement already holds; any pin of the same version names it. */
export type HeldDocumentVersion = { documentId: string; version: number };
export type ProwlerEvidenceSelection = components["schemas"]["ProwlerEvidenceSelection"];
export type SelectedProwlerEvidence = components["schemas"]["SelectedProwlerEvidence"];
export type CreateAuditEngagement =
  paths["/api/audit-engagements"]["post"]["requestBody"]["content"]["application/json"]
  & {
    applicabilityStatementId?: string;
    githubWindowSample?: WindowSampleInput;
    internalAuditIds?: string[];
    managementReviewIds?: string[];
    nonconformityIds?: string[];
  };
export type RecordFeedback = { entries: AuditFeedbackEvent[]; followUpStates: Record<string, FollowUpTurnState> };
export type EngagementActor = components["schemas"]["EngagementActor"];
export type EngagementState = components["schemas"]["EngagementState"];
export type EngagementReviewer = components["schemas"]["EngagementReviewer"];
export type InvitedPerson = components["schemas"]["InvitedPerson"];
export type InvitedReviewer = components["schemas"]["InvitedReviewer"];
/** A pinned check revision with the exception recorded on it, or the one that covered the failed run, read-only. */
export type AuditCheckEvidence = Omit<
  paths["/api/audit-engagements/{id}/checks/{check_id}/revisions/{digest}"]["get"]["responses"][200]["content"]["application/json"],
  "exception" | "coveredBy"
> & { exception: CheckException | null; coveredBy: CoveringException | null };
export type AuditReportEvidence = Omit<
  paths["/api/audit-engagements/{id}/findings/{finding_id}/reports/{report_id}"]["get"]["responses"][200]["content"]["application/json"],
  "report"
> & { report: ExternalReport };
export type FeedbackSelection = components["schemas"]["FeedbackSelection"];
export type DispositionSelection = components["schemas"]["DispositionSelection"];
export type ManualFeedbackTarget = components["schemas"]["ManualFeedbackTarget"];
export type PolicyFeedbackTarget = components["schemas"]["PolicyFeedbackTarget"];
export type EvidenceKindFeedbackTarget = components["schemas"]["EvidenceKindFeedbackTarget"];
export type Iso27001SoaHeader = components["schemas"]["Iso27001SoaHeader"];
export type Iso27001SoaEntry = components["schemas"]["Iso27001SoaEntry"];
export type Iso27001SoaDetail = components["schemas"]["Iso27001SoaDetail"];
export type RiskAssessmentSnapshotHeader = components["schemas"]["RiskAssessmentSnapshotHeader"];
export type RiskAssessmentSnapshot = components["schemas"]["RiskAssessmentSnapshot"];
export type FrozenRiskEntry = components["schemas"]["FrozenRiskEntry"];
export type AuditFeedbackEvent = components["schemas"]["AuditFeedbackEvent"];
export type AuditFeedbackKind = components["schemas"]["AuditFeedbackKind"];
export type FollowUpTurnState = components["schemas"]["FollowUpTurnState"];
export type FeedbackDocumentAttachment = components["schemas"]["FeedbackDocumentAttachment"];
export type AuditFeedbackPage =
  paths["/api/audit-engagements/{id}/feedback"]["get"]["responses"][200]["content"]["application/json"];
export type AuditFeedbackThread =
  paths["/api/audit-engagements/{id}/feedback/{follow_up_id}"]["get"]["responses"][200]["content"]["application/json"];
export type WriteAuditFeedback =
  paths["/api/audit-engagements/{id}/feedback"]["post"]["requestBody"]["content"]["application/json"];
/**
 * The register's two lists: open engagements (every state but completed and access ended, the default) and closed ones
 * (completed, or whose access ended).
 */
export type EngagementList = "open" | "closed";
export type AuditEngagementListFilters = {
  q?: string;
  state?: EngagementState;
  list?: EngagementList;
};
export type RecordedDisposition = components["schemas"]["RecordedDisposition"];
/** `recordedBy` is absent from older releases, which send only the member ID. */
export type ExternalReport = OptionalPeople<components["schemas"]["Report"], "recordedBy">;
export type ReportOutcome = components["schemas"]["ReportOutcome"];
export type PeriodRecord = components["schemas"]["PeriodRecord"];
export type RecordPeriod = components["schemas"]["RecordPeriod"];
export type PeriodState = components["schemas"]["PeriodState"];
export type GoverningDateKind = components["schemas"]["GoverningDateKind"];
export type PeriodPreviewRequest = components["schemas"]["PeriodPreviewRequest"];
export type ReviewResponse =
  paths["/api/checks/{id}/review"]["get"]["responses"][200]["content"]["application/json"];

export interface AuditEngagementsProps {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation?: boolean;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}

/** The register's list, search and status, kept in the URL (`list=closed`, `q`, `state`) beside its page and peek. */
export type EngagementListParams = {
  list: EngagementList;
  q: string;
  state?: EngagementState;
};
export type ParsedEngagementParams = EngagementListParams & {
  engagementId?: string;
  peekId?: string;
  after?: string;
  item?: AuditSelection | "invalid";
  followUpId?: string;
  requestId?: string;
};

/** Most selections one engagement can pin; the API refuses more. */
export { ENGAGEMENT_RECORDS_MAX as MAX_ENGAGEMENT_SELECTIONS } from "../shared/limits";

export type RestrictedExportClass = components["schemas"]["RestrictedExportClass"];
export type RedactionSummary = components["schemas"]["RedactionSummary"];
export type EngagementExportRestrictionsResponse = components["schemas"]["EngagementExportRestrictionsResponse"];
export type WithdrawnCheckResponse = components["schemas"]["WithdrawnCheckResponse"];
export type WithdrawnReportResponse = components["schemas"]["WithdrawnReportResponse"];
export type MissingRedaction = { targetKind: string; recordId: string };
/** API failure preserving HTTP status and optional server error code. */
export class EngagementApiError extends ApiError {
  constructor(
    status: number,
    code?: string,
    readonly refused: readonly RecordPeriod[] = [],
    readonly refusedScopeEntries: readonly components["schemas"]["ScopeEntryRef"][] = [],
    readonly missingRedactions: readonly MissingRedaction[] = [],
  ) {
    super(status, code);
    this.name = "EngagementApiError";
  }
}
