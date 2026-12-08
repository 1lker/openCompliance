import type { CheckCursor, CheckSummary, WorkspaceAccess } from "../api";
import type { Statement } from "../applicability-statements/transport";
import type { CheckException, CoveringException } from "../check-exceptions/transport";
import type { components, paths } from "../generated/schema";
import type {
  SelectedInternalAudit,
  SelectedManagementReview,
  SelectedNonconformity,
} from "../internal-audits/types";
import type { OptionalPeople } from "../people/personRecord";
import type { RiskAcceptance } from "../risk-register/acceptance";
import type { Risk } from "../risk-register/transport";
import { ApiError } from "../shared/apiError";
import type {
  PolicyApprovalRecord,
  PolicyRecipientState,
  PolicyRosterCounts,
  PolicyRosterResponse,
  PolicyRosterRow,
  PolicyRosterSelection,
  PolicyTimelineResponse,
  PolicyTimelineVersion,
  PolicyVersionSelection,
  SelectedPolicy,
  SelectedPolicyDetail,
  SelectedPolicyRosterDetail,
  SelectedPolicyRosterSummary,
} from "./assurance";
import type { WindowSample, WindowSampleInput } from "./githubWindowTransport";

export type {
  PolicyApprovalRecord,
  PolicyRecipientState,
  PolicyRosterCounts,
  PolicyRosterResponse,
  PolicyRosterRow,
  PolicyRosterSelection,
  PolicyTimelineResponse,
  PolicyTimelineVersion,
  PolicyVersionSelection,
  SelectedPolicy,
  SelectedPolicyDetail,
  SelectedPolicyRosterDetail,
  SelectedPolicyRosterSummary,
};

export type AuditEngagement = OptionalPeople<components["schemas"]["AuditEngagement"], "createdBy" | "revokedBy">;
export type AuditEngagementPage =
  Omit<paths["/api/audit-engagements"]["get"]["responses"][200]["content"]["application/json"], "engagements">
  & { engagements: AuditEngagement[] };
export type AuditEngagementDetail =
  Omit<paths["/api/audit-engagements/{id}"]["get"]["responses"][200]["content"]["application/json"],
    "engagement" | "applicabilityStatement" | "policies" | "policyRosters" | "reviewSummary" | "risks" | "internalAudits" | "managementReviews" | "nonconformities">
  & {
    engagement: AuditEngagement;
    applicabilityStatement?: Statement;
    githubWindowSample?: WindowSample;
    policies?: SelectedPolicy[];
    policyRosters?: SelectedPolicyRosterSummary[];
    reviewSummary?: ReviewSummary;
    risks?: SelectedRisk[];
    internalAudits?: SelectedInternalAudit[];
    managementReviews?: SelectedManagementReview[];
    nonconformities?: SelectedNonconformity[];
  };
export type AuditEngagementPolicyResponse =
  paths["/api/audit-engagements/{id}/policies/{policy_id}/revisions/{revision}"]["get"]["responses"][200]["content"]["application/json"];
export type AuditEngagementPolicyRosterResponse =
  paths["/api/audit-engagements/{id}/policy-rosters/{roster_id}"]["get"]["responses"][200]["content"]["application/json"];
/**
 * A risk the engagement selected, as the detail reads it back: the risk at the revision it was selected, with the
 * newest acceptance at or before that revision. The auditor reads it; no one changes it from the engagement.
 */
export type SelectedRisk =
  Pick<Risk, "id" | "title" | "riskStatement" | "revision" | "ownerMemberId" | "owner" | "likelihood" | "impact" | "treatment">
  & { acceptance: RiskAcceptance | null };
/** The selected checks and reports counted by the reviewer's latest disposition on each. */
export type ReviewSummary = components["schemas"]["ReviewSummary"];
export type AuditSelection = components["schemas"]["AuditSelection"];
/** A selection as the engagement detail reads it back, with the title people know it by. */
export type PinnedSelection = components["schemas"]["PinnedSelection"];
export type ManualEvidenceSelection = components["schemas"]["ManualEvidenceSelection"];
/** Manual evidence as the engagement detail reads it back, with the titles people know it by. */
export type PinnedManualEvidenceSelection = components["schemas"]["PinnedManualEvidence"];
export type AuditManualEvidence = components["schemas"]["AuditManualEvidence"];
export type SelectedManualEvidence = {
  selection: ManualEvidenceSelection;
  evidence: components["schemas"]["ManualEvidence"];
};
export type DocumentVersionSelection = components["schemas"]["DocumentVersionSelection"];
export type SelectedDocumentVersion = components["schemas"]["SelectedDocumentVersion"];
export type ProwlerEvidenceSelection = components["schemas"]["ProwlerEvidenceSelection"];
export type SelectedProwlerEvidence = components["schemas"]["SelectedProwlerEvidence"];
export type PinnedProwlerCandidate = {
  selection: ProwlerEvidenceSelection;
  evidence: components["schemas"]["ProwlerEvidence"];
  controlTitle?: string;
};
export type CreateAuditEngagement =
  paths["/api/audit-engagements"]["post"]["requestBody"]["content"]["application/json"]
  & { applicabilityStatementId?: string; githubWindowSample?: WindowSampleInput };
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
export type AuditFeedbackEvent = components["schemas"]["AuditFeedbackEvent"];
export type AuditFeedbackKind = components["schemas"]["AuditFeedbackKind"];
export type AuditFeedbackPage =
  paths["/api/audit-engagements/{id}/feedback"]["get"]["responses"][200]["content"]["application/json"];
export type AuditFeedbackThread =
  paths["/api/audit-engagements/{id}/feedback/{follow_up_id}"]["get"]["responses"][200]["content"]["application/json"];
export type WriteAuditFeedback =
  paths["/api/audit-engagements/{id}/feedback"]["post"]["requestBody"]["content"]["application/json"];
export type AuditFeedbackAction = components["schemas"]["AuditFeedbackAction"];
export type RecordedDisposition = components["schemas"]["RecordedDisposition"];
export type ExternalFinding = components["schemas"]["Finding"];
export type ExternalFindingPage =
  paths["/api/external-findings"]["get"]["responses"][200]["content"]["application/json"];
export type ExternalFindingDetails = Omit<
  paths["/api/external-findings/{id}"]["get"]["responses"][200]["content"]["application/json"],
  "reports"
> & { reports: ExternalReport[] };
/** `recordedBy` is absent from older releases, which send only the member ID. */
export type ExternalReport = OptionalPeople<components["schemas"]["Report"], "recordedBy">;
export type ReportOutcome = components["schemas"]["ReportOutcome"];
export type PeriodRecord = components["schemas"]["PeriodRecord"];
export type RecordPeriod = components["schemas"]["RecordPeriod"];
export type PeriodStatus = components["schemas"]["PeriodStatus"];
export type PeriodState = components["schemas"]["PeriodState"];
export type GoverningDateKind = components["schemas"]["GoverningDateKind"];
export type PeriodPreviewRequest = components["schemas"]["PeriodPreviewRequest"];
export type ReviewResponse =
  paths["/api/checks/{id}/review"]["get"]["responses"][200]["content"]["application/json"];

export interface AuditEngagementsProps {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation?: boolean;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean; settled?: boolean; back?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}

export type ParsedEngagementParams = {
  engagementId?: string;
  peekId?: string;
  after?: string;
  item?: AuditSelection | "invalid";
  followUpId?: string;
};

/** Most selections one engagement can pin; the API refuses more. */
export { SELECTION_LIST_MAX as MAX_ENGAGEMENT_SELECTIONS } from "../shared/limits";

export type CheckCandidateState = {
  loading: boolean;
  loadingMore: boolean;
  error?: string;
  /** Trimmed text the listed checks were searched with; empty lists every check. */
  search: string;
  /** Check results the list keeps; empty keeps every result. */
  results: CheckSummary["status"][];
  checks: CheckSummary[];
  nextCursor: CheckCursor | null;
  digests: Record<string, string>;
  /** Checks whose current revision is being resolved before they are selected. */
  resolvingIds: string[];
  /** What `error` reports, so a retry repeats only that read: the first page, the next page, or these checks' revisions. */
  failed?: { kind: "page" } | { kind: "more" } | { kind: "select"; checks: CheckSummary[] };
};

export type FindingCandidateState = {
  loading: boolean;
  loadingMore: boolean;
  error?: string;
  findings: ExternalFinding[];
  nextAfter: string | null;
  detailsByFinding: Record<string, ExternalFindingDetails>;
  loadingFindingId?: string;
};

/** API failure preserving HTTP status and optional server error code. */
export class EngagementApiError extends ApiError {
  constructor(
    status: number,
    code?: string,
    readonly refused: readonly RecordPeriod[] = [],
    readonly refusedScopeEntries: readonly components["schemas"]["ScopeEntryRef"][] = [],
  ) {
    super(status, code);
    this.name = "EngagementApiError";
  }
}
