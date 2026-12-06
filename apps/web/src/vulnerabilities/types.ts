import type { ApiError, WorkspaceAccess } from "../api";
import type { PersonRecord } from "../ui/Person";

export type VulnerabilitySource = "scanner_import" | "penetration_test" | "manual";
export type VulnerabilityImportSource = "scanner_import" | "penetration_test";
export type VulnerabilitySeverity = "critical" | "high" | "medium" | "low";
export type VulnerabilitySeverityScale = "cvss_v3" | "cvss_v4" | "qualitative";
export type VulnerabilityStatus = "open" | "in_progress" | "fixed" | "accepted" | "false_positive";
export type VulnerabilityEditableStatus = "open" | "in_progress";
export type VulnerabilityTimeliness =
  | "within_deadline"
  | "due_soon"
  | "open_past_due"
  | "on_time"
  | "late"
  | "accepted"
  | "false_positive";
export type VulnerabilityClosedTimeliness = "on_time" | "late";

export type VulnerabilityAcceptanceState = "pending" | "approved" | "rejected" | "expired" | "lapsed";
export type VulnerabilityAcceptanceDecisionKind = "approved" | "rejected";
export type FalsePositiveProposalState = "pending" | "confirmed" | "rejected";
export type FalsePositiveDecisionKind = "confirmed" | "rejected";
export type VulnerabilityImportRowAction = "new" | "updated" | "unchanged" | "error";

export type ScopeEntryKind = "system" | "entity" | "environment";

export interface VulnerabilityScopeRef {
  id: string;
  kind: ScopeEntryKind;
  name: string;
}

export interface VulnerabilityAcceptanceDecision {
  decision: VulnerabilityAcceptanceDecisionKind;
  reason: string;
  decidedAt: string;
  decidedByMemberId: string;
  decidedBy: PersonRecord;
}

export interface VulnerabilityAcceptance {
  id: string;
  reason: string;
  expiresOn: string;
  proposedAt: string;
  proposedByMemberId: string;
  proposedBy: PersonRecord;
  state: VulnerabilityAcceptanceState;
  decision: VulnerabilityAcceptanceDecision | null;
}

export interface FalsePositiveDecision {
  decision: FalsePositiveDecisionKind;
  reason: string;
  decidedAt: string;
  decidedByMemberId: string;
  decidedBy: PersonRecord;
}

export interface FalsePositiveProposal {
  id: string;
  reason: string;
  proposedAt: string;
  proposedByMemberId: string;
  proposedBy: PersonRecord;
  state: FalsePositiveProposalState;
  decision: FalsePositiveDecision | null;
}

export interface VulnerabilityHistoryEntry {
  id: string;
  kind: string;
  summary: string;
  actorMemberId: string;
  actor: PersonRecord;
  recordedAt: string;
}

export interface VulnerabilityReviewerSelection {
  engagementId: string;
  engagementTitle: string;
  selectedAt: string;
  selectedByMemberId: string;
  selectedBy: PersonRecord;
}

export interface Vulnerability {
  id: string;
  source: VulnerabilitySource;
  title: string;
  description: string | null;
  affectedScopeId: string | null;
  affectedScope: VulnerabilityScopeRef | null;
  severity: VulnerabilitySeverity;
  severityScale: VulnerabilitySeverityScale;
  cvssScore: number | null;
  cvssVector: string | null;
  foundAt: string;
  dueDate: string;
  policyDaysAtRecording: number;
  ownerMemberId: string;
  owner: PersonRecord;
  ownerActive: boolean;
  status: VulnerabilityStatus;
  timeliness: VulnerabilityTimeliness;
  closedTimeliness: VulnerabilityClosedTimeliness | null;
  everClosedLate: boolean;
  closedAt: string | null;
  closedByMemberId: string | null;
  closedBy: PersonRecord | null;
  closureEvidenceNote: string | null;
  closureEvidenceReference: string | null;
  closureEvidenceDocumentId: string | null;
  closureEvidenceDocumentTitle: string | null;
  closureScanBatchId: string | null;
  references: string[];
  scannerName: string | null;
  externalKey: string | null;
  importBatchId: string | null;
  acceptance: VulnerabilityAcceptance | null;
  acceptanceExpired: boolean;
  falsePositiveProposal: FalsePositiveProposal | null;
  createdAt: string;
  createdByMemberId: string;
  createdBy: PersonRecord;
  updatedAt: string;
  updatedByMemberId: string;
  updatedBy: PersonRecord;
}

export interface VulnerabilitySummary {
  total: number;
  open: number;
  inProgress: number;
  openPastDue: number;
  fixedOnTime: number;
  fixedLate: number;
  accepted: number;
  falsePositive: number;
}

export interface VulnerabilityListPage {
  access: WorkspaceAccess;
  vulnerabilities: Vulnerability[];
  nextBefore: string | null;
  summary: VulnerabilitySummary;
}

export interface VulnerabilityDetail {
  access: WorkspaceAccess;
  vulnerability: Vulnerability;
  acceptances: VulnerabilityAcceptance[];
  falsePositiveProposals: FalsePositiveProposal[];
  history: VulnerabilityHistoryEntry[];
  reviewerSelections: VulnerabilityReviewerSelection[];
}

export interface VulnerabilityPolicy {
  criticalDays: number;
  highDays: number;
  mediumDays: number;
  lowDays: number;
  defaultSeverityScale: VulnerabilitySeverityScale;
  closeMissingOnCompleteScan: boolean;
  isDefault: boolean;
  defaultSourceCitation: string;
  updatedAt: string | null;
  updatedByMemberId: string | null;
  updatedBy: PersonRecord | null;
}

export interface VulnerabilityPolicyResponse {
  access: WorkspaceAccess;
  policy: VulnerabilityPolicy;
}

export interface VulnerabilityWriteResult {
  status: 200 | 201;
  access: WorkspaceAccess;
  vulnerability: Vulnerability;
}

export interface VulnerabilityDetailWriteResult {
  status: 200 | 201;
  detail: VulnerabilityDetail;
}

export interface VulnerabilityListFilters {
  q?: string;
  status?: VulnerabilityStatus;
  severity?: VulnerabilitySeverity;
  source?: VulnerabilitySource;
  timeliness?: VulnerabilityTimeliness;
  scopeId?: string;
  ownerMemberId?: string;
  foundFrom?: string;
  foundTo?: string;
}

export interface CreateVulnerabilityInput {
  source: VulnerabilitySource;
  title: string;
  description?: string | null;
  affectedScopeId?: string | null;
  severity: VulnerabilitySeverity;
  severityScale?: VulnerabilitySeverityScale;
  cvssScore?: number | null;
  cvssVector?: string | null;
  foundAt: string;
  ownerMemberId: string;
  references?: string[];
  scannerName?: string | null;
  externalKey?: string | null;
}

export interface UpdateVulnerabilityInput {
  title: string;
  description: string | null;
  affectedScopeId: string | null;
  ownerMemberId: string;
  severityScale: VulnerabilitySeverityScale;
  cvssScore: number | null;
  cvssVector: string | null;
  references: string[];
  status: VulnerabilityEditableStatus;
}

export interface FixVulnerabilityInput {
  evidenceNote?: string | null;
  evidenceReference?: string | null;
  evidenceDocumentId?: string | null;
}

export interface ReopenVulnerabilityInput {
  reason: string;
}

export interface ProposeAcceptanceInput {
  reason: string;
  expiresOn: string;
}

export interface DecideAcceptanceInput {
  decision: VulnerabilityAcceptanceDecisionKind;
  reason: string;
}

export interface ProposeFalsePositiveInput {
  reason: string;
}

export interface DecideFalsePositiveInput {
  decision: FalsePositiveDecisionKind;
  reason: string;
}

export interface UpdateVulnerabilityPolicyInput {
  criticalDays: number;
  highDays: number;
  mediumDays: number;
  lowDays: number;
  defaultSeverityScale: VulnerabilitySeverityScale;
  closeMissingOnCompleteScan: boolean;
}

export interface VulnerabilityImportPreviewInput {
  source: VulnerabilityImportSource;
  scannerName: string;
  scanComplete: boolean;
  defaultOwnerMemberId?: string | null;
  csv: string;
}

export interface VulnerabilityImportPreviewSummary {
  totalRows: number;
  validRows: number;
  newCount: number;
  updatedCount: number;
  unchangedCount: number;
  errorCount: number;
  missingFromScanCount: number;
  willCloseCount: number;
}

export interface VulnerabilityImportPreviewRow {
  rowNumber: number;
  externalKey: string | null;
  title: string | null;
  severity: VulnerabilitySeverity | null;
  foundAt: string | null;
  computedDueDate: string | null;
  action: VulnerabilityImportRowAction;
  existingId: string | null;
  errors: string[];
}

export interface VulnerabilityImportMissingItem {
  id: string;
  externalKey: string;
  title: string;
  severity: VulnerabilitySeverity;
  status: VulnerabilityEditableStatus;
  dueDate: string;
  willCloseAsFixed: boolean;
}

export interface VulnerabilityImportPreview {
  access: WorkspaceAccess;
  source: VulnerabilityImportSource;
  scannerName: string;
  scanComplete: boolean;
  closeMissingPolicyEnabled: boolean;
  canApply: boolean;
  summary: VulnerabilityImportPreviewSummary;
  rows: VulnerabilityImportPreviewRow[];
  missingFromScan: VulnerabilityImportMissingItem[];
}

export interface VulnerabilityImportApplySummary {
  createdCount: number;
  updatedCount: number;
  unchangedCount: number;
  closedAsFixedCount: number;
}

export interface VulnerabilityImportApplyResult {
  status: 200 | 201;
  access: WorkspaceAccess;
  batchId: string;
  source: VulnerabilityImportSource;
  scannerName: string;
  scanComplete: boolean;
  closeMissingApplied: boolean;
  summary: VulnerabilityImportApplySummary;
  importedAt: string;
}

/** Shared drawer/dialog prop contracts mounted by VulnerabilitiesView, VulnerabilityPeek, and VulnerabilityRecordPage. */

export interface VulnerabilityFormDrawerProps {
  access: WorkspaceAccess;
  vulnerability: Vulnerability | null;
  policy?: VulnerabilityPolicy | null;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (vulnerability: Vulnerability, mode: "create" | "edit") => void;
  onAccessChange: (error?: ApiError) => void;
}

export type VulnerabilityClosureAction =
  | { kind: "fix"; vulnerability: Vulnerability }
  | { kind: "reopen"; vulnerability: Vulnerability }
  | { kind: "propose_acceptance"; vulnerability: Vulnerability }
  | { kind: "decide_acceptance"; vulnerability: Vulnerability; acceptance: VulnerabilityAcceptance }
  | { kind: "propose_false_positive"; vulnerability: Vulnerability }
  | { kind: "decide_false_positive"; vulnerability: Vulnerability; proposal: FalsePositiveProposal }
  | { kind: "change_owner"; vulnerability: Vulnerability }
  | { kind: "change_status"; vulnerability: Vulnerability; nextStatus: VulnerabilityEditableStatus }
  | { kind: "reviewer_selection"; vulnerability: Vulnerability; selections: readonly VulnerabilityReviewerSelection[] };

export interface VulnerabilityClosureDrawersProps {
  access: WorkspaceAccess;
  action: VulnerabilityClosureAction | null;
  onClose: () => void;
  onUpdated: (result: { vulnerability: Vulnerability; detail?: VulnerabilityDetail }) => void;
  onAccessChange: (error?: ApiError) => void;
}

export interface VulnerabilityPolicyDrawerProps {
  access: WorkspaceAccess;
  isOpen: boolean;
  onClose: () => void;
  onSaved?: (policy: VulnerabilityPolicy) => void;
  onAccessChange: (error?: ApiError) => void;
}

export interface VulnerabilityImportDrawerProps {
  access: WorkspaceAccess;
  isOpen: boolean;
  onClose: () => void;
  onImported: (result: VulnerabilityImportApplyResult) => void;
  onAccessChange: (error?: ApiError) => void;
}
