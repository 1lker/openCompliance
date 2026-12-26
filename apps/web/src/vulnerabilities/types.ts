import type { ApiError, WorkspaceAccess } from "../api";
import type { components, paths } from "../generated/schema";

type Schemas = components["schemas"];

export type VulnerabilitySource = Schemas["VulnerabilitySource"];
export type VulnerabilityImportSource = Schemas["VulnerabilityImportSource"];
export type VulnerabilitySeverity = Schemas["VulnerabilitySeverity"];
export type VulnerabilitySeverityScale = Schemas["SeverityScale"];
export type VulnerabilityStatus = Schemas["VulnerabilityStatus"];
export type VulnerabilityEditableStatus = Schemas["EditableVulnerabilityStatus"];
export type VulnerabilityTimeliness = Schemas["VulnerabilityTimeliness"];
export type VulnerabilityClosedTimeliness = Schemas["ClosedTimeliness"];
/** The register's order; every order but `newest` pages by page number instead of the cursor. */
export type VulnerabilitySort = NonNullable<NonNullable<paths["/api/vulnerabilities"]["get"]["parameters"]["query"]>["sort"]>;

export type VulnerabilityAcceptanceState = Schemas["AcceptanceState"];
export type VulnerabilityAcceptanceDecisionKind = Schemas["AcceptanceDecisionKind"];
export type FalsePositiveProposalState = Schemas["FalsePositiveState"];
export type FalsePositiveDecisionKind = Schemas["FalsePositiveDecisionKind"];
export type VulnerabilityImportRowAction = Schemas["ImportRowAction"];

export type ScopeEntryKind = Schemas["VulnerabilityScopeKind"];
export type VulnerabilityScopeRef = Schemas["VulnerabilityScopeRef"];

export type VulnerabilityAcceptanceDecision = Schemas["AcceptanceDecision"];
export type VulnerabilityAcceptance = Schemas["VulnerabilityAcceptance"];
export type FalsePositiveDecision = Schemas["FalsePositiveDecision"];
export type FalsePositiveProposal = Schemas["FalsePositiveProposal"];
export type VulnerabilityHistoryEntry = Schemas["VulnerabilityHistoryEntry"];
export type VulnerabilityReviewerSelection = Schemas["VulnerabilityReviewerSelection"];

export type Vulnerability = Omit<Schemas["Vulnerability"], "description"> & {
  description: string | null;
};

export type KnownExploited = Schemas["KnownExploited"];
/** The public list of exploited vulnerabilities the register is compared with. */
export type ExploitedList = Schemas["ExploitedList"];
export type ExploitLikelihood = Schemas["ExploitLikelihood"];
/** The public EPSS scores the register is compared with. */
export type LikelihoodList = Schemas["LikelihoodList"];

export type VulnerabilitySummary = Schemas["VulnerabilitySummary"];
export type VulnerabilityListPage = Omit<Schemas["VulnerabilityPage"], "vulnerabilities"> & {
  vulnerabilities: Vulnerability[];
};
export type VulnerabilityDetail = Omit<Schemas["VulnerabilityDetail"], "vulnerability"> & {
  vulnerability: Vulnerability;
};
export type VulnerabilityHistoryPage = Schemas["VulnerabilityHistoryPage"];
export type VulnerabilityPolicy = Schemas["VulnerabilityPolicy"];
export type VulnerabilityPolicyResponse = Schemas["VulnerabilityPolicyResponse"];

/** Why a bulk owner or status change left a selected vulnerability as it was. */
export type VulnerabilityBatchSkipReason = Schemas["VulnerabilityBatchSkipReason"];
export type SkippedVulnerability = Schemas["SkippedVulnerability"];
/** What a bulk change did: the vulnerabilities that changed, as they are now, and the ones left as they were. */
export type BulkVulnerabilityResult = {
  status: 200 | 201;
  access: WorkspaceAccess;
  updated: Vulnerability[];
  skipped: SkippedVulnerability[];
};

export type VulnerabilityWriteResult = {
  status: 200 | 201;
  access: WorkspaceAccess;
  vulnerability: Vulnerability;
};

export type VulnerabilityDetailWriteResult = {
  status: 200 | 201;
  detail: VulnerabilityDetail;
};

export interface VulnerabilityListFilters {
  q?: string;
  status?: VulnerabilityStatus;
  severity?: VulnerabilitySeverity;
  source?: VulnerabilitySource;
  timeliness?: VulnerabilityTimeliness;
  /** Whether CISA lists a CVE of the vulnerability as exploited in attacks. */
  exploited?: boolean;
  scopeId?: string;
  ownerMemberId?: string;
  foundFrom?: string;
  foundTo?: string;
  /** An order the address names: left out, a list reads newest first and a register in sections reads its default. */
  sort?: VulnerabilitySort;
  /** Page number (from 1) of a `sort` order; the newest order of an address that names none pages by cursor. */
  page?: number;
}

type WriteEnvelope = "workspaceId" | "memberId" | "requestId";

export type CreateVulnerabilityInput = Omit<Schemas["CreateVulnerability"], WriteEnvelope>;
export type UpdateVulnerabilityInput = Omit<Schemas["UpdateVulnerability"], WriteEnvelope | "expectedUpdatedAt">;
export type FixVulnerabilityInput = Omit<Schemas["FixVulnerability"], WriteEnvelope>;
export type ReopenVulnerabilityInput = Omit<Schemas["ReopenVulnerability"], WriteEnvelope>;
export type ProposeAcceptanceInput = Omit<Schemas["ProposeVulnerabilityAcceptance"], WriteEnvelope>;
export type DecideAcceptanceInput = Omit<Schemas["DecideVulnerabilityAcceptance"], WriteEnvelope>;
export type ProposeFalsePositiveInput = Omit<Schemas["ProposeFalsePositive"], WriteEnvelope>;
export type DecideFalsePositiveInput = Omit<Schemas["DecideFalsePositive"], WriteEnvelope>;
export type UpdateVulnerabilityPolicyInput = Omit<Schemas["UpdateVulnerabilityPolicy"], WriteEnvelope>;
export type VulnerabilityImportPreviewInput = Omit<Schemas["PreviewVulnerabilityImport"], "workspaceId" | "memberId">;

export type VulnerabilityImportPreviewRow = Schemas["VulnerabilityImportPreviewRow"];
export type VulnerabilityImportMissingItem = Schemas["VulnerabilityImportMissingItem"];
export type VulnerabilityImportPreview = Schemas["VulnerabilityImportPreview"];
export type VulnerabilityImportApplyResult = Schemas["VulnerabilityImportResult"] & {
  status: 200 | 201;
};

/** Shared drawer/dialog prop contracts mounted by VulnerabilitiesView, VulnerabilityPeek, and VulnerabilityRecordPage. */

export interface VulnerabilityFormDrawerProps {
  access: WorkspaceAccess;
  vulnerability: Vulnerability | null;
  policy?: VulnerabilityPolicy | null;
  initialSection?: "details" | "references";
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
