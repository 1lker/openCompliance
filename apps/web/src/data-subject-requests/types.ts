import type { WorkspaceAccess } from "../api";
import type { PersonRecord } from "../ui/Person";

export type DsrRightType =
  | "access"
  | "rectification"
  | "erasure"
  | "restriction"
  | "portability"
  | "objection"
  | "automated_decision_review";

export type DsrIntakeChannel =
  | "email"
  | "web_form"
  | "support_ticket"
  | "postal"
  | "verbal"
  | "other";

export type DsrProcessingRole = "controller" | "processor";

export type DsrRequesterType =
  | "customer_user"
  | "employee"
  | "applicant"
  | "prospect"
  | "other";

export type DsrVerificationStatus =
  | "not_needed"
  | "pending"
  | "requested"
  | "verified"
  | "unable_to_verify";

export type DsrQueueState =
  | "on_track"
  | "due_soon"
  | "overdue"
  | "closed_on_time"
  | "closed_late";

export type DsrOutcome =
  | "fulfilled"
  | "partially_fulfilled"
  | "refused"
  | "withdrawn";

export type DsrArt19Status =
  | "not_applicable"
  | "pending"
  | "sent"
  | "impossible_or_disproportionate";

export type DsrSystemExecutionStatus = "pending" | "completed" | "not_applicable";

export type DsrDueSoonSource = "workspace" | "server_env" | "default";

export type DsrSettings = {
  dueSoonDays: number;
  retentionDays: number;
  dueSoonSource: DsrDueSoonSource;
  updatedAt: string | null;
};

export type DsrCounts = {
  total: number;
  open: number;
  onTrack: number;
  dueSoon: number;
  overdue: number;
  closedOnTime: number;
  closedLate: number;
  eligibleForRetention: number;
};

export type DsrRequesterDetails = {
  fullName: string | null;
  contactEmail: string | null;
  contactDetails: string | null;
  identifyingNotes: string | null;
};

export type DsrClockPause = {
  id: string;
  reason: "identity_verification_wait";
  note: string | null;
  pausedOn: string;
  resumedOn: string | null;
  pausedDays: number;
  pausedBy: PersonRecord | null;
  resumedBy: PersonRecord | null;
  createdAt: string;
};

export type DsrWorkflowSteps = {
  intakeDone: boolean;
  verificationDone: boolean;
  assessmentDone: boolean;
  executionDone: boolean;
  deliveryDone: boolean;
};

export type DsrAffectedSystem = {
  scopeEntryId: string;
  name: string;
  kind: string;
  executionStatus: DsrSystemExecutionStatus;
  completedOn: string | null;
  note: string | null;
};

export type DsrAuditEvent = {
  id: string;
  kind: string;
  actor: PersonRecord | null;
  occurredAt: string;
  detail: string | null;
};

export type DataSubjectRequestSummary = {
  id: string;
  requesterRef: string;
  receivedOn: string;
  intakeChannel: DsrIntakeChannel;
  processingRole: DsrProcessingRole;
  requesterType: DsrRequesterType;
  requestTypes: DsrRightType[];
  summary: string;
  ownerMemberId: string | null;
  owner: PersonRecord | null;
  identityVerificationStatus: DsrVerificationStatus;
  initialDueOn: string;
  effectiveDueOn: string;
  extensionApplied: boolean;
  extensionMonths: number;
  clockPaused: boolean;
  totalPausedDays: number;
  queueState: DsrQueueState;
  outcome: DsrOutcome | null;
  respondedOn: string | null;
  answeredLate: boolean;
  closedAt: string | null;
  anonymisedAt: string | null;
  art19Applicable: boolean;
  art19NoticeStatus: DsrArt19Status;
  createdAt: string;
  updatedAt: string;
};

export type DataSubjectRequestDetail = DataSubjectRequestSummary & {
  identityVerificationMethod: string | null;
  identityVerifiedOn: string | null;
  extensionReason: string | null;
  extensionNotifiedOn: string | null;
  extendedDueOn: string | null;
  deadlineRuleSummary: string;
  pauses: DsrClockPause[];
  activePause: DsrClockPause | null;
  steps: DsrWorkflowSteps;
  art19RecipientsNote: string | null;
  art19NotifiedOn: string | null;
  thirdPartyRightsRedacted: boolean;
  refusalReason: string | null;
  refusalLegalBasis: string | null;
  responseEvidenceRef: string | null;
  effectiveDueOnAtClose: string | null;
  closedBy: PersonRecord | null;
  anonymisedBy: PersonRecord | null;
  createdBy: PersonRecord | null;
  updatedBy: PersonRecord | null;
  affectedSystems: DsrAffectedSystem[];
  selectedEngagementIds: string[];
  events: DsrAuditEvent[];
  /** Omitted whenever caller lacks privacy:workspace or when anonymised/empty. */
  requesterDetails?: DsrRequesterDetails | null;
};

export type DataSubjectRequestPage = {
  access: WorkspaceAccess;
  canReadRequesterDetails: boolean;
  canManage: boolean;
  settings: DsrSettings;
  counts: DsrCounts;
  requests: DataSubjectRequestSummary[];
  total: number;
  nextBefore: string | null;
};

export type DataSubjectRequestDetailResponse = {
  access: WorkspaceAccess;
  canReadRequesterDetails: boolean;
  canManage: boolean;
  settings: DsrSettings;
  request: DataSubjectRequestDetail;
};

export type DsrRequesterResponse = {
  access: WorkspaceAccess;
  dsrId: string;
  requesterRef: string;
  anonymisedAt: string | null;
  requesterDetails: DsrRequesterDetails | null;
};

export type DsrRetentionRunResponse = {
  access: WorkspaceAccess;
  retentionDays: number;
  cutoffDate: string;
  anonymisedCount: number;
  anonymisedIds: string[];
};

export type DsrSettingsResponse = {
  access: WorkspaceAccess;
  settings: DsrSettings;
};

export type DsrTimelinessSummary = {
  totalRequests: number;
  openRequests: number;
  onTrack: number;
  dueSoon: number;
  overdue: number;
  closedOnTime: number;
  closedLate: number;
  extendedCount: number;
  pausedCount: number;
  anonymisedCount: number;
  byRightType?: Record<string, number>;
  byOutcome?: Record<string, number>;
};

export type DsrExportRow = {
  id: string;
  requesterRef: string;
  receivedOn: string;
  intakeChannel: DsrIntakeChannel;
  processingRole: DsrProcessingRole;
  requesterType: DsrRequesterType;
  requestTypes: DsrRightType[];
  identityVerificationStatus: DsrVerificationStatus;
  initialDueOn: string;
  effectiveDueOn: string;
  extensionApplied: boolean;
  extensionMonths: number;
  extensionNotifiedOn: string | null;
  totalPausedDays: number;
  queueState: DsrQueueState;
  outcome: DsrOutcome | null;
  respondedOn: string | null;
  answeredLate: boolean;
  closedAt: string | null;
  anonymisedAt: string | null;
  art19Applicable: boolean;
  art19NoticeStatus: DsrArt19Status;
  responseEvidenceRef: string | null;
};

export type DsrPeriodExport = {
  formatVersion: number;
  pseudonymisedOnly: boolean;
  workspaceId: string;
  periodFrom: string;
  periodUntil: string;
  exportedAt: string;
  timelinessSummary: DsrTimelinessSummary;
  rows: DsrExportRow[];
  /** Extracted from Content-Disposition or generated client-side for download. */
  fileName: string;
  /** Raw JSON string returned by the server, kept for faithful download and digest display. */
  rawJson: string;
};

export type CreateDsrInput = {
  requesterRef?: string | null;
  receivedOn: string;
  intakeChannel: DsrIntakeChannel;
  processingRole: DsrProcessingRole;
  requesterType: DsrRequesterType;
  requestTypes: DsrRightType[];
  summary: string;
  ownerMemberId: string;
  identityVerificationStatus?: DsrVerificationStatus;
  identityVerificationMethod?: string | null;
  affectedSystemIds?: string[];
  requesterDetails?: Partial<DsrRequesterDetails> | null;
};

export type UpdateDsrInput = {
  intakeChannel: DsrIntakeChannel;
  processingRole: DsrProcessingRole;
  requesterType: DsrRequesterType;
  requestTypes: DsrRightType[];
  summary: string;
  ownerMemberId: string;
  affectedSystemIds: string[];
  requesterDetails?: Partial<DsrRequesterDetails> | null;
};

export type ChangeDsrOwnerInput = {
  ownerMemberId: string;
};

export type UpdateDsrIdentityInput = {
  status: DsrVerificationStatus;
  method?: string | null;
  verifiedOn?: string | null;
};

export type PauseDsrClockInput = {
  reason: "identity_verification_wait";
  pausedOn: string;
  note?: string | null;
};

export type ResumeDsrClockInput = {
  resumedOn: string;
};

export type ExtendDsrDeadlineInput = {
  additionalMonths: 1 | 2;
  extensionReason?: string;
  extensionNotifiedOn?: string;
};

export type UpdateDsrWorkflowInput = {
  intakeDone?: boolean;
  verificationDone?: boolean;
  assessmentDone?: boolean;
  executionDone?: boolean;
  deliveryDone?: boolean;
  art19NoticeStatus?: DsrArt19Status;
  art19RecipientsNote?: string | null;
  art19NotifiedOn?: string | null;
  thirdPartyRightsRedacted?: boolean;
  systemUpdates?: Array<{
    scopeEntryId: string;
    executionStatus: DsrSystemExecutionStatus;
    completedOn?: string | null;
    note?: string | null;
  }>;
};

export type RecordDsrResponseInput = {
  outcome: DsrOutcome;
  respondedOn: string;
  refusalReason?: string | null;
  refusalLegalBasis?: string | null;
  responseEvidenceRef?: string | null;
  art19NoticeStatus?: DsrArt19Status;
  art19RecipientsNote?: string | null;
  art19NotifiedOn?: string | null;
  thirdPartyRightsRedacted?: boolean;
};

export type UpdateDsrSettingsInput = {
  dueSoonDays: number;
  retentionDays: number;
};

export type ExportDsrInput = {
  periodFrom: string;
  periodUntil: string;
};

export type DsrListFilters = {
  search: string;
  queueState: DsrQueueState | "";
  requestType: DsrRightType | "";
  verificationStatus: DsrVerificationStatus | "";
  outcome: DsrOutcome | "";
};

export type DsrDetailTab = "overview" | "workflow" | "audit";

export type DsrRoute = DsrListFilters & {
  before: string | null;
  peekId: string | null;
  requestId: string | null;
  tab: DsrDetailTab;
  openNew: boolean;
};
