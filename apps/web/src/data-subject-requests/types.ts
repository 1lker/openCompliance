import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import type { PersonRecord } from "../ui/Person";

type Schemas = components["schemas"];

export type DsrRightType = Schemas["DsrRightType"];
export type DsrIntakeChannel = Schemas["DsrIntakeChannel"];
export type DsrProcessingRole = Schemas["DsrProcessingRole"];
export type DsrRequesterType = Schemas["DsrRequesterType"];
export type DsrVerificationStatus = Schemas["DsrVerificationStatus"];
export type DsrQueueState = Schemas["DsrQueueState"];
export type DsrOutcome = Schemas["DsrOutcome"];
export type DsrArt19Status = Schemas["DsrArt19Status"];
export type DsrSystemExecutionStatus = Schemas["DsrSystemExecutionStatus"];
export type DsrEventKind = Schemas["DsrEventKind"];
export type DsrSettings = Schemas["DsrSettings"];
export type DsrCounts = Schemas["DsrQueueCounts"];
export type DsrWorkflowSteps = Schemas["DsrWorkflowSteps"];
export type DsrSystemRemediationTask = Omit<Schemas["FindingRemediation"], "owner"> & {
  owner: PersonRecord | null;
};
export type DsrAffectedSystem = Omit<Schemas["DsrAffectedSystem"], "remediationTask"> & {
  remediationTask?: DsrSystemRemediationTask | null;
};
export type DsrTimelinessSummary = Schemas["DsrTimelinessSummary"];
export type DsrExportRow = Schemas["DsrExportRow"];
export type DsrEvidenceClass = Schemas["EvidenceRetentionClass"];
export type DsrRetentionBlocker = Schemas["RetentionBlocker"];
export type DsrErasureBlockedItem = Schemas["DsrErasureBlockedItem"];
export type DsrKeptAccount = Schemas["DsrKeptAccount"];
export type DsrErasureTombstone = Omit<Schemas["RetentionTombstone"], "deletedBy"> & {
  deletedBy: PersonRecord | null;
};
export type DsrErasureRetainedItem = Omit<Schemas["DsrErasureRetainedItem"], "recordedBy"> & {
  recordedBy: PersonRecord | null;
};
export type DsrErasureResultResponse = Omit<
  Schemas["DsrErasureResultResponse"],
  "access" | "tombstones" | "retainedItems"
> & {
  access: WorkspaceAccess;
  tombstones: DsrErasureTombstone[];
  retainedItems: DsrErasureRetainedItem[];
};
export type ExecuteDsrErasureInput = Omit<
  Schemas["ExecuteDsrErasureRequest"],
  "workspaceId" | "memberId" | "requestId"
>;

export type DsrRequesterDetails = Omit<Schemas["RequesterDetails"], "updatedAt"> & {
  updatedAt?: string;
};

export type DsrClockPause = Omit<Schemas["DsrClockPause"], "pausedDays" | "pausedBy" | "resumedBy"> & {
  pausedDays: number;
  pausedBy: PersonRecord | null;
  resumedBy: PersonRecord | null;
};

export type DsrAuditEvent = Omit<Schemas["DsrAuditEvent"], "actor" | "detail"> & {
  actor: PersonRecord | null;
  /** Structured details are formatted in the active language when the event renders. */
  detail: unknown;
};

export type DataSubjectRequestSummary = Omit<Schemas["DataSubjectRequestSummary"], "owner" | "ownerMemberId"> & {
  ownerMemberId: string | null;
  owner: PersonRecord | null;
};

export type DataSubjectRequestDetail = DataSubjectRequestSummary & Omit<
  Schemas["DataSubjectRequestDetail"],
  | keyof Schemas["DataSubjectRequestSummary"]
  | "activePause"
  | "pauses"
  | "events"
  | "affectedSystems"
  | "acceptedAt"
  | "acceptedBy"
  | "closedBy"
  | "anonymisedBy"
  | "createdBy"
  | "updatedBy"
  | "requesterDetails"
  | "erasureTombstones"
  | "erasureRetainedItems"
  | "erasureKeptAccounts"
  | "erasureKeptCount"
> & {
  activePause: DsrClockPause | null;
  pauses: DsrClockPause[];
  events: DsrAuditEvent[];
  affectedSystems: DsrAffectedSystem[];
  acceptedAt?: string | null;
  acceptedBy?: PersonRecord | null;
  closedBy: PersonRecord | null;
  anonymisedBy: PersonRecord | null;
  createdBy: PersonRecord | null;
  updatedBy: PersonRecord | null;
  /** Omitted whenever caller lacks privacy:workspace or when anonymised/empty. */
  requesterDetails?: DsrRequesterDetails | null;
  erasureTombstones?: DsrErasureTombstone[];
  erasureRetainedItems?: DsrErasureRetainedItem[];
  /** Accounts an erasure kept because somebody else has the same email address. */
  erasureKeptAccounts: DsrKeptAccount[];
  /** Also for whoever may not see which. */
  erasureKeptCount: number;
};

export type DataSubjectRequestPage = Omit<Schemas["DataSubjectRequestPage"], "access" | "requests"> & {
  access: WorkspaceAccess;
  requests: DataSubjectRequestSummary[];
};

export type DataSubjectRequestDetailResponse = Omit<
  Schemas["DataSubjectRequestDetailResponse"],
  "access" | "request"
> & {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
};

export type DsrEventPage = Omit<Schemas["DsrEventPage"], "access" | "events"> & {
  access: WorkspaceAccess;
  events: DsrAuditEvent[];
};

export type DsrRetentionRunResponse = Omit<Schemas["DsrRetentionRunResult"], "access"> & {
  access: WorkspaceAccess;
};

export type DsrSettingsResponse = Omit<Schemas["DsrSettingsResponse"], "access"> & {
  access: WorkspaceAccess;
};

export type DsrPeriodExport = Schemas["DsrPeriodExport"] & {
  /** Extracted from Content-Disposition or generated client-side for download. */
  fileName: string;
  /** Raw JSON string returned by the server, kept for faithful download and digest display. */
  rawJson: string;
};

export type CreateDsrInput = Omit<Schemas["CreateDataSubjectRequest"], "workspaceId" | "memberId" | "requestId">;
export type UpdateDsrInput = Omit<Schemas["UpdateDataSubjectRequest"], "workspaceId" | "memberId">;
export type ChangeDsrOwnerInput = Omit<Schemas["ChangeDsrOwner"], "workspaceId" | "memberId">;
export type UpdateDsrIdentityInput = Omit<Schemas["UpdateDsrIdentity"], "workspaceId" | "memberId">;
export type PauseDsrClockInput = Omit<Schemas["PauseDsrClock"], "workspaceId" | "memberId">;
export type ResumeDsrClockInput = Omit<Schemas["ResumeDsrClock"], "workspaceId" | "memberId">;
export type ExtendDsrDeadlineInput = Omit<
  Schemas["ExtendDsrDeadline"],
  "workspaceId" | "memberId" | "additionalMonths"
> & {
  additionalMonths: 1 | 2;
};
export type UpdateDsrWorkflowInput = Omit<Schemas["UpdateDsrWorkflow"], "workspaceId" | "memberId">;
export type AcceptDsrInput = Omit<Schemas["AcceptDataSubjectRequest"], "workspaceId" | "memberId" | "requestId">;
export type ReassignDsrSystemTaskOwnerInput = Omit<Schemas["ReassignDsrSystemTaskOwner"], "workspaceId" | "memberId">;
export type RecordDsrResponseInput = Omit<Schemas["RecordDsrResponse"], "workspaceId" | "memberId">;
export type UpdateDsrSettingsInput = Omit<Schemas["UpdateDsrSettings"], "workspaceId" | "memberId">;
export type ExportDsrInput = Omit<Schemas["ExportDsrRequest"], "workspaceId" | "memberId">;

export type DsrListFilters = {
  search: string;
  queueState: DsrQueueState | "";
  requestType: DsrRightType | "";
  verificationStatus: DsrVerificationStatus | "";
  outcome: DsrOutcome | "";
};

export type DsrDetailTab = "overview" | "workflow" | "audit";

export type DsrRoute = DsrListFilters & {
  /** Page number, from 1. */
  page: number;
  peekId: string | null;
  requestId: string | null;
  tab: DsrDetailTab;
  openNew: boolean;
};
