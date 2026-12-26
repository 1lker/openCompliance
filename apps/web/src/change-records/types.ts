import type { ApiError, WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import type { PersonRecord } from "../ui/Person";

export type ChangeType = "standard" | "normal" | "emergency";

/** The categories the API accepts, read from its generated contract so a category the server adds or drops fails the build here. */
export type ChangeCategory = components["schemas"]["ChangeCategory"];

export type ChangeState =
  | "draft"
  | "awaiting_approval"
  | "approved"
  | "implemented"
  | "implemented_without_approval"
  | "closed"
  | "not_carried_out"
  | "rejected";

export type ChangeOutcome = "successful" | "rolled_back" | "failed";

export type ChangeSource = "manual" | "csv_import" | "automation_api";

/** Whose approved changes without a recorded implementation, by the scopes of My work. */
export type ChangeWork = components["schemas"]["ChangeWork"];

/** The groups of My work those changes stand in. */
export type ChangeWorkState = components["schemas"]["ChangeWorkState"];

/** The register's order. The API also accepts a cursor for `newest`; the register pages every order by number. */
export type ChangeSort = "needs_action" | "newest" | "title_asc" | "title_desc" | "date_desc" | "date_asc";

export type EmergencyApprovalStatus =
  | "not_applicable"
  | "pending"
  | "overdue"
  | "approved"
  | "approved_on_time"
  | "approved_late"
  | "rejected";

export type ChangeHistoryAction =
  | "created"
  | "edited"
  | "submitted"
  | "returned_to_draft"
  | "approved"
  | "rejected"
  | "implemented"
  | "implemented_without_approval"
  | "closed"
  | "closed_without_approval"
  | "not_carried_out"
  | "imported"
  | "api_recorded";

export type ChangeSystemKind = "system" | "entity" | "environment";

export type ChangeRecord = {
  id: string;
  title: string;
  description: string;
  systemScopeEntryId: string | null;
  systemName: string | null;
  systemKind: ChangeSystemKind | null;
  category: ChangeCategory;
  changeType: ChangeType;
  state: ChangeState;
  implementedWithoutApproval: boolean;
  requesterMemberId: string;
  viewerIsIndependent?: boolean;
  independentApproverAvailable?: boolean;
  requester: PersonRecord | null;
  plannedAt: string | null;
  actualAt: string | null;
  riskImpactNote: string | null;
  testingNote: string | null;
  rollbackPlan: string | null;
  linkedTicketRef: string | null;
  checklist: boolean[];
  source: ChangeSource;
  sourceName: string | null;
  importedAt: string | null;
  externalRef: string | null;
  submittedAt: string | null;
  submittedBy: PersonRecord | null;
  approvedAt: string | null;
  approvedBy: PersonRecord | null;
  approvalNote: string | null;
  rejectedAt: string | null;
  rejectedBy: PersonRecord | null;
  rejectionReason: string | null;
  implementedAt: string | null;
  implementedBy: PersonRecord | null;
  outcome: ChangeOutcome | null;
  implementationNotes: string | null;
  closedAt: string | null;
  closedBy: PersonRecord | null;
  closureNote: string | null;
  emergencyApprovalWindowHours: number | null;
  emergencyApprovalDueAt: string | null;
  emergencyApprovalStatus: EmergencyApprovalStatus;
  evidenceDocumentCount: number;
  createdAt: string;
  updatedAt: string;
}

export type ChangeSettings = {
  emergencyApprovalWindowHours: number | null;
  updatedAt: string | null;
  updatedBy: PersonRecord | null;
}

export type ChangeSystemChoice = {
  id: string;
  name: string;
  kind: ChangeSystemKind;
}

export type ChangeEvidenceDocument = {
  documentId: string;
  title?: string;
  classification: string;
  fileName: string | null;
  version: number;
  digest: string | null;
  linkedAt: string;
  linkedBy: PersonRecord | null;
}

export type ChangeHistoryEvent = {
  id: string;
  action: ChangeHistoryAction;
  actor: PersonRecord | null;
  occurredAt: string;
  fromState: ChangeState | null;
  toState: ChangeState | null;
  note: string | null;
}

export interface ChangeRecordDetail {
  change: ChangeRecord;
  evidenceDocuments: ChangeEvidenceDocument[];
  history: ChangeHistoryEvent[];
  nextHistoryBefore: string | null;
}

export interface ChangeListPage {
  changes: ChangeRecord[];
  total: number;
  /** Names the approved changes the filters match; null when they cannot be ended from this list. */
  matchingDigest: string | null;
  nextAfter: string | null;
  /** Whether another page follows under the period, filters and order. */
  hasMore: boolean;
  settings: ChangeSettings;
}

/** The approved changes a list matched when it was read. */
export interface MatchingChanges {
  digest: string;
  count: number;
}

export interface ChangeListFilters {
  q?: string;
  from?: string;
  to?: string;
  state?: ChangeState | null;
  changeType?: ChangeType | null;
  category?: ChangeCategory | null;
  systemId?: string | null;
  source?: ChangeSource | null;
  work?: ChangeWork | null;
  workState?: ChangeWorkState | null;
  sort?: ChangeSort;
  /** Page number, from 1, in every order. */
  page?: number;
}

export interface CreateChangeInput {
  requestId: string;
  title: string;
  description: string;
  systemScopeEntryId?: string | null;
  category: ChangeCategory;
  changeType: ChangeType;
  plannedAt?: string | null;
  riskImpactNote?: string | null;
  testingNote?: string | null;
  rollbackPlan?: string | null;
  linkedTicketRef?: string | null;
  checklist?: boolean[];
  submit?: boolean;
}

export interface UpdateChangeInput {
  title: string;
  description: string;
  systemScopeEntryId?: string | null;
  category: ChangeCategory;
  changeType: ChangeType;
  plannedAt?: string | null;
  riskImpactNote?: string | null;
  testingNote?: string | null;
  rollbackPlan?: string | null;
  linkedTicketRef?: string | null;
  checklist?: boolean[];
}

export interface ImplementChangeInput {
  requestId: string;
  actualAt: string;
  outcome: ChangeOutcome;
  notes?: string | null;
  evidenceDocumentIds?: string[];
}

export type CsvImportRowStatus = "new" | "duplicate" | "invalid";

export type CsvImportPreviewRow = {
  rowNumber: number;
  status: CsvImportRowStatus;
  title: string | null;
  category: ChangeCategory | null;
  changeType: ChangeType | null;
  externalRef: string | null;
  systemName: string | null;
  existingChangeId: string | null;
  error: string | null;
}

export interface CsvImportPreviewSummary {
  totalRows: number;
  newCount: number;
  duplicateCount: number;
  invalidCount: number;
}

export interface CsvImportPreviewResult {
  sourceName: string;
  summary: CsvImportPreviewSummary;
  rows: CsvImportPreviewRow[];
}

export interface CsvImportResult {
  importId: string;
  sourceName: string;
  importedAt: string;
  totalRows: number;
  createdCount: number;
  duplicateCount: number;
  createdChangeIds: string[];
}

export interface ChangeRecordFormDrawerProps {
  isOpen: boolean;
  access: WorkspaceAccess;
  record?: ChangeRecord | null;
  onClose: () => void;
  onSaved: (record: ChangeRecord, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}

export interface ChangeActionDialogProps {
  isOpen: boolean;
  access: WorkspaceAccess;
  record: ChangeRecord | null;
  onClose: () => void;
  onSaved: (record: ChangeRecord, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}

/** Submitting, approving or rejecting a change, which the server refuses when the record changed after the dialog opened. */
export interface ChangeDecisionDialogProps extends ChangeActionDialogProps {
  /** The record changed since the dialog opened: reads it again beneath the dialog. */
  onStale: (changeId: string) => void;
}

export interface CloseChangeDialogProps extends ChangeActionDialogProps {
  /** True when confirmed that no other active approver exists in the workspace for this requester. */
  allowSoloEmergencyClose?: boolean;
  /** Called if closing receives `emergency_approval_required` so cached approver presence is rechecked. */
  onApproverChange?: () => void;
}

export interface EmergencyWindowSettingDialogProps {
  isOpen: boolean;
  access: WorkspaceAccess;
  settings: ChangeSettings | null;
  onClose: () => void;
  onSaved: (settings: ChangeSettings, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}

export interface ChangeImplementationDrawerProps {
  isOpen: boolean;
  access: WorkspaceAccess;
  record: ChangeRecord | null;
  onClose: () => void;
  onSaved: (record: ChangeRecord, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}

export interface ChangeCsvImportDrawerProps {
  isOpen: boolean;
  access: WorkspaceAccess;
  onClose: () => void;
  onImported: (result: CsvImportResult, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}
