import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { RETENTION_RECORD_ID_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import type { PersonRecord } from "../ui/Person";

export type EvidenceRetentionClass =
  | "connector_receipts"
  | "uploaded_documents"
  | "people_records"
  | "activity_log";

export type BlockerKind = components["schemas"]["BlockerKind"];
export type DeletionTrigger = components["schemas"]["DeletionTrigger"];
export type LegalHoldStatusFilter = components["schemas"]["LegalHoldStatusFilter"];
export type RetentionTab = "rules" | "preview" | "holds" | "tombstones";

export type RetentionBlocker = {
  kind: string;
  id: string;
  label: string;
  reason: string;
};

export type RecordRetentionStatusResponse = {
  access: WorkspaceAccess;
  evidenceClass: EvidenceRetentionClass;
  recordId: string;
  retentionDueAt: string | null;
  tombstonedAt: string | null;
  blockers: RetentionBlocker[];
};

export type RetentionRuleSummary = {
  evidenceClass: EvidenceRetentionClass;
  retentionDays: number | null;
  recordCount: number;
  nextDueAt: string | null;
  updatedBy: PersonRecord | null;
  updatedAt: string | null;
};

export type RetentionRunSummary = {
  id: string;
  trigger: DeletionTrigger;
  actor: PersonRecord;
  reason: string | null;
  startedAt: string;
  completedAt: string;
  deletedCount: number;
  heldCount: number;
  summary: Record<string, unknown>;
};

export type RetentionOverviewResponse = {
  access: WorkspaceAccess;
  canConfigureRetention: boolean;
  canManageLegalHolds: boolean;
  rules: RetentionRuleSummary[];
  activeHoldCount: number;
  tombstoneCount: number;
  lastRun: RetentionRunSummary | null;
};

export type RetentionRuleResponse = {
  access: WorkspaceAccess;
  rule: RetentionRuleSummary;
  updatedRecordCount: number;
};

export type RetentionPreviewItem = {
  evidenceClass: EvidenceRetentionClass;
  recordId: string;
  label: string;
  originalDigest: string;
  recordedAt: string;
  retentionDueAt: string;
};

export type RetentionHeldItem = {
  evidenceClass: EvidenceRetentionClass;
  recordId: string;
  label: string;
  recordedAt: string;
  retentionDueAt: string;
  blockers: RetentionBlocker[];
};

export type RetentionPreviewResponse = {
  access: WorkspaceAccess;
  evaluatedAt: string;
  eligibleCount: number;
  heldCount: number;
  eligible: RetentionPreviewItem[];
  held: RetentionHeldItem[];
};

export type RetentionTombstone = {
  id: string;
  evidenceClass: EvidenceRetentionClass;
  recordId: string;
  originalDigest: string;
  recordedAt: string;
  retentionDueAt: string | null;
  deletedAt: string;
  deletedBy: PersonRecord;
  deletionTrigger: DeletionTrigger;
  deletionReason: string;
  dsrRequestId: string | null;
};

export type RetentionRunResponse = {
  access: WorkspaceAccess;
  run: RetentionRunSummary;
  deletedCount: number;
  heldCount: number;
  tombstones: RetentionTombstone[];
};

export type RetentionTombstonePage = {
  access: WorkspaceAccess;
  tombstones: RetentionTombstone[];
  nextBefore: string | null;
};

export type LegalHold = {
  id: string;
  evidenceClass: EvidenceRetentionClass;
  recordId: string | null;
  title: string;
  reason: string;
  placedBy: PersonRecord;
  placedAt: string;
  releasedBy: PersonRecord | null;
  releasedAt: string | null;
  releaseReason: string | null;
};

export type LegalHoldPage = {
  access: WorkspaceAccess;
  canManageLegalHolds: boolean;
  holds: LegalHold[];
  nextBefore: string | null;
};

export type LegalHoldResponse = {
  access: WorkspaceAccess;
  hold: LegalHold;
};

/** Bounds matching the API (`evidence_retention::types`). No default retention period exists. */
export const MIN_RETENTION_DAYS = 1;
/** PostgreSQL signed 32-bit `integer` ceiling (the API validates timestamp representability). */
export const MAX_RETENTION_DAYS = 2_147_483_647;
export const RETENTION_TITLE_MAX = TITLE_MAX;
export const RETENTION_REASON_MAX = TEXT_MAX;
export { RETENTION_RECORD_ID_MAX };
export const SYSTEM_RETENTION_ACTOR = "system:retention-scheduler";
export const SYSTEM_RETENTION_ACTOR_LABEL = "Retention scheduler";

export const EVIDENCE_RETENTION_CLASSES: readonly EvidenceRetentionClass[] = [
  "connector_receipts",
  "uploaded_documents",
  "people_records",
  "activity_log",
];

export const EVIDENCE_CLASS_LABELS: Record<EvidenceRetentionClass, string> = {
  connector_receipts: "Connector receipts",
  uploaded_documents: "Uploaded documents",
  people_records: "People records",
  activity_log: "Activity log",
};

export const EVIDENCE_CLASS_DESCRIPTIONS: Record<EvidenceRetentionClass, string> = {
  connector_receipts: "Automated check results, connector records, and review receipts.",
  uploaded_documents: "Uploaded evidence documents and file versions.",
  people_records: "Deactivated member profiles, directory accounts, HR rosters, code-host identities, and vendor contacts after removal or offboarding.",
  activity_log: "Workspace activity events.",
};

export const BLOCKER_KIND_LABELS: Record<string, string> = {
  control_pin: "Control pin",
  open_engagement: "Open audit engagement",
  open_remediation: "Open remediation task",
  trust_center_publication: "Trust Center publication",
  legal_hold: "Legal hold",
  active_member: "Active workspace member",
};

export const DELETION_TRIGGER_LABELS: Record<DeletionTrigger, string> = {
  schedule: "Scheduled job",
  manual: "Manual run",
  dsr_erasure: "Erasure request",
};

export const LEGAL_HOLD_STATUS_OPTIONS: ReadonlyArray<{ value: LegalHoldStatusFilter; label: string }> = [
  { value: "active", label: "Active holds" },
  { value: "released", label: "Released holds" },
  { value: "all", label: "All holds" },
];

export const EVIDENCE_CLASS_FILTER_OPTIONS: ReadonlyArray<{ value: EvidenceRetentionClass | "all"; label: string }> = [
  { value: "all", label: "All classes" },
  ...EVIDENCE_RETENTION_CLASSES.map((value) => ({ value, label: EVIDENCE_CLASS_LABELS[value] })),
];

export function isEvidenceRetentionClass(value: unknown): value is EvidenceRetentionClass {
  return typeof value === "string" && Object.hasOwn(EVIDENCE_CLASS_LABELS, value);
}

export function evidenceClassLabel(value: string): string {
  return Object.hasOwn(EVIDENCE_CLASS_LABELS, value)
    ? EVIDENCE_CLASS_LABELS[value as EvidenceRetentionClass]
    : value;
}

export function blockerKindLabel(kind: string): string {
  return Object.hasOwn(BLOCKER_KIND_LABELS, kind) ? BLOCKER_KIND_LABELS[kind]! : kind;
}

/** What a record or class with no retention period shows: it is kept until someone deletes it. */
export const KEPT_INDEFINITELY = "Kept indefinitely";

export function formatRetentionDays(days: number): string {
  return days === 1 ? "1 day" : `${days.toLocaleString()} days`;
}

export function formatHolders(blockers: readonly { label: string; reason?: string | null }[]): string {
  return blockers
    .map((blocker) => (blocker.reason ? `${blocker.label} (${blocker.reason})` : blocker.label))
    .join(", ");
}
