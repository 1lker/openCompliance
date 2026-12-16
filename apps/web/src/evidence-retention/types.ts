import { formatNumber } from "../i18n";
import { translate } from "../i18n/workspaceAdmin";
import english from "../i18n/en/workspace-admin.json";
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
// Keep the string exports used by Activity and Documents until those callers migrate.
export const SYSTEM_RETENTION_ACTOR_LABEL = english.retention.scheduler;
export const KEPT_INDEFINITELY = english.retention.kept;

export const EVIDENCE_RETENTION_CLASSES: readonly EvidenceRetentionClass[] = [
  "connector_receipts",
  "uploaded_documents",
  "people_records",
  "activity_log",
];

export const EVIDENCE_CLASS_LABELS: Record<EvidenceRetentionClass, string> = {
  get connector_receipts() { return translate("retention.classes.connector_receipts"); },
  get uploaded_documents() { return translate("retention.classes.uploaded_documents"); },
  get people_records() { return translate("retention.classes.people_records"); },
  get activity_log() { return translate("retention.classes.activity_log"); },
};

export function isEvidenceRetentionClass(value: unknown): value is EvidenceRetentionClass {
  return typeof value === "string" && Object.hasOwn(EVIDENCE_CLASS_LABELS, value);
}

export function evidenceClassLabel(value: string): string {
  return Object.hasOwn(EVIDENCE_CLASS_LABELS, value)
    ? EVIDENCE_CLASS_LABELS[value as EvidenceRetentionClass]
    : value;
}

export function blockerKindLabel(kind: string): string {
  return translate(`retention.blockerKind.${kind}`, { defaultValue: kind });
}

// The API supplies fixed explanations for system blockers. Hold reasons are workspace text.
export function blockerReason({ kind, reason }: RetentionBlocker): string {
  if (kind === "legal_hold") return reason;
  const key = Object.entries(english.retention.blockerReasons).find(([, message]) => message === reason)?.[0];
  return key ? translate(`retention.blockerReasons.${key}`) : reason;
}

export function blockerLabel({ kind, id, label }: RetentionBlocker): string {
  if (kind === "active_member") {
    if (label === english.retention.blockerKind.active_member) return blockerKindLabel(kind);
    if (label === english.retention.preview.expectedAdmin) return translate("retention.preview.expectedAdmin");
  }
  if (kind === "open_remediation") {
    const prefix = english.retention.preview.remediation.split("{{title}}")[0];
    if (prefix && label.startsWith(prefix)) {
      return translate("retention.preview.remediation", { title: label.slice(prefix.length) });
    }
    if (label === english.retention.preview.remediationId.replace("{{id}}", id)) {
      return translate("retention.preview.remediationId", { id });
    }
  }
  return label;
}

export function formatRetentionDays(days: number): string {
  return translate("retention.days", { count: days, value: formatNumber(days) });
}

export function formatHolders(blockers: readonly { label: string; reason?: string | null }[]): string {
  return blockers
    .map(({ label, reason }) => reason ? translate("retention.holderReason", { label, reason }) : label)
    .join(", ");
}
