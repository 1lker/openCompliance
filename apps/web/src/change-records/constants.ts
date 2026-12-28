import type { TimelineEntryProps } from "../ui/layout";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import type {
  ChangeCategory,
  ChangeHistoryAction,
  ChangeOutcome,
  ChangeRecord,
  ChangeSource,
  ChangeState,
  ChangeSystemKind,
  ChangeType,
  ChangeWork,
  ChangeWorkState,
  EmergencyApprovalStatus,
} from "./types";

/** Plain 404 / not_found messages for change-record actions that do not target an existing record. */
export const CHANGE_ACTION_NOT_FOUND_KEYS = {
  create: "changes.createUnavailable",
  csvPreview: "changes.previewUnavailable",
  csvImport: "changes.importUnavailable",
  emergencyWindow: "changes.windowUnavailable",
} as const;

export const EMERGENCY_WINDOW_MIN_HOURS = 1;

/** Field length limits mirroring main's `control_register::TITLE_MAX` and `TEXT_MAX`. */
export const CHANGE_TITLE_MAX = TITLE_MAX;
export const CHANGE_TEXT_MAX = TEXT_MAX;
export const CHANGE_TICKET_MAX = TITLE_MAX;
export const CHANGE_SOURCE_NAME_MAX = TITLE_MAX;

export const CHANGE_TYPES: readonly ChangeType[] = ["standard", "normal", "emergency"];

export const CHANGE_TYPE_LABEL_KEYS: Record<ChangeType, string> = {
  standard: "changes.standard",
  normal: "changes.normal",
  emergency: "changes.emergency",
};

export const CHANGE_TYPE_DESCRIPTION_KEYS: Record<ChangeType, string> = {
  standard: "changes.standardHelp",
  normal: "changes.normalHelp",
  emergency: "changes.emergencyTypeHelp",
};

/** Exact category titles from the 5 Dec non-code change management playbook. */
export const CHANGE_CATEGORY_LABEL_KEYS: Record<ChangeCategory, string> = {
  "cloud-console-and-iam": "changes.cloudCategory",
  "idp-and-sso-policies": "changes.identityCategory",
  "saas-security-configuration": "changes.saasCategory",
  "dns-tls-and-email-auth": "changes.dnsCategory",
  "production-database-manual": "changes.databaseCategory",
  "endpoint-mdm-and-edr-policies": "changes.endpointCategory",
};

/** Every category, in the order of its labels: `CHANGE_CATEGORY_LABEL_KEYS` has to name each category of the generated type, so this list cannot drift from the API. */
export const CHANGE_CATEGORIES: readonly ChangeCategory[] = Object.keys(CHANGE_CATEGORY_LABEL_KEYS) as ChangeCategory[];

/** Concise column labels for dense register tables so rows stay scannable. */
export const CHANGE_CATEGORY_SHORT_LABEL_KEYS: Record<ChangeCategory, string> = {
  "cloud-console-and-iam": "changes.cloudShort",
  "idp-and-sso-policies": "changes.identityShort",
  "saas-security-configuration": "changes.saasShort",
  "dns-tls-and-email-auth": "changes.dnsShort",
  "production-database-manual": "changes.databaseShort",
  "endpoint-mdm-and-edr-policies": "changes.endpointShort",
};

export const CHANGE_STATES: readonly ChangeState[] = [
  "draft",
  "awaiting_approval",
  "approved",
  "implemented",
  "implemented_without_approval",
  "closed",
  "not_carried_out",
  "rejected",
];

export const CHANGE_STATE_LABEL_KEYS: Record<ChangeState, string> = {
  draft: "changes.draft",
  awaiting_approval: "changes.awaitingApproval",
  approved: "changes.approved",
  implemented: "changes.implemented",
  implemented_without_approval: "changes.implementedWithoutApproval",
  closed: "changes.closed",
  not_carried_out: "changes.notCarriedOut",
  rejected: "changes.rejected",
};

export const CHANGE_OUTCOMES: readonly ChangeOutcome[] = ["successful", "rolled_back", "failed"];

export const CHANGE_OUTCOME_LABEL_KEYS: Record<ChangeOutcome, string> = {
  successful: "changes.successful",
  rolled_back: "changes.rolledBack",
  failed: "changes.failed",
};

export const CHANGE_SOURCES: readonly ChangeSource[] = ["manual", "csv_import", "automation_api"];

export const CHANGE_SOURCE_LABEL_KEYS: Record<ChangeSource, string> = {
  manual: "changes.manual",
  csv_import: "changes.csvImport",
  automation_api: "changes.automationApi",
};

export const EMERGENCY_APPROVAL_STATUS_LABEL_KEYS: Record<EmergencyApprovalStatus, string> = {
  not_applicable: "changes.notApplicable",
  pending: "changes.waitingForReview",
  overdue: "changes.approvalOverdue",
  approved: "changes.approved",
  approved_on_time: "changes.approvedOnTime",
  approved_late: "changes.approvedLate",
  rejected: "changes.followUpRejected",
};

export const CHANGE_HISTORY_ACTION_LABEL_KEYS: Record<ChangeHistoryAction, string> = {
  created: "changes.createdRecord",
  edited: "changes.updatedDetails",
  submitted: "changes.submitted",
  returned_to_draft: "changes.returned",
  approved: "changes.approvedChange",
  rejected: "changes.rejectedChange",
  implemented: "changes.recordedImplementation",
  implemented_without_approval: "changes.implementedWithoutApproval",
  closed: "changes.closedChange",
  closed_without_approval: "changes.closedWithoutApproval",
  not_carried_out: "changes.notCarriedOut",
  imported: "changes.importedCsv",
  api_recorded: "changes.recordedApi",
};

/** The sign of each event on a change's history. */
export const CHANGE_HISTORY_ACTION_SIGNS: Record<ChangeHistoryAction, Pick<TimelineEntryProps, "icon" | "tone">> = {
  created: { icon: "oc:add" },
  edited: { icon: "oc:draft" },
  submitted: { icon: "oc:sent" },
  returned_to_draft: { icon: "oc:withdrawn", tone: "warning" },
  approved: { icon: "oc:approved", tone: "success" },
  rejected: { icon: "oc:revoked", tone: "error" },
  implemented: { icon: "oc:statusOn", tone: "success" },
  implemented_without_approval: { icon: "oc:needsAttention", tone: "warning" },
  closed: { icon: "oc:statusOn", tone: "success" },
  closed_without_approval: { icon: "oc:needsAttention", tone: "warning" },
  not_carried_out: { icon: "oc:withdrawn" },
  imported: { icon: "oc:add" },
  api_recorded: { icon: "oc:add" },
};

export const CHANGE_SYSTEM_KIND_LABEL_KEYS: Record<ChangeSystemKind, string> = {
  system: "changes.system",
  entity: "changes.entity",
  environment: "changes.environment",
};

/**
 * Six-step change management checklist. Steps 1–3 derive from the recorded fields
 * (title, description and affected system when the workspace has in-scope systems;
 * risk/impact note; testing note and rollback plan);
 * steps 4–6 reflect recorded approval, implementation and closure stages on the record.
 */
export const CHANGE_CHECKLIST_KEYS: readonly string[] = [
  "changes.checklistStep1",
  "changes.checklistStep2",
  "changes.checklistStep3",
  "changes.checklistStep4",
  "changes.checklistStep5",
  "changes.checklistStep6",
];

/** Whether a standard change stands on its standing approval: it has one once it left its draft. */
export function isPreApproved(record: Pick<ChangeRecord, "changeType" | "state">): boolean {
  return record.changeType === "standard"
    && (record.state === "approved" || record.state === "implemented" || record.state === "closed" || record.state === "not_carried_out");
}

/**
 * Derives the effective 6-step checklist state for a change record:
 * - Step 1 is complete when title, description and affected system are recorded (or title and
 *   description alone when the workspace has no in-scope systems, matching SQL derivation).
 * - Step 2 is complete when a risk and impact note is recorded.
 * - Step 3 is complete when both testing note and rollback plan are recorded.
 * - Step 4 is complete once an approval is recorded (or for a pre-approved standard change).
 * - Step 5 is complete once implementation is recorded.
 * - Step 6 is complete once the change record is closed.
 */
export function effectiveChecklist(
  record: Pick<
    ChangeRecord,
    | "title"
    | "description"
    | "systemScopeEntryId"
    | "checklist"
    | "riskImpactNote"
    | "testingNote"
    | "rollbackPlan"
    | "changeType"
    | "state"
    | "approvedAt"
    | "implementedAt"
    | "closedAt"
  >,
  hasInScopeSystems?: boolean,
): boolean[] {
  const hasSystem = Boolean(record.systemScopeEntryId?.trim());
  const systemRecordedOrExempt = hasInScopeSystems !== undefined
    ? hasSystem || !hasInScopeSystems
    : hasSystem || Boolean(record.checklist?.[0]);
  const basicsRecorded = record.title.trim().length > 0
    && record.description.trim().length > 0
    && systemRecordedOrExempt;
  const riskImpactRecorded = Boolean(record.riskImpactNote?.trim());
  const testingAndRollbackRecorded = Boolean(record.testingNote?.trim()) && Boolean(record.rollbackPlan?.trim());
  const approved = record.approvedAt !== null || isPreApproved(record);
  const implemented = record.implementedAt !== null;
  const closed = record.state !== "not_carried_out" && (record.closedAt !== null || record.state === "closed");
  return [
    basicsRecorded,
    riskImpactRecorded,
    testingAndRollbackRecorded,
    approved,
    implemented,
    closed,
  ];
}

export const CHANGE_WORK: readonly ChangeWork[] = ["mine", "everyone", "no_owner"];

/** Each group of My work an approved change can stand in, with the key of its name there. */
const CHANGE_WORK_STATE_LABEL_KEYS: Readonly<Record<ChangeWorkState, string>> = {
  overdue: "workspace-admin:myWork.group.overdue",
  due_today: "workspace-admin:myWork.group.dueToday",
  due_soon: "workspace-admin:myWork.group.dueSoon",
  upcoming: "workspace-admin:myWork.group.upcoming",
  waiting: "workspace-admin:myWork.group.waiting",
};

export const CHANGE_WORK_STATES = Object.keys(CHANGE_WORK_STATE_LABEL_KEYS) as ChangeWorkState[];

export function isChangeWorkState(value: string): value is ChangeWorkState {
  return value in CHANGE_WORK_STATE_LABEL_KEYS;
}

/** The names My work gives the scope and the group a register filter came from. */
export function changeWorkLabelKeys(work: ChangeWork, state: ChangeWorkState | null): string[] {
  return [`workspace-admin:myWork.scope.${work}`, ...(state ? [CHANGE_WORK_STATE_LABEL_KEYS[state]] : [])];
}
