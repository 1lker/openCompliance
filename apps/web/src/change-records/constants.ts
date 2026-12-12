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
  EmergencyApprovalStatus,
} from "./types";

/** Single sentence (<= 90 chars) for the Changes view header per DESIGN.md 4.7. */
export const CHANGES_VIEW_DESCRIPTION =
  "Infrastructure, access, database and SaaS changes, with approvals and rollback plans.";

/** Plain 404 / not_found messages for change-record actions that do not target an existing record. */
export const CHANGE_ACTION_NOT_FOUND_MESSAGES = {
  create: "Creating change records is not available in this workspace. Refresh and try again.",
  csvPreview: "CSV import preview is not available in this workspace. Refresh and try again.",
  csvImport: "CSV import is not available in this workspace. Refresh and try again.",
  emergencyWindow: "Emergency approval window settings are not available in this workspace. Refresh and try again.",
} as const;

export const EMERGENCY_WINDOW_MIN_HOURS = 1;

/** Field length limits mirroring main's `control_register::TITLE_MAX` and `TEXT_MAX`. */
export const CHANGE_TITLE_MAX = TITLE_MAX;
export const CHANGE_TEXT_MAX = TEXT_MAX;
export const CHANGE_TICKET_MAX = TITLE_MAX;
export const CHANGE_SOURCE_NAME_MAX = TITLE_MAX;

export const CHANGE_TYPES: readonly ChangeType[] = ["standard", "normal", "emergency"];

export const CHANGE_TYPE_LABELS: Record<ChangeType, string> = {
  standard: "Standard",
  normal: "Normal",
  emergency: "Emergency",
};

export const CHANGE_TYPE_DESCRIPTIONS: Record<ChangeType, string> = {
  standard: "Pre-approved low-risk change.",
  normal: "Requires approval from another operator before running.",
  emergency: "Urgent change approved after running.",
};

export const CHANGE_CATEGORIES: readonly ChangeCategory[] = [
  "cloud-console-and-iam",
  "idp-and-sso-policies",
  "saas-security-configuration",
  "dns-tls-and-email-auth",
  "production-database-manual",
  "endpoint-mdm-and-edr-policies",
];

/** Exact category titles from the 5 Dec non-code change management playbook. */
export const CHANGE_CATEGORY_LABELS: Record<ChangeCategory, string> = {
  "cloud-console-and-iam": "Cloud console, IAM, KMS, and network/firewall edits",
  "idp-and-sso-policies": "Identity provider, SSO, MFA, and session policy changes",
  "saas-security-configuration": "Core SaaS security and data-sharing settings",
  "dns-tls-and-email-auth": "DNS, TLS, and email domain authentication records",
  "production-database-manual": "Manual production database schema or data updates",
  "endpoint-mdm-and-edr-policies": "MDM, EDR, and endpoint security policy changes",
};

/** Concise column labels for dense register tables so rows stay scannable. */
export const CHANGE_CATEGORY_SHORT_LABELS: Record<ChangeCategory, string> = {
  "cloud-console-and-iam": "Cloud console & IAM",
  "idp-and-sso-policies": "Identity provider & SSO",
  "saas-security-configuration": "SaaS security settings",
  "dns-tls-and-email-auth": "DNS, TLS & email auth",
  "production-database-manual": "Database & backup",
  "endpoint-mdm-and-edr-policies": "Endpoint & MDM",
};

export const CHANGE_STATES: readonly ChangeState[] = [
  "draft",
  "awaiting_approval",
  "approved",
  "implemented",
  "implemented_without_approval",
  "closed",
  "rejected",
];

export const CHANGE_STATE_LABELS: Record<ChangeState, string> = {
  draft: "Draft",
  awaiting_approval: "Awaiting approval",
  approved: "Approved",
  implemented: "Implemented",
  implemented_without_approval: "Implemented without approval",
  closed: "Closed",
  rejected: "Rejected",
};

export const CHANGE_OUTCOMES: readonly ChangeOutcome[] = ["successful", "rolled_back", "failed"];

export const CHANGE_OUTCOME_LABELS: Record<ChangeOutcome, string> = {
  successful: "Successful",
  rolled_back: "Rolled back",
  failed: "Failed",
};

export const CHANGE_SOURCES: readonly ChangeSource[] = ["manual", "csv_import", "automation_api"];

export const CHANGE_SOURCE_LABELS: Record<ChangeSource, string> = {
  manual: "Manual",
  csv_import: "CSV import",
  automation_api: "Automation API",
};

export const EMERGENCY_APPROVAL_STATUS_LABELS: Record<EmergencyApprovalStatus, string> = {
  not_applicable: "Not applicable",
  pending: "Waiting for review",
  overdue: "Follow-up approval overdue",
  approved: "Approved",
  approved_on_time: "Approved within window",
  approved_late: "Approved after window",
  rejected: "Follow-up review rejected",
};

export const CHANGE_HISTORY_ACTION_LABELS: Record<ChangeHistoryAction, string> = {
  created: "Created change record",
  edited: "Updated change details",
  submitted: "Submitted for approval",
  returned_to_draft: "Returned to draft",
  approved: "Approved change",
  rejected: "Rejected change",
  implemented: "Recorded implementation",
  implemented_without_approval: "Implemented without approval",
  closed: "Closed change",
  closed_without_approval: "Closed without approval",
  imported: "Imported from CSV",
  api_recorded: "Recorded via automation API",
};

export const CHANGE_SYSTEM_KIND_LABELS: Record<ChangeSystemKind, string> = {
  system: "System",
  entity: "Organizational entity",
  environment: "Environment",
};

/**
 * Six-step change management checklist. Steps 1–3 derive from the recorded fields
 * (title, description and affected system when the workspace has in-scope systems;
 * risk/impact note; testing note and rollback plan);
 * steps 4–6 reflect recorded approval, implementation and closure stages on the record.
 */
export const CHANGE_CHECKLIST_STEPS: readonly string[] = [
  "1. Record the title, category, affected system, business reason and change type.",
  "2. Note security and privacy impact, and trigger a risk or privacy review if needed.",
  "3. Record pre-change testing or validation results and a rollback plan.",
  "4. Obtain independent approval from another operator (or pre-approval for a standard change).",
  "5. Record implementation, post-change verification and supporting evidence.",
  "6. Close the change record once review and verification are complete.",
];

export function emptyChecklist(): boolean[] {
  return CHANGE_CHECKLIST_STEPS.map(() => false);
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
  const approved = record.approvedAt !== null
    || (
      record.changeType === "standard"
      && (record.state === "approved" || record.state === "implemented" || record.state === "closed")
    );
  const implemented = record.implementedAt !== null;
  const closed = record.closedAt !== null || record.state === "closed";
  return [
    basicsRecorded,
    riskImpactRecorded,
    testingAndRollbackRecorded,
    approved,
    implemented,
    closed,
  ];
}
