import type { UnprovenStatus } from "../trust-center/types";
import { i18n } from "../i18n";
import { translate } from "../i18n/activity-tokens";
import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { assuranceTypes } from "../audit-engagements/assurance";
import { isPhaseKind } from "../audit-engagements/phasesTransport";
import { reviewOutcomes, type ControlReviewOutcome } from "../control-reviews/transport";
import { isControlDate } from "../controls/transport";
import { classificationLabels, type Classification } from "../evidence-documents/transport";
import {
  isEvidenceRetentionClass,
  type EvidenceRetentionClass,
} from "../evidence-retention/types";
import type { components, paths } from "../generated/schema";
import { isPresetList, isRole } from "../members/transport";
import { personOf } from "../people/personRecord";
import { riskAcceptanceReasons, type RiskAcceptanceReason } from "../risk-register/acceptance";
import { sameAccess } from "../shared/access";
import { ApiError } from "../shared/apiError";
import {
  isNonBlankString,
  isNonNegativeSafeInteger,
  isPositiveSafeInteger,
  isRecord,
  isRecordActorId,
  isTimestamp,
  isValidId,
} from "../shared/decoders";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { EXPORT_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { decodeState, type SettingState } from "../test-catalog/settings";
import { controlEventLabels, controlItemEvents } from "./controlEventLabels";
import {
  activityApiQueryParams,
  DEFAULT_ACTIVITY_FILTERS,
  isActivityMemberId,
  isValidActivityRecordId,
  type ActivityQueryFilters,
  type ActivityRecordType,
} from "./filters";
import { vendorReadEventLabels } from "./vendorEventLabels";
import { csvSeparator, parseFilename } from "../shared/download";

type ActivityPage = paths["/api/workspace/activity"]["get"]["responses"][200]["content"]["application/json"];
export type RecordKind = components["schemas"]["ActivityCommentKind"];
type PersonRef = components["schemas"]["PersonRef"];
export type ActivityRecord = components["schemas"]["ActivityRecord"];
export type ActivityRecordState = components["schemas"]["ActivityRecordState"];
type RecordTitle =
  | "checkTitle"
  | "externalFindingTitle"
  | "controlTitle"
  | "policyTitle"
  | "documentTitle"
  | "statementTitle"
  | "iso27001SoaTitle"
  | "riskSnapshotTitle"
  | "riskTreatmentItemTitle"
  | "ismsObjectiveTitle"
  | "newHireName"
  | "processingActivityName"
  | "governanceRecordTitle";
type TestSettingDetail = "testRuleId" | "testTitle" | "testSetting" | "testSettingLabel" | "testSettingBefore" | "testSettingAfter";
type DueDateChange = "previousDueOn" | "dueOn" | "dueChangeReason" | "evidenceRequestPrompt";
type ScopeFirstDayChange =
  | "scopeEntryId"
  | "scopeEntryName"
  | "previousInScopeFrom"
  | "inScopeFrom"
  | "scopeFirstDayReason";
export type ActivityLifecycleEvent = {
  evidenceClass: EvidenceRetentionClass | null;
  targetKind: string | null;
  targetRef: string | null;
  reason: string | null;
  metadata: Record<string, unknown>;
};

export type SignInThrottleDetail = {
  scope: "source" | "member";
  attempts: number;
  windowSeconds: number;
  source: string | null;
};

/** The responsibility a holder change is about: its name then, who holds it since and who held it before. */
export type ResponsibilityChangeDetail = {
  name: string;
  holder: PersonRef | null;
  previousHolder: PersonRef | null;
};

/** Evidence a member unlinked from a control, and who had linked it. */
export type LinkedEvidenceDetail = {
  title: string;
  /** A document's version; null for any other evidence. */
  version: number | null;
  linkedBy: PersonRef | null;
  /** Null when no member linked it: the starter library matched it. */
  linkedAt: string | null;
};

export type RestoreDrillDetail = {
  id: string;
  performedAt: string;
  sourceBackupDigest: string;
  verifyRecoveryPassed: boolean;
  durationSeconds: number;
  notes: string | null;
};

export type DisclosureAcknowledgementDetail = {
  confirmedBy: PersonRef;
  classification: Classification;
};

export type TrustCenterDocumentChangedField = "title" | "summary" | "version" | "access" | "valid_until";

export type TrustCenterDocumentUpdateDetail = {
  changedFields: TrustCenterDocumentChangedField[];
  previousDocumentVersion: number | null;
};

export type ActivityEvent = Omit<
  components["schemas"]["ActivityEvent"],
  | "member"
  | "actor"
  | "previousMember"
  | "reviewer"
  | "auditFeedbackItemTitle"
  | "exceptionDecision"
  | "exceptionReasonCode"
  | "exceptionReason"
  | "oktaAdministrator"
  | "oktaRosterDecision"
  | "oktaRosterReason"
  | "oktaRosterExpiresOn"
  | "entraAdministrator"
  | "entraRosterDecision"
  | "entraRosterReason"
  | "entraRosterExpiresOn"
  | "riskId"
  | "riskTitle"
  | "riskAcceptance"
  | "riskLifecycleReason"
  | "retentionDueAt"
  | "lifecycleEvent"
  | "restoreDrill"
  | "personChange"
  | "programRecord"
  | "accessReviewId"
  | "responsibility"
  | "signInThrottle"
  | "disclosureAcknowledgement"
  | "trustCenterDocumentUpdate"
  | "trustCenterUnprovenStatus"
  | "trustCenterUnstamped"
  | "incidentId"
  | "incidentTitle"
  | "changeRecordId"
  | "changeRecordTitle"
  | "vulnerabilityId"
  | "vulnerabilityTitle"
  | "dsrRef"
  | "internalAuditTitle"
  | "managementReviewTitle"
  | "nonconformityTitle"
  | "customRuleId"
  | "recordComment"
  | "customRoleName"
  | "nameChange"
  | "areasChange"
  | "taskTitle"
  | "controlReviewOutcome"
  | "linkedEvidence"
  | RecordTitle
  | TestSettingDetail
  | DueDateChange
  | ScopeFirstDayChange
> & {
  /** The recorded kind of an event whose details could not be read; null on every other event. */
  unreadableKind: string | null;
  applicabilityStatementId: string | null;
  policyId: string | null;
  policyRevision: number | null;
  typedName?: string;
  documentId: string | null;
  documentVersion: number | null;
  previousMemberId: string | null;
  actorMemberId: string | null;
  /** The custom role a change of roles is about, by the name it had then. */
  customRoleName: string | null;
  /** A member's or the workspace's name before and after it was changed. */
  nameChange: components["schemas"]["ActivityNameChange"] | null;
  /** The optional areas a change switched off and on. */
  areasChange: components["schemas"]["ActivityAreasChange"] | null;
  /** The title now of the task `syncRecord` names. */
  taskTitle: string | null;
  /** What the review of a control found. */
  controlReviewOutcome: ControlReviewOutcome | null;
  /** What `control_evidence_removed` unlinked or `control_evidence_confirmed` confirmed. */
  linkedEvidence: LinkedEvidenceDetail | null;
  /** The people of the event by display name; null when the server sent only member IDs. */
  member: PersonRef | null;
  actor: PersonRef | null;
  previousMember: PersonRef | null;
  /** The reviewer an audit team invitation or removal is about; its member ID is the event's `auditItemId`. */
  reviewer: PersonRef | null;
  reportFileId: string | null;
  auditEngagementTitle: string | null;
  auditFeedbackItemTitle: string | null;
  accessChangeReason: string | null;
  accessEndsOn: string | null;
  vendorName: string | null;
  googleAdministrator: string | null;
  googleRosterDecision: GoogleRosterDecisionRecord | null;
  /** The reason the operator gave for a Google Workspace roster decision. */
  googleRosterReason: string | null;
  /** The project or folder left out of the Google Cloud connection or read again, and why it was left out. */
  googleCloudResource: string | null;
  googleCloudExclusionReason: string | null;
  /** The Okta administrator a roster decision is about: the login, else the user ID. */
  oktaAdministrator: string | null;
  oktaRosterDecision: OktaRosterDecisionRecord | null;
  /** The reason the operator gave for an Okta roster decision. */
  oktaRosterReason: string | null;
  /** The last UTC date (YYYY-MM-DD) an Okta roster exclusion covers. */
  oktaRosterExpiresOn: string | null;
  /** The Microsoft Entra ID administrator a roster decision is about: display name, UPN, or object ID. */
  entraAdministrator: string | null;
  entraRosterDecision: EntraRosterDecisionRecord | null;
  /** The reason the operator gave for a Microsoft Entra ID roster decision. */
  entraRosterReason: string | null;
  /** The last UTC date (YYYY-MM-DD) a Microsoft Entra ID roster exclusion covers. */
  entraRosterExpiresOn: string | null;
  /** The titles of the records the event is about, where the server found them. */
  checkTitle: string | null;
  externalFindingTitle: string | null;
  controlTitle: string | null;
  policyTitle: string | null;
  documentTitle: string | null;
  statementTitle: string | null;
  iso27001SoaTitle: string | null;
  riskSnapshotTitle: string | null;
  riskTreatmentItemTitle: string | null;
  ismsObjectiveTitle: string | null;
  newHireName: string | null;
  processingActivityName: string | null;
  governanceRecordTitle: string | null;
  /** The current `owner/name` of the GitHub repository a repository decision is about. */
  githubRepositoryName: string | null;
  serviceGrant?: string | null;
  /** The API token or service account the event is about. */
  apiTokenName: string | null;
  /** Why a request with the API token was refused. */
  apiTokenRefusal: ApiTokenRefusal | null;
  /** The MCP tool an AI assistant called, such as list_controls. */
  aiAssistantTool: string | null;
  /** The test whose setting changed, by rule ID, title, and setting label. */
  testRuleId: string | null;
  testTitle: string | null;
  testSettingLabel: string | null;
  /** The setting's state before and after the change. */
  testSettingBefore: SettingState | null;
  testSettingAfter: SettingState | null;
  /** The custom rule the event is about, by ID and title. */
  customRuleId: string | null;
  customRuleTitle: string | null;
  /** A due date change: the request by its prompt, its earlier and new due dates, and the reason given. */
  evidenceRequestPrompt: string | null;
  previousDueOn: string | null;
  dueOn: string | null;
  dueChangeReason: string | null;
  /** Who proposed the check exception a decision event decided, and the rule that let the decider decide it. */
  exceptionDecision: ExceptionDecisionDetail | null;
  /** Structured reason code of a check exception proposal or decision, when recorded. */
  exceptionReasonCode: RiskAcceptanceReason | null;
  /** Free-text rationale recorded on a check exception proposal or decision. */
  exceptionReason: string | null;
  /** The risk a risk acceptance event is about, by title, and what the acceptance says. */
  riskId: string | null;
  riskTitle: string | null;
  riskAcceptance: RiskAcceptanceEventDetail | null;
  /** Written reason recorded when closing or reopening a risk. */
  riskLifecycleReason: string | null;
  /** Scheduled deletion date for this activity event when an `activity_log` retention rule is set. */
  retentionDueAt: string | null;
  /** Structured non-sensitive metadata for retention, hold, redaction, withdrawal and erasure events. */
  lifecycleEvent: ActivityLifecycleEvent | null;
  /** Summarized sign-in throttling details (never contains access codes). */
  signInThrottle: SignInThrottleDetail | null;
  /** Restore drill details for `restore_drill_recorded`. */
  restoreDrill: RestoreDrillDetail | null;
  /** What a correction changed about a person added by hand; the name and values only for readers of People. */
  personChange: components["schemas"]["PersonChange"] | null;
  /** The framework or person a program change is about; a person is named only for readers of People. */
  programRecord: components["schemas"]["ProgramRecord"] | null;
  /** The responsibility and its holders for `program_responsibility_holder_changed`. */
  responsibility: ResponsibilityChangeDetail | null;
  /** Explicit non-public disclosure acknowledgement for `trust_center_document_published` or version-switching `trust_center_document_updated`. */
  disclosureAcknowledgement: DisclosureAcknowledgementDetail | null;
  /** Changed fields (and previous version when replaced) for `trust_center_document_updated`. */
  trustCenterDocumentUpdate: TrustCenterDocumentUpdateDetail | null;
  /** What visitors read about the frameworks a withdrawn Trust Center document proved. */
  trustCenterUnprovenStatus: UnprovenStatus | null;
  /** The member accepted that an encrypted PDF is downloaded as uploaded, without its requester's name. */
  trustCenterUnstamped: boolean;
  /** Incident, vulnerability, DSR, and governance targets resolved by the server. */
  incidentId: string | null;
  incidentTitle: string | null;
  /** The change record of a change event; null on an import, a settings change and events recorded before the ID was kept. */
  changeRecordId: string | null;
  changeRecordTitle: string | null;
  vulnerabilityId: string | null;
  vulnerabilityTitle: string | null;
  dsrRef: string | null;
  internalAuditTitle: string | null;
  managementReviewTitle: string | null;
  nonconformityTitle: string | null;
  /** A scope entry first-day correction: the entry, its previous and corrected first days, and the reason given. */
  scopeEntryId: string | null;
  /** The access review the event is about. */
  accessReviewId: string | null;
  scopeEntryName: string | null;
  previousInScopeFrom: string | null;
  inScopeFrom: string | null;
  scopeFirstDayReason: string | null;
  /** The record a comment event is about; the comment's text is never part of the activity. */
  recordComment: ActivityRecordCommentDetail | null;
};

export type ActivityRecordCommentDetail = {
  recordKind: RecordKind;
  recordId: string;
  /** The record's current title; null when the record no longer exists. */
  recordTitle: string | null;
  /** The control of an evidence request; null for every other kind. */
  controlId: string | null;
  /** The comment added, or the comment that opened the thread resolved or reopened. */
  commentId: string;
};

export type ExceptionDecisionDetail = {
  proposedBy: PersonRef;
  /** The role the decider held: decisions from before internal approval were made by an external reviewer. */
  decidedAs: "operator" | "reviewer";
  /** The proposer or owner approved without an independent approver. */
  singleOperator: boolean;
};

export type RiskAcceptanceEventDetail = {
  proposedBy: PersonRef;
  reasonCode: RiskAcceptanceReason;
  /** UTC date, YYYY-MM-DD. */
  reviewOn: string;
  /** The proposer or the risk owner approved without an independent approver. */
  singleOperator: boolean;
};

export type ApiTokenRefusal = "expired" | "revoked" | "out_of_scope";
const apiTokenRefusals: ReadonlySet<string> = new Set(["expired", "revoked", "out_of_scope"]);
/** What an operator decided about a Google Workspace administrator. */
export type GoogleRosterDecisionRecord = "added" | "removed" | "excluded" | "returned";
const googleRosterDecisions: ReadonlySet<string> = new Set(["added", "removed", "excluded", "returned"]);
/** What an operator decided about an Okta or Microsoft Entra ID administrator. */
export type TimedRosterDecisionRecord = "expected" | "excluded" | "removed";
export type OktaRosterDecisionRecord = TimedRosterDecisionRecord;
export type EntraRosterDecisionRecord = TimedRosterDecisionRecord;
const timedRosterDecisions: ReadonlySet<string> = new Set(["expected", "excluded", "removed"]);
export const timedRosterDecisionLabels: Record<TimedRosterDecisionRecord, string> = {
  get expected() { return translate("addedToTheRoster"); },
  get excluded() { return translate("excludedFromTheCheck"); },
  get removed() { return translate("removedFromTheRoster"); },
};
export const statementExported = "applicability_statement_exported";
export const auditStatementRead = "audit_applicability_statement_read";
export const checkExceptionEventLabels = new Map([
  ["check_exception_proposed", () => translate("events.check_exception_proposed")],
  ["check_exception_approved", () => translate("events.check_exception_approved")],
  ["check_exception_rejected", () => translate("events.check_exception_rejected")],
  ["check_exception_withdrawn", () => translate("events.check_exception_withdrawn")],
  ["check_exception_retest_linked", () => translate("events.check_exception_retest_linked")],
]);
export const riskAcceptanceEventLabels = new Map([
  ["risk_acceptance_proposed", () => translate("events.risk_acceptance_proposed")],
  ["risk_acceptance_approved", () => translate("events.risk_acceptance_approved")],
  ["risk_acceptance_rejected", () => translate("events.risk_acceptance_rejected")],
  ["risk_acceptance_withdrawn", () => translate("events.risk_acceptance_withdrawn")],
]);
/** Risk events that name the risk but no acceptance. */
export const riskRevisionEventLabels = new Map([
  ["risk_revised", () => translate("events.risk_revised")],
  ["risk_reviewed", () => translate("events.risk_reviewed")],
  ["risk_review_date_changed", () => translate("events.risk_review_date_changed")],
]);
/** Risk close and reopen events carrying the risk and the recorded reason. */
export const riskLifecycleEventLabels = new Map([
  ["risk_closed", () => translate("events.risk_closed")],
  ["risk_reopened", () => translate("events.risk_reopened")],
]);
/** Comment events, which name the record the comment is on. */
export const recordCommentEventLabels = new Map([
  ["record_comment_added", () => translate("events.record_comment_added")],
  ["record_comment_edited", () => translate("events.record_comment_edited")],
  ["record_comment_deleted", () => translate("events.record_comment_deleted")],
  ["record_comment_thread_resolved", () => translate("events.record_comment_thread_resolved")],
  ["record_comment_thread_reopened", () => translate("events.record_comment_thread_reopened")],
]);
const recordCommentKinds: ReadonlySet<string> = new Set<RecordKind>([
  "control", "policy", "risk", "evidence_request", "vendor", "test",
]);
export const riskTreatmentItemCancelled = "risk_treatment_item_cancelled";
export const policyEventLabelResolvers = new Map([
  ["policy_revision_recorded", () => translate("events.policy_revision_recorded")],
  ["policy_approver_added", () => translate("events.policy_approver_added")],
  ["policy_approver_removed", () => translate("events.policy_approver_removed")],
  ["policy_signatory_added", () => translate("events.policy_signatory_added")],
  ["policy_signatory_removed", () => translate("events.policy_signatory_removed")],
  ["policy_approval_recorded", () => translate("events.policy_approval_recorded")],
  ["policy_signature_viewed", () => translate("events.policy_signature_viewed")],
  ["policy_revision_signed", () => translate("events.policy_revision_signed")],
  ["policy_revision_reviewed", () => translate("events.policy_revision_reviewed")],
  ["policy_revision_published", () => translate("events.policy_revision_published")],
  ["policy_acknowledgement_assigned", () => translate("events.policy_acknowledgement_assigned")],
  ["policy_acknowledged", () => translate("events.policy_acknowledged")],
  ["policy_distribution_settings_updated", () => translate("events.policy_distribution_settings_updated")],
  ["policy_distribution_round_created", () => translate("events.policy_distribution_round_created")],
  ["policy_acknowledgement_reassigned", () => translate("events.policy_acknowledgement_reassigned")],
  ["policy_acknowledgement_reminded", () => translate("events.policy_acknowledgement_reminded")],
  ["people_acknowledgement_link_issued", () => translate("events.people_acknowledgement_link_issued")],
  ["policy_directory_exclusion_recorded", () => translate("events.policy_directory_exclusion_recorded")],
  ["policy_control_linked", () => translate("events.policy_control_linked")],
  ["policy_control_unlinked", () => translate("events.policy_control_unlinked")],
  ["policy_control_link_restored", () => translate("events.policy_control_link_restored")],
  ["policy_owner_changed", () => translate("events.policy_owner_changed")],
  ["policy_exception_proposed", () => translate("events.policy_exception_proposed")],
  ["policy_exception_approved", () => translate("events.policy_exception_approved")],
  ["policy_exception_rejected", () => translate("events.policy_exception_rejected")],
  ["policy_exception_withdrawn", () => translate("events.policy_exception_withdrawn")],
  ["policy_exception_ended", () => translate("events.policy_exception_ended")],
  ["trust_center_policy_published", () => translate("events.trust_center_policy_published")],
  ["trust_center_policy_updated", () => translate("events.trust_center_policy_updated")],
  ["trust_center_policy_withdrawn", () => translate("events.trust_center_policy_withdrawn")],
]);

/** Signature request events, which name no policy: the request keeps the document it is about. */
export const signatureEventLabels = new Map([
  ["signature_requested", () => translate("events.signature_requested")],
  ["signature_confirmed", () => translate("events.signature_confirmed")],
  ["signature_refused", () => translate("events.signature_refused")],
  ["signature_cancelled", () => translate("events.signature_cancelled")],
  ["signature_downloaded", () => translate("events.signature_downloaded")],
  ["signature_completed", () => translate("events.signature_completed")],
]);

/** The control activity table reads one policy label at render time. */
export const policyEventLabels = {
  get(kind: string) { return policyEventLabelResolvers.get(kind)?.(); },
};

/** Audit engagement events about pinned policy versions and dated rosters. */
export const auditPolicyEventLabels = new Map([
  ["audit_policy_read", () => translate("events.audit_policy_read")],
  ["audit_policy_roster_read", () => translate("events.audit_policy_roster_read")],
  ["audit_policy_access_denied", () => translate("events.audit_policy_access_denied")],
]);

export const documentEventLabels = new Map([
  ["document_uploaded", () => translate("events.document_uploaded")],
  ["document_downloaded", () => translate("events.document_downloaded")],
  ["document_viewed", () => translate("events.document_viewed")],
  ["document_access_denied", () => translate("events.document_access_denied")],
]);

export const trustCenterDocumentEventKinds: ReadonlySet<string> = new Set([
  "trust_center_document_published",
  "trust_center_document_updated",
  "trust_center_document_withdrawn",
]);

export const lifecycleEventKinds: ReadonlySet<string> = new Set([
  "retention_rule_updated",
  "retention_run_completed",
  "legal_hold_placed",
  "legal_hold_released",
  "evidence_redacted",
  "audit_export_restriction_updated",
  "audit_record_withdrawn",
  "audit_record_access_denied",
  "dsr_erasure_executed",
]);

/** Audit team events whose item is the reviewer. */
export const reviewerEventKinds: ReadonlySet<string> = new Set(["audit_reviewer_invited", "audit_reviewer_removed"]);

export const exampleRoleSwitched = "example_role_switched";
export const reportFileDownloaded = "external_report_file_downloaded";
export const scopeFirstDayCorrected = "scope_entry_first_day_corrected";
/** Every event about one scope entry; only the first day correction carries dates and a reason. */
export const scopeEntryEvents: ReadonlySet<string> = new Set([
  scopeFirstDayCorrected, "scope_entry_added", "scope_entry_revised", "scope_entry_retired", "scope_entry_reentered",
]);

export class ActivityScopeError extends Error {}

function isPositiveId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value) && BigInt(value) <= 9223372036854775807n;
}

function isTargetId(value: unknown): value is string | null {
  return value === null || (typeof value === "string" && value !== "." && value !== ".."
    && (/^[a-zA-Z0-9_.-]{1,256}$/.test(value) || /^sha256:[0-9a-f]{64}$/.test(value)));
}

function isRevision(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value > 0 && value <= 2147483647;
}

/** Policy entries that also name the control they link or unlink, with its revision at the time. */
const policyControlEventKinds: ReadonlySet<string> = new Set([
  "policy_control_linked",
  "policy_control_unlinked",
  "policy_control_link_restored",
]);

/** An export of one check, an access review, or the evidence of a framework or a control. */
const EVIDENCE_EXPORTED = "evidence_exported";

function decodeControlTarget(kind: string, { controlId, controlRevision }: Record<string, unknown>): Pick<ActivityEvent, "controlId" | "controlRevision"> {
  // An export names the control only when it took one control's evidence.
  const isOtherExport = kind === EVIDENCE_EXPORTED && controlId == null && controlRevision == null;
  if (isOtherExport || (!controlEventLabels.has(kind) && !policyControlEventKinds.has(kind) && kind !== EVIDENCE_EXPORTED)) {
    if ((controlId === undefined && controlRevision === undefined) || (controlId === null && controlRevision === null)) {
      return { controlId: null, controlRevision: null };
    }
  } else if (isPositiveId(controlId) && isRevision(controlRevision)) {
    return { controlId, controlRevision };
  }
  throw new Error("Invalid activity control target");
}

/** Policy events whose `policyId` is optional and which never carry a `policyRevision`. */
const policyOptionalNoRevisionEventKinds: ReadonlySet<string> = new Set([
  "policy_distribution_settings_updated",
  "policy_directory_exclusion_recorded",
]);

function decodePolicyTarget(kind: string, { policyId, policyRevision }: Record<string, unknown>): Pick<ActivityEvent, "policyId" | "policyRevision"> {
  const id = policyId === undefined ? null : policyId;
  const revision = policyRevision === undefined ? null : policyRevision;
  if (policyOptionalNoRevisionEventKinds.has(kind)) {
    if ((id === null || isPositiveId(id)) && revision === null) {
      return { policyId: id, policyRevision: null };
    }
  } else if (auditPolicyEventLabels.has(kind)) {
    if (id === null && revision === null) {
      return { policyId: null, policyRevision: null };
    }
    if (isPositiveId(id) && isRevision(revision)) {
      return { policyId: id, policyRevision: revision };
    }
  } else if (!policyEventLabelResolvers.has(kind)) {
    if (id === null && revision === null) {
      return { policyId: null, policyRevision: null };
    }
  } else if (isPositiveId(id) && isRevision(revision)) {
    return { policyId: id, policyRevision: revision };
  }
  throw new Error("Invalid activity policy target");
}

function decodeDocumentTarget(kind: string, { documentId, documentVersion }: Record<string, unknown>): Pick<ActivityEvent, "documentId" | "documentVersion"> {
  const id = documentId === undefined ? null : documentId;
  const version = documentVersion === undefined ? null : documentVersion;
  if (trustCenterDocumentEventKinds.has(kind)) {
    if (id === null && version === null) return { documentId: null, documentVersion: null };
    if (isPositiveId(id) && isRevision(version)) return { documentId: id, documentVersion: version };
    throw new Error("Invalid activity document target");
  }
  if (!documentEventLabels.has(kind)) {
    if (id === null && version === null) return { documentId: null, documentVersion: null };
  } else if ((id === null || isPositiveId(id)) && (version === null || isRevision(version))
    && (kind === "document_access_denied" || (id !== null && version !== null))) {
    return { documentId: id, documentVersion: version };
  }
  throw new Error("Invalid activity document target");
}

function decodePreviousMember(kind: string, { previousMemberId }: Record<string, unknown>): string | null {
  if (previousMemberId === undefined || previousMemberId === null) return null;
  if (kind === exampleRoleSwitched && isValidId(previousMemberId)) return previousMemberId;
  throw new Error("Invalid activity previous member");
}

function decodeActor({ actorMemberId }: Record<string, unknown>): string | null {
  if (actorMemberId === undefined || actorMemberId === null) return null;
  if (isRecordActorId(actorMemberId)) return actorMemberId;
  throw new Error("Invalid activity actor");
}

/** The person named by `memberId`, when the server sent one; it must name that same member. */
function decodePerson(value: unknown, memberId: string | null): PersonRef | null {
  const person = personOf(value, memberId);
  if (person === undefined) throw new Error("Invalid activity person");
  return person;
}

function decodeReportFile(kind: string, { reportFileId, externalFindingId, auditItemId }: Record<string, unknown>): string | null {
  if (kind !== reportFileDownloaded) {
    if (reportFileId === undefined || reportFileId === null) return null;
  } else if (isPositiveId(reportFileId) && typeof externalFindingId === "string" && typeof auditItemId === "string") {
    return reportFileId;
  }
  throw new Error("Invalid activity report file target");
}

function optionalText(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (isNonBlankString(value)) return value;
  throw new Error("Invalid activity detail");
}

function optionalPositiveId(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (isPositiveId(value)) return value;
  throw new Error("Invalid activity detail");
}

function decodePhaseChange(kind: string, value: unknown): components["schemas"]["AuditPhaseChange"] | null {
  if (kind !== "audit_phase_dates_changed") return null;
  if (isRecord(value)) {
    const { kind: phase, assuranceType, previousStartsOn, previousEndsOn, startsOn, endsOn } = value;
    const assurance = assuranceType === "unspecified" ? assuranceType
      : assuranceTypes().find((type) => type.value === assuranceType)?.value;
    if (isPhaseKind(phase) && assurance && isControlDate(previousStartsOn) && isControlDate(previousEndsOn)
      && isControlDate(startsOn) && isControlDate(endsOn) && previousStartsOn <= previousEndsOn && startsOn <= endsOn) {
      return { kind: phase, assuranceType: assurance, previousStartsOn, previousEndsOn, startsOn, endsOn };
    }
  }
  throw new Error("Invalid audit phase change");
}

/** Names and the recorded reason the server adds to audit engagement and vendor read events. */
function decodeAuditDetails({
  auditEngagementTitle,
  auditFeedbackItemTitle,
  accessChangeReason,
  accessEndsOn,
  vendorName,
  githubRepositoryName,
}: Record<string, unknown>) {
  const endsOn = optionalText(accessEndsOn);
  if (endsOn !== null && !/^\d{4}-\d{2}-\d{2}$/.test(endsOn)) throw new Error("Invalid activity detail");
  return {
    auditEngagementTitle: optionalText(auditEngagementTitle),
    auditFeedbackItemTitle: optionalText(auditFeedbackItemTitle),
    accessChangeReason: optionalText(accessChangeReason),
    accessEndsOn: endsOn,
    vendorName: optionalText(vendorName),
    githubRepositoryName: optionalText(githubRepositoryName),
  };
}

/** The titles the server adds so a record reads by name, not by ID. */
function decodeRecordTitles(
  {
    checkTitle,
    externalFindingTitle,
    controlTitle,
    policyTitle,
    documentTitle,
    statementTitle,
    iso27001SoaTitle,
    riskSnapshotTitle,
    riskTreatmentItemTitle,
    ismsObjectiveTitle,
    newHireName,
    processingActivityName,
    governanceRecordTitle,
  }: Record<string, unknown>,
) {
  return {
    checkTitle: optionalText(checkTitle),
    externalFindingTitle: optionalText(externalFindingTitle),
    controlTitle: optionalText(controlTitle),
    policyTitle: optionalText(policyTitle),
    documentTitle: optionalText(documentTitle),
    statementTitle: optionalText(statementTitle),
    iso27001SoaTitle: optionalText(iso27001SoaTitle),
    riskSnapshotTitle: optionalText(riskSnapshotTitle),
    riskTreatmentItemTitle: optionalText(riskTreatmentItemTitle),
    ismsObjectiveTitle: optionalText(ismsObjectiveTitle),
    newHireName: optionalText(newHireName),
    processingActivityName: optionalText(processingActivityName),
    governanceRecordTitle: optionalText(governanceRecordTitle),
  };
}

function decodeSignInThrottle(kind: string, { signInThrottle }: Record<string, unknown>): SignInThrottleDetail | null {
  if (signInThrottle === undefined || signInThrottle === null) return null;
  if (kind !== "sign_in_throttled" || !isRecord(signInThrottle)) {
    throw new Error("Invalid activity sign-in throttle detail");
  }
  const { scope, attempts, windowSeconds, source } = signInThrottle;
  if (
    (scope !== "source" && scope !== "member")
    || !isPositiveSafeInteger(attempts)
    || !isPositiveSafeInteger(windowSeconds)
  ) {
    throw new Error("Invalid activity sign-in throttle detail");
  }
  return {
    scope,
    attempts,
    windowSeconds,
    source: optionalText(source),
  };
}

function decodeResponsibility({ responsibility }: Record<string, unknown>): ResponsibilityChangeDetail | null {
  if (responsibility === undefined || responsibility === null) return null;
  if (!isRecord(responsibility) || !isNonBlankString(responsibility.name)) throw new Error("Invalid activity responsibility");
  const person = (value: unknown): PersonRef | null => {
    if (value === undefined || value === null) return null;
    if (!isRecord(value) || !isValidId(value.id)) throw new Error("Invalid activity responsibility");
    return decodePerson(value, value.id);
  };
  return { name: responsibility.name, holder: person(responsibility.holder), previousHolder: person(responsibility.previousHolder) };
}

function decodeLinkedEvidence({ linkedEvidence }: Record<string, unknown>): LinkedEvidenceDetail | null {
  if (linkedEvidence === undefined || linkedEvidence === null) return null;
  if (!isRecord(linkedEvidence) || typeof linkedEvidence.title !== "string" || !isTimestamp(linkedEvidence.linkedAt)
    || (linkedEvidence.version !== undefined && !isPositiveSafeInteger(linkedEvidence.version))
    || (linkedEvidence.linkedBy !== undefined && (!isRecord(linkedEvidence.linkedBy) || !isValidId(linkedEvidence.linkedBy.id)))) {
    throw new Error("Invalid activity linked evidence");
  }
  const linkedBy = isRecord(linkedEvidence.linkedBy) ? linkedEvidence.linkedBy : undefined;
  return {
    title: linkedEvidence.title,
    version: linkedEvidence.version ?? null,
    linkedBy: linkedBy ? decodePerson(linkedBy, linkedBy.id as string) : null,
    linkedAt: linkedBy ? linkedEvidence.linkedAt : null,
  };
}

function isPersonDetails(value: unknown): value is components["schemas"]["PersonDetails"] {
  return isRecord(value) && isNonBlankString(value.displayName)
    && (value.email === null || isNonBlankString(value.email))
    && (value.department === null || isNonBlankString(value.department));
}

function isPersonDetail(value: unknown): value is components["schemas"]["PersonDetail"] {
  return value === "displayName" || value === "email" || value === "department";
}

/** The record of an event about the days in which a leaver's access has to end: a setting, so it has no number. */
export const ACCESS_DEADLINE = "removal_days";

/** Stands where a program record has its number: the event names a file the malware scan refused, and what it found. */
export const REFUSED_FILE = "refused_file";

function decodeProgramRecord(value: unknown): components["schemas"]["ProgramRecord"] | null {
  if (value === undefined || value === null) return null;
  if (
    !isRecord(value) || !(isPositiveId(value.id) || value.id === ACCESS_DEADLINE || value.id === REFUSED_FILE)
    || !(value.displayName === null || isNonBlankString(value.displayName))
    || !(value.previousName === null || isNonBlankString(value.previousName))
    || !(value.currentName === null || isNonBlankString(value.currentName))
  ) throw new Error("Invalid activity program record");
  return { id: value.id, displayName: value.displayName, previousName: value.previousName, currentName: value.currentName };
}

function decodePersonChange(value: unknown): components["schemas"]["PersonChange"] | null {
  if (value === undefined || value === null) return null;
  if (!isRecord(value)) throw new Error("Invalid activity person change");
  const { personId, displayName, changedFields, previous, new: current } = value;
  if (
    !isPositiveId(personId) || !(displayName === null || isNonBlankString(displayName))
    || !Array.isArray(changedFields) || !changedFields.every(isPersonDetail)
    || !(previous === null || isPersonDetails(previous)) || !(current === null || isPersonDetails(current))
  ) throw new Error("Invalid activity person change");
  return { personId, displayName, changedFields, previous, new: current };
}

function decodeRestoreDrill({ restoreDrill }: Record<string, unknown>): RestoreDrillDetail | null {
  if (restoreDrill === undefined || restoreDrill === null) return null;
  if (!isRecord(restoreDrill)) throw new Error("Invalid activity restore drill");
  const { id, performedAt, sourceBackupDigest, verifyRecoveryPassed, durationSeconds, notes } = restoreDrill;
  if (
    !isPositiveId(id)
    || !isTimestamp(performedAt)
    || !isNonBlankString(sourceBackupDigest)
    || typeof verifyRecoveryPassed !== "boolean"
    || !isNonNegativeSafeInteger(durationSeconds)
  ) {
    throw new Error("Invalid activity restore drill");
  }
  return {
    id,
    performedAt,
    sourceBackupDigest,
    verifyRecoveryPassed,
    durationSeconds,
    notes: optionalText(notes),
  };
}

const trustCenterChangedFields: ReadonlySet<string> = new Set(["title", "summary", "version", "access", "valid_until"]);

function decodeDisclosureAcknowledgement(
  kind: string,
  { disclosureAcknowledgement }: Record<string, unknown>,
): DisclosureAcknowledgementDetail | null {
  if (disclosureAcknowledgement === undefined || disclosureAcknowledgement === null) return null;
  if (
    (kind !== "trust_center_document_published" && kind !== "trust_center_document_updated")
    || !isRecord(disclosureAcknowledgement)
  ) {
    throw new Error("Invalid activity disclosure acknowledgement");
  }
  const { confirmedBy, classification } = disclosureAcknowledgement;
  const confirmer = isRecord(confirmedBy) && isValidId(confirmedBy.id)
    ? personOf(confirmedBy, confirmedBy.id)
    : undefined;
  if (!confirmer || typeof classification !== "string" || !Object.hasOwn(classificationLabels, classification)) {
    throw new Error("Invalid activity disclosure acknowledgement");
  }
  return {
    confirmedBy: confirmer,
    classification: classification as Classification,
  };
}

function decodeUnprovenStatus(value: unknown): UnprovenStatus | null {
  if (value === undefined || value === null) return null;
  if (value !== "keep" && value !== "in_progress" && value !== "unset") throw new Error("Invalid activity framework status");
  return value;
}

function decodeTrustCenterDocumentUpdate(
  kind: string,
  { trustCenterDocumentUpdate }: Record<string, unknown>,
): TrustCenterDocumentUpdateDetail | null {
  if (trustCenterDocumentUpdate === undefined || trustCenterDocumentUpdate === null) return null;
  if (kind !== "trust_center_document_updated" || !isRecord(trustCenterDocumentUpdate)) {
    throw new Error("Invalid activity Trust Center document update");
  }
  const { changedFields, previousDocumentVersion } = trustCenterDocumentUpdate;
  if (
    !Array.isArray(changedFields)
    || changedFields.length === 0
    || !changedFields.every((field): field is TrustCenterDocumentChangedField =>
      typeof field === "string" && trustCenterChangedFields.has(field))
  ) {
    throw new Error("Invalid activity Trust Center document update");
  }
  const previous = previousDocumentVersion === undefined || previousDocumentVersion === null
    ? null
    : isRevision(previousDocumentVersion)
      ? previousDocumentVersion
      : undefined;
  if (previous === undefined) {
    throw new Error("Invalid activity Trust Center document update");
  }
  return {
    changedFields,
    previousDocumentVersion: previous,
  };
}

function decodeExtendedTargets(value: Record<string, unknown>) {
  return {
    incidentId: optionalPositiveId(value.incidentId),
    incidentTitle: optionalText(value.incidentTitle),
    changeRecordId: optionalPositiveId(value.changeRecordId),
    changeRecordTitle: optionalText(value.changeRecordTitle),
    vulnerabilityId: optionalPositiveId(value.vulnerabilityId),
    vulnerabilityTitle: optionalText(value.vulnerabilityTitle),
    dsrRef: optionalText(value.dsrRef),
    internalAuditTitle: optionalText(value.internalAuditTitle),
    managementReviewTitle: optionalText(value.managementReviewTitle),
    nonconformityTitle: optionalText(value.nonconformityTitle),
  };
}

function decodeRecordComment(kind: string, { recordComment }: Record<string, unknown>): ActivityRecordCommentDetail | null {
  if (!recordCommentEventLabels.has(kind)) {
    if ((recordComment ?? null) !== null) throw new Error("Invalid activity comment target");
    return null;
  }
  if (!isRecord(recordComment) || typeof recordComment.recordKind !== "string"
    || !recordCommentKinds.has(recordComment.recordKind) || !isNonBlankString(recordComment.recordId)
    || !isPositiveId(recordComment.commentId)
    || !(recordComment.controlId === null || isPositiveId(recordComment.controlId))) {
    throw new Error("Invalid activity comment target");
  }
  return {
    recordKind: recordComment.recordKind as RecordKind,
    recordId: recordComment.recordId,
    recordTitle: optionalText(recordComment.recordTitle),
    controlId: recordComment.controlId,
    commentId: recordComment.commentId,
  };
}

/** The role and presets before and after a membership change; a value this version does not know is left out. */
function decodeMembership(value: Record<string, unknown>): Pick<ActivityEvent, "previousRole" | "role" | "previousPresets" | "presets"> {
  return {
    previousRole: isRole(value.previousRole) ? value.previousRole : undefined,
    role: isRole(value.role) ? value.role : undefined,
    previousPresets: isPresetList(value.previousPresets) ? value.previousPresets : undefined,
    presets: isPresetList(value.presets) ? value.presets : undefined,
  };
}

function decodeNameChange(value: unknown): ActivityEvent["nameChange"] {
  if (!isRecord(value) || !isNonBlankString(value.currentName)) return null;
  return { previousName: optionalText(value.previousName), currentName: value.currentName };
}

function decodeAreasChange(value: unknown): ActivityEvent["areasChange"] {
  if (!isRecord(value)) return null;
  const { hidden, shown } = value;
  const isList = (areas: unknown): areas is string[] => Array.isArray(areas) && areas.every((area) => typeof area === "string");
  return isList(hidden) && isList(shown) ? { hidden, shown } : null;
}

function decodeEvent(value: unknown): ActivityEvent {
  if (!isRecord(value)) throw new Error("Invalid activity event");
  if (value.detailsUnreadable === true) throw new Error("Activity details the server could not read");
  const { id, recordedAt, kind, memberId, checkId, externalFindingId, auditEngagementId, auditItemId, applicabilityStatementId } = value;
  if (!isPositiveId(id) || !isTimestamp(recordedAt)
    || typeof kind !== "string" || !isActivityMemberId(memberId)
    || !isTargetId(checkId) || !isTargetId(externalFindingId) || !isTargetId(auditEngagementId) || !isTargetId(auditItemId)) {
    throw new Error("Invalid activity event");
  }
  const control = decodeControlTarget(kind, value);
  const policy = decodePolicyTarget(kind, value);
  const document = decodeDocumentTarget(kind, value);
  const previousMemberId = decodePreviousMember(kind, value);
  const actorMemberId = decodeActor(value);
  const reportFileId = decodeReportFile(kind, value);
  const otherTargets = [checkId, externalFindingId, auditEngagementId, auditItemId];
  // A due date change and a review also name what was recorded, as their audit item.
  const controlTargets = controlItemEvents.has(kind) ? [checkId, externalFindingId, auditEngagementId] : otherTargets;
  if (control.controlId !== null && controlTargets.some((target) => target !== null)) {
    throw new Error("Invalid activity control target");
  }
  if (controlItemEvents.has(kind) && !isPositiveId(auditItemId)) throw new Error("Invalid activity control item");
  if (auditPolicyEventLabels.has(kind)) {
    const itemValid = kind === "audit_policy_roster_read"
      ? auditItemId === null || isPositiveId(auditItemId)
      : auditItemId === null;
    if (auditEngagementId === null || auditEngagementId.startsWith("sha256:") || !itemValid
      || checkId !== null || externalFindingId !== null
      || control.controlId !== null || applicabilityStatementId != null) {
      throw new Error("Invalid activity policy target");
    }
  } else if ((policy.policyId !== null || policyOptionalNoRevisionEventKinds.has(kind))
    && ((control.controlId !== null && !policyControlEventKinds.has(kind)) || applicabilityStatementId != null
      || otherTargets.some((target) => target !== null))) {
    throw new Error("Invalid activity policy target");
  }
  if (checkExceptionEventLabels.has(kind) && (checkId === null || checkId.startsWith("sha256:")
    || externalFindingId !== null || auditEngagementId !== null
    || (auditItemId !== null && !((exceptionDecisionKinds.has(kind) || kind === "check_exception_withdrawn") && isPositiveId(auditItemId))))) {
    throw new Error("Invalid activity exception target");
  }
  const exceptionDecision = decodeExceptionDecision(kind, value);
  const exceptionReason = decodeExceptionReason(kind, value);
  const risk = decodeRiskAcceptanceEvent(kind, memberId, value);
  // Risk events name their risk alone, except treatment item cancellation which also names the item.
  if (risk.riskId !== null && (checkId !== null || externalFindingId !== null || auditEngagementId !== null
    || (auditItemId !== null && kind !== riskTreatmentItemCancelled))) {
    throw new Error("Invalid activity risk acceptance target");
  }
  if (kind === riskTreatmentItemCancelled && !isPositiveId(auditItemId)) {
    throw new Error("Invalid activity risk treatment item target");
  }
  if (kind === statementExported || kind === auditStatementRead) {
    const engagementValid = kind === auditStatementRead
      ? auditEngagementId !== null && !auditEngagementId.startsWith("sha256:")
      : auditEngagementId === null;
    if (!isPositiveId(applicabilityStatementId) || !engagementValid || checkId !== null
      || externalFindingId !== null || auditItemId !== null) throw new Error("Invalid activity statement target");
  } else if (applicabilityStatementId != null) {
    throw new Error("Invalid activity statement target");
  }
  if (vendorReadEventLabels.has(kind) && (auditEngagementId === null || !isPositiveId(auditItemId)
    || checkId !== null || externalFindingId !== null)) {
    throw new Error("Invalid activity vendor target");
  }
  if (lifecycleEventKinds.has(kind) && (checkId !== null || externalFindingId !== null || auditItemId !== null)) {
    throw new Error("Invalid activity lifecycle target");
  }
  const scopeFirstDay = decodeScopeFirstDayCorrection(kind, value);
  if (scopeEntryEvents.has(kind) && otherTargets.some((target) => target !== null)) {
    throw new Error("Invalid activity scope entry target");
  }
  const oktaRoster = decodeTimedRosterDecision(kind, "okta_roster_changed", {
    administrator: value.oktaAdministrator,
    decision: value.oktaRosterDecision,
    reason: value.oktaRosterReason,
    expiresOn: value.oktaRosterExpiresOn,
  });
  const entraRoster = decodeTimedRosterDecision(kind, "entra_roster_changed", {
    administrator: value.entraAdministrator,
    decision: value.entraRosterDecision,
    reason: value.entraRosterReason,
    expiresOn: value.entraRosterExpiresOn,
  });
  return {
    unreadableKind: null,
    typedName: typeof value.typedName === "string" ? value.typedName : undefined,
    syncRecord: typeof value.syncRecord === "string" ? value.syncRecord : null,
    id, recordedAt, kind, memberId, checkId, externalFindingId, auditEngagementId, auditItemId, ...control, ...policy, ...document,
    applicabilityStatementId: typeof applicabilityStatementId === "string" ? applicabilityStatementId : null,
    previousMemberId,
    actorMemberId,
    ...decodeMembership(value),
    customRoleName: optionalText(value.customRoleName),
    nameChange: decodeNameChange(value.nameChange),
    areasChange: decodeAreasChange(value.areasChange),
    taskTitle: optionalText(value.taskTitle),
    controlReviewOutcome: reviewOutcomes.find((outcome) => outcome === value.controlReviewOutcome) ?? null,
    member: decodePerson(value.member, memberId),
    actor: decodePerson(value.actor, actorMemberId),
    previousMember: decodePerson(value.previousMember, previousMemberId),
    reviewer: decodePerson(value.reviewer, reviewerEventKinds.has(kind) ? auditItemId : null),
    reportFileId,
    ...decodeAuditDetails(value),
    auditPhaseChange: decodePhaseChange(kind, value.auditPhaseChange),
    ...decodeGoogleRosterDecision(value),
    googleCloudResource: optionalText(value.googleCloudResource),
    googleCloudExclusionReason: optionalText(value.googleCloudExclusionReason),
    oktaAdministrator: oktaRoster.administrator,
    oktaRosterDecision: oktaRoster.decision,
    oktaRosterReason: oktaRoster.reason,
    oktaRosterExpiresOn: oktaRoster.expiresOn,
    entraAdministrator: entraRoster.administrator,
    entraRosterDecision: entraRoster.decision,
    entraRosterReason: entraRoster.reason,
    entraRosterExpiresOn: entraRoster.expiresOn,
    ...decodeRecordTitles(value),
    ...decodeApiToken(value),
    ...decodeTestSetting(value),
    ...decodeDueDateChange(value),
    ...scopeFirstDay,
    exceptionDecision,
    ...exceptionReason,
    ...risk,
    retentionDueAt: decodeRetentionDueAt(value.retentionDueAt),
    lifecycleEvent: decodeLifecycleEvent(value.lifecycleEvent),
    signInThrottle: decodeSignInThrottle(kind, value),
    restoreDrill: decodeRestoreDrill(value),
    personChange: decodePersonChange(value.personChange),
    programRecord: decodeProgramRecord(value.programRecord),
    accessReviewId: optionalPositiveId(value.accessReviewId),
    responsibility: decodeResponsibility(value),
    linkedEvidence: decodeLinkedEvidence(value),
    disclosureAcknowledgement: decodeDisclosureAcknowledgement(kind, value),
    trustCenterDocumentUpdate: decodeTrustCenterDocumentUpdate(kind, value),
    trustCenterUnprovenStatus: decodeUnprovenStatus(value.trustCenterUnprovenStatus),
    trustCenterUnstamped: value.trustCenterUnstamped === true,
    ...decodeExtendedTargets(value),
    recordComment: decodeRecordComment(kind, value),
  };
}

/** The kind of an event whose details cannot be read, so that no screen expects the records its real kind names. */
const UNREADABLE_EVENT_KIND = "unreadable";

/**
 * One event of a page. Details the server or this version cannot read leave the event in its place with what was done, who did it and
 * when, and the control it is about, so a single record never takes the whole page down or goes missing from a
 * control's activity. An event without a valid ID, time, kind, member or actor is still refused.
 */
function readEvent(value: unknown): ActivityEvent {
  try {
    return decodeEvent(value);
  } catch (error) {
    if (!isRecord(value) || typeof value.kind !== "string") throw error;
    const { id, recordedAt, kind, memberId, member, actorMemberId, actor, controlId, controlTitle } = value;
    const event = decodeEvent({
      id,
      recordedAt,
      kind: UNREADABLE_EVENT_KIND,
      memberId,
      member,
      actorMemberId,
      actor,
      checkId: null,
      externalFindingId: null,
      auditEngagementId: null,
      auditItemId: null,
    });
    return {
      ...event,
      unreadableKind: kind,
      controlId: isPositiveId(controlId) ? controlId : null,
      controlTitle: isPositiveId(controlId) && isNonBlankString(controlTitle) ? controlTitle : null,
    };
  }
}

function decodeRetentionDueAt(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (isTimestamp(value)) return value;
  throw new Error("Invalid activity retention date");
}

function decodeLifecycleEvent(value: unknown): ActivityLifecycleEvent | null {
  if (value === undefined || value === null) return null;
  if (!isRecord(value) || !isRecord(value.metadata)) {
    throw new Error("Invalid activity lifecycle detail");
  }
  const evidenceClass = optionalText(value.evidenceClass);
  if (evidenceClass !== null && !isEvidenceRetentionClass(evidenceClass)) {
    throw new Error("Invalid activity lifecycle evidence class");
  }
  return {
    evidenceClass,
    targetKind: optionalText(value.targetKind),
    targetRef: optionalText(value.targetRef),
    reason: optionalText(value.reason),
    metadata: value.metadata,
  };
}

/** The test, the setting and its states before and after that the server adds to a test setting event. */
function decodeTestSetting({ testRuleId, testTitle, testSettingLabel, testSettingBefore, testSettingAfter }: Record<string, unknown>) {
  try {
    return {
      testRuleId: optionalText(testRuleId),
      testTitle: optionalText(testTitle),
      testSettingLabel: optionalText(testSettingLabel),
      testSettingBefore: testSettingBefore === undefined || testSettingBefore === null ? null : decodeState(testSettingBefore),
      testSettingAfter: testSettingAfter === undefined || testSettingAfter === null ? null : decodeState(testSettingAfter),
    };
  } catch {
    throw new Error("Invalid activity detail");
  }
}

/** The request, the two due dates and the reason the server adds to a due date change. */
function decodeDueDateChange({ evidenceRequestPrompt, previousDueOn, dueOn, dueChangeReason }: Record<string, unknown>) {
  const dates = [optionalText(previousDueOn), optionalText(dueOn)];
  if (dates.some((date) => date !== null && !/^\d{4}-\d{2}-\d{2}$/.test(date))) throw new Error("Invalid activity detail");
  return {
    evidenceRequestPrompt: optionalText(evidenceRequestPrompt),
    previousDueOn: dates[0] ?? null,
    dueOn: dates[1] ?? null,
    dueChangeReason: optionalText(dueChangeReason),
  };
}

/** The scope entry, its previous and corrected first in-scope days, and the reason given. */
function decodeScopeFirstDayCorrection(
  kind: string,
  { scopeEntryId, scopeEntryName, previousInScopeFrom, inScopeFrom, scopeFirstDayReason }: Record<string, unknown>,
) {
  const id = optionalPositiveId(scopeEntryId);
  const name = optionalText(scopeEntryName);
  const dates = [optionalText(previousInScopeFrom), optionalText(inScopeFrom)];
  const reason = optionalText(scopeFirstDayReason);
  if (dates.some((date) => date !== null && !/^\d{4}-\d{2}-\d{2}$/.test(date))) {
    throw new Error("Invalid activity detail");
  }
  if (scopeEntryEvents.has(kind)) {
    if (id === null || (kind !== scopeFirstDayCorrected && (dates[0] !== null || dates[1] !== null || reason !== null))) throw new Error("Invalid activity scope entry target");
  } else if (id !== null || name !== null || dates[0] !== null || dates[1] !== null || reason !== null) {
    throw new Error("Invalid activity scope entry target");
  }
  return {
    scopeEntryId: id,
    scopeEntryName: name,
    previousInScopeFrom: dates[0] ?? null,
    inScopeFrom: dates[1] ?? null,
    scopeFirstDayReason: reason,
  };
}

/** The token name, refusal reason, and custom rule identifiers the server adds to token and rule events. */
function decodeApiToken({
  serviceGrant,
  apiTokenName,
  apiTokenRefusal,
  aiAssistantTool,
  customRuleId,
  customRuleTitle,
}: Record<string, unknown>) {
  const refusal = optionalText(apiTokenRefusal);
  if (refusal !== null && !apiTokenRefusals.has(refusal)) throw new Error("Invalid activity detail");
  return {
    serviceGrant: optionalText(serviceGrant),
    apiTokenName: optionalText(apiTokenName),
    apiTokenRefusal: refusal as ApiTokenRefusal | null,
    aiAssistantTool: optionalText(aiAssistantTool),
    customRuleId: optionalText(customRuleId),
    customRuleTitle: optionalText(customRuleTitle),
  };
}

/** Exception events whose item is the decided exception's ID, on events recorded since decisions name it. */
const exceptionDecisionKinds: ReadonlySet<string> = new Set(["check_exception_approved", "check_exception_rejected"]);
/** Exception events that may carry a structured reason code and free-text rationale. */
const exceptionReasonKinds: ReadonlySet<string> = new Set([
  "check_exception_proposed",
  "check_exception_approved",
  "check_exception_rejected",
  "check_exception_withdrawn",
]);

function decodeExceptionReason(
  kind: string,
  { exceptionReasonCode, exceptionReason }: Record<string, unknown>,
): Pick<ActivityEvent, "exceptionReasonCode" | "exceptionReason"> {
  const hasCode = exceptionReasonCode !== undefined && exceptionReasonCode !== null;
  const hasReason = exceptionReason !== undefined && exceptionReason !== null;
  if (!exceptionReasonKinds.has(kind)) {
    if (!hasCode && !hasReason) return { exceptionReasonCode: null, exceptionReason: null };
    throw new Error("Invalid activity exception reason");
  }
  let code: RiskAcceptanceReason | null = null;
  if (hasCode) {
    if (typeof exceptionReasonCode !== "string" || !Object.hasOwn(riskAcceptanceReasons, exceptionReasonCode)) {
      throw new Error("Invalid activity exception reason");
    }
    code = exceptionReasonCode as RiskAcceptanceReason;
  }
  return {
    exceptionReasonCode: code,
    exceptionReason: optionalText(exceptionReason),
  };
}

function decodeExceptionDecision(kind: string, { exceptionDecision, auditItemId }: Record<string, unknown>): ExceptionDecisionDetail | null {
  if (exceptionDecision === undefined || exceptionDecision === null) return null;
  if (exceptionDecisionKinds.has(kind) && auditItemId !== null && isRecord(exceptionDecision)) {
    const { proposedBy, decidedAs, singleOperator } = exceptionDecision;
    const proposer = isRecord(proposedBy) && isValidId(proposedBy.id) ? personOf(proposedBy, proposedBy.id) : undefined;
    if (proposer && (decidedAs === "operator" || decidedAs === "reviewer") && typeof singleOperator === "boolean"
      && (!singleOperator || (kind === "check_exception_approved" && decidedAs === "operator"))) {
      return { proposedBy: proposer, decidedAs, singleOperator };
    }
  }
  throw new Error("Invalid activity exception decision");
}

/** The risk a risk event is about, by its title, plus acceptance or closure/reopen reason when applicable. */
function decodeRiskAcceptanceEvent(
  kind: string, memberId: string, { riskId, riskTitle, riskAcceptance, riskLifecycleReason }: Record<string, unknown>,
): Pick<ActivityEvent, "riskId" | "riskTitle" | "riskAcceptance" | "riskLifecycleReason"> {
  if (riskLifecycleEventLabels.has(kind)) {
    const title = optionalText(riskTitle);
    const reason = optionalText(riskLifecycleReason);
    if (isPositiveId(riskId) && title !== null && reason !== null && (riskAcceptance ?? null) === null) {
      return { riskId, riskTitle: title, riskAcceptance: null, riskLifecycleReason: reason };
    }
  } else if (riskRevisionEventLabels.has(kind) || kind === riskTreatmentItemCancelled) {
    const title = optionalText(riskTitle);
    if (isPositiveId(riskId) && title !== null && (riskAcceptance ?? null) === null
      && (riskLifecycleReason ?? null) === null) {
      return { riskId, riskTitle: title, riskAcceptance: null, riskLifecycleReason: null };
    }
  } else if (!riskAcceptanceEventLabels.has(kind)) {
    if ((riskId ?? null) === null && (riskTitle ?? null) === null
      && (riskAcceptance ?? null) === null && (riskLifecycleReason ?? null) === null) {
      return { riskId: null, riskTitle: null, riskAcceptance: null, riskLifecycleReason: null };
    }
  } else if (isPositiveId(riskId) && isRecord(riskAcceptance) && (riskLifecycleReason ?? null) === null) {
    const title = optionalText(riskTitle);
    const { proposedBy, reasonCode, reviewOn, singleOperator } = riskAcceptance;
    const proposer = isRecord(proposedBy) && isValidId(proposedBy.id) ? personOf(proposedBy, proposedBy.id) : undefined;
    if (title !== null && proposer && typeof reasonCode === "string" && Object.hasOwn(riskAcceptanceReasons, reasonCode)
      && isControlDate(reviewOn) && typeof singleOperator === "boolean"
      && (!singleOperator || kind === "risk_acceptance_approved")
      && (kind === "risk_acceptance_proposed" || kind === "risk_acceptance_withdrawn"
        ? proposer.id === memberId
        : singleOperator || proposer.id !== memberId)) {
      return {
        riskId, riskTitle: title,
        riskAcceptance: { proposedBy: proposer, reasonCode: reasonCode as RiskAcceptanceReason, reviewOn, singleOperator },
        riskLifecycleReason: null,
      };
    }
  }
  throw new Error("Invalid activity risk acceptance");
}

/** The administrator, the decision and its reason the server adds to a Google Workspace roster decision. */
function decodeGoogleRosterDecision({ googleAdministrator, googleRosterDecision, googleRosterReason }: Record<string, unknown>) {
  const decision = optionalText(googleRosterDecision);
  if (decision !== null && !googleRosterDecisions.has(decision)) throw new Error("Invalid activity detail");
  return {
    googleAdministrator: optionalText(googleAdministrator),
    googleRosterDecision: decision as GoogleRosterDecisionRecord | null,
    googleRosterReason: optionalText(googleRosterReason),
  };
}

type DecodedTimedRosterDecision = {
  administrator: string | null;
  decision: TimedRosterDecisionRecord | null;
  reason: string | null;
  expiresOn: string | null;
};

/** The administrator, decision, reason and expiry the server adds to a timed roster decision (Okta or Entra). */
function decodeTimedRosterDecision(
  kind: string,
  expectedKind: "okta_roster_changed" | "entra_roster_changed",
  raw: {
    administrator: unknown;
    decision: unknown;
    reason: unknown;
    expiresOn: unknown;
  },
): DecodedTimedRosterDecision {
  const hasAny = (raw.administrator ?? null) !== null
    || (raw.decision ?? null) !== null
    || (raw.reason ?? null) !== null
    || (raw.expiresOn ?? null) !== null;
  if (kind !== expectedKind) {
    if (!hasAny) {
      return {
        administrator: null,
        decision: null,
        reason: null,
        expiresOn: null,
      };
    }
    throw new Error("Invalid activity detail");
  }
  const administrator = optionalText(raw.administrator);
  const decision = optionalText(raw.decision);
  const reason = optionalText(raw.reason);
  const expiresOn = optionalText(raw.expiresOn);
  if (decision !== null && !timedRosterDecisions.has(decision)) {
    throw new Error("Invalid activity detail");
  }
  if (expiresOn !== null && !isControlDate(expiresOn)) {
    throw new Error("Invalid activity detail");
  }
  if (expiresOn !== null && decision !== "excluded") {
    throw new Error("Invalid activity detail");
  }
  return {
    administrator,
    decision: decision as TimedRosterDecisionRecord | null,
    reason,
    expiresOn,
  };
}

/** Reads one activity answer and refuses any that is not for the signed-in session. */
async function readActivityPayload(
  path: string,
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<{ payload: Record<string, unknown>; access: WorkspaceAccess }> {
  const response = await fetch(path, {
    cache: "no-store",
    signal: withRequestTimeout(signal),
  });
  signal.throwIfAborted();
  if (!response.ok) throw new ApiError(response.status);
  const body = await response.text();
  signal.throwIfAborted();
  let payload: unknown;
  try {
    payload = JSON.parse(body);
  } catch {
    throw new ActivityScopeError();
  }
  if (!isRecord(payload)) throw new ActivityScopeError();
  let responseAccess: WorkspaceAccess;
  try {
    responseAccess = decodeWorkspaceAccess(payload.access);
  } catch {
    throw new ActivityScopeError();
  }
  if (!sameAccess(access, responseAccess)) throw new ActivityScopeError();
  return { payload, access: responseAccess };
}

export async function listActivity(
  access: WorkspaceAccess,
  before: string | null,
  signal: AbortSignal,
  filters: ActivityQueryFilters = DEFAULT_ACTIVITY_FILTERS,
): Promise<Omit<ActivityPage, "events"> & { events: ActivityEvent[] }> {
  const query = activityApiQueryParams(filters, before).toString();
  const { payload, access: responseAccess } = await readActivityPayload(
    `/api/workspace/activity${query ? `?${query}` : ""}`,
    access,
    signal,
  );
  if (!Array.isArray(payload.events) || payload.events.length > REGISTER_PAGE_SIZE) throw new Error("Invalid activity page");
  const events = payload.events.map(readEvent);
  let upperBound = before === null ? null : BigInt(before);
  for (const event of events) {
    const id = BigInt(event.id);
    if (upperBound !== null && id >= upperBound) throw new Error("Invalid activity order");
    upperBound = id;
  }
  const { nextBefore } = payload;
  if (nextBefore !== null && (!isPositiveId(nextBefore) || nextBefore !== events.at(-1)?.id)) {
    throw new Error("Invalid activity cursor");
  }
  return { access: responseAccess, events, nextBefore };
}

/** One event by its ID, whatever the list shows; null when the log no longer holds it. */
export async function readActivityEvent(
  access: WorkspaceAccess,
  id: string,
  signal: AbortSignal,
): Promise<ActivityEvent | null> {
  const { payload } = await readActivityPayload(
    `/api/workspace/activity?${new URLSearchParams({ id, reads: "include" })}`,
    access,
    signal,
  );
  if (!Array.isArray(payload.events) || payload.events.length > 1) throw new Error("Invalid activity event");
  const event = payload.events.length === 0 ? null : readEvent(payload.events[0]);
  if (event !== null && event.id !== id) throw new Error("Invalid activity event");
  return event;
}

const recordStates: ReadonlySet<unknown> = new Set<ActivityRecordState>([
  "retired",
  "exercise",
  "revoked",
  "removed",
  "deleted",
]);

function decodeRecord(recordType: ActivityRecordType, value: unknown): ActivityRecord {
  if (!isRecord(value)) throw new Error("Invalid activity record");
  const { id, title, detail, recordedAt, state } = value;
  if (typeof id !== "string" || !isValidActivityRecordId(recordType, id) || typeof title !== "string"
    || (detail !== null && typeof detail !== "string")
    || (recordedAt !== null && !isTimestamp(recordedAt))
    || (state !== null && !recordStates.has(state))) {
    throw new Error("Invalid activity record");
  }
  return { id, title, detail, recordedAt, state: state as ActivityRecordState | null };
}

/**
 * The records of one type the Record filter can be set to: those a search finds (the first of the register when it is
 * empty), or the one record an ID names. The server bounds each answer and says when it left matches out.
 */
export async function listActivityRecords(
  access: WorkspaceAccess,
  recordType: ActivityRecordType,
  wanted: { search: string } | { recordId: string },
  signal: AbortSignal,
): Promise<{ records: ActivityRecord[]; hasMore: boolean }> {
  const params = new URLSearchParams({ recordType });
  if ("recordId" in wanted) params.set("recordId", wanted.recordId);
  else if (wanted.search !== "") {
    params.set("search", wanted.search);
    params.set("language", i18n.language);
  }
  const { payload } = await readActivityPayload(`/api/workspace/activity/records?${params}`, access, signal);
  const { records, hasMore } = payload;
  if (!Array.isArray(records) || typeof hasMore !== "boolean") throw new Error("Invalid activity record list");
  return { records: records.map((record) => decodeRecord(recordType, record)), hasMore };
}

export type ActivityExportFormat = "csv" | "json";

export type DownloadedActivityExport = {
  blob: Blob;
  filename: string;
  contentDigest: string | null;
};

export async function exportActivity(
  filters: ActivityQueryFilters,
  format: ActivityExportFormat,
  signal: AbortSignal,
): Promise<DownloadedActivityExport> {
  const params = activityApiQueryParams(filters, null);
  params.set("format", format);
  if (format === "csv") params.set("separator", csvSeparator());
  const response = await fetch(`/api/workspace/activity/export?${params.toString()}`, {
    method: "GET",
    cache: "no-store",
    signal: withRequestTimeout(signal, EXPORT_TIMEOUT_MS),
  });
  signal.throwIfAborted();
  if (!response.ok) {
    throw new ApiError(response.status);
  }
  const blob = await response.blob();
  signal.throwIfAborted();
  const fallback = `workspace-activity.${format}`;
  return {
    blob,
    filename: parseFilename(response.headers.get("content-disposition"), fallback),
    contentDigest: response.headers.get("x-content-digest"),
  };
}
