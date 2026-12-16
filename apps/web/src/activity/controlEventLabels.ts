import { translate } from "../i18n/controlsFrameworks";
/** A change of an evidence request's due date; its `auditItemId` is the recorded change. */
export const dueDateChanged = "control_evidence_request_due_date_changed";

export const controlEventLabels = new Map([
  ["control_created", () => translate("controlCreated")],
  ["control_revised", () => translate("controlRevised")],
  ["control_retired", () => translate("controlRetiredText")],
  ["control_evidence_attached", () => translate("evidenceLinkedToControl")],
  ["control_manual_evidence_recorded", () => translate("manualEvidenceRecordedForControl")],
  ["control_evidence_requested", () => translate("evidenceRequestedForControl")],
  ["control_evidence_submitted", () => translate("evidenceSubmittedForControl")],
  ["control_evidence_submission_reviewed", () => translate("controlEvidenceSubmissionReviewed")],
  ["control_evidence_request_reassigned", () => translate("evidenceRequestReassignedText")],
  [dueDateChanged, () => translate("evidenceRequestDueDateChanged")],
  ["framework_requirement_mapped", () => translate("frameworkRequirementMappedToAControl")],
  ["framework_requirement_unmapped", () => translate("frameworkRequirementUnmappedFromAControl")],
  ["control_scope_unlinked", () => translate("scopeAssignmentRemovedFromControl")],
]);
