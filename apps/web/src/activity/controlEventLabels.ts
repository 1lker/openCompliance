import { translate } from "../i18n/controlsFrameworks";
/** A change of an evidence request's due date; its `auditItemId` is the recorded change. */
export const dueDateChanged = "control_evidence_request_due_date_changed";

/** A recorded review of a control; its `auditItemId` is the review. */
export const controlReviewed = "control_reviewed";

/** Evidence unlinked from a control; `linkedEvidence` says what it was. */
export const controlEvidenceRemoved = "control_evidence_removed";

/** A linked document confirmed to still fit after its control changed; `linkedEvidence` says which. */
export const controlEvidenceConfirmed = "control_evidence_confirmed";

/** Control events that also name a part of the control, as their `auditItemId`. */
export const controlItemEvents: ReadonlySet<string> = new Set([dueDateChanged, controlReviewed]);

export const controlEventLabels = new Map([
  ["control_created", () => translate("controlCreated")],
  ["control_revised", () => translate("controlRevised")],
  ["control_retired", () => translate("controlRetiredText")],
  [controlReviewed, () => translate("controlReviewed")],
  ["control_evidence_attached", () => translate("evidenceLinkedToControl")],
  [controlEvidenceRemoved, () => translate("evidenceUnlinkedFromControl")],
  [controlEvidenceConfirmed, () => translate("documentConfirmedAfterChange")],
  ["control_manual_evidence_recorded", () => translate("manualEvidenceRecordedForControl")],
  ["control_evidence_requested", () => translate("evidenceRequestedForControl")],
  ["control_evidence_submitted", () => translate("evidenceSubmittedForControl")],
  ["control_evidence_submission_reviewed", () => translate("controlEvidenceSubmissionReviewed")],
  ["control_evidence_request_reassigned", () => translate("evidenceRequestReassignedText")],
  [dueDateChanged, () => translate("evidenceRequestDueDateChanged")],
  ["framework_requirement_mapped", () => translate("frameworkRequirementMappedToAControl")],
  ["framework_requirement_unmapped", () => translate("frameworkRequirementUnmappedFromAControl")],
  ["control_suggestion_dismissed", () => translate("suggestedControlDismissed")],
  ["control_scope_unlinked", () => translate("scopeAssignmentRemovedFromControl")],
]);
