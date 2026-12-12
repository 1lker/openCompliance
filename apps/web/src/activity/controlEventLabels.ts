/** A change of an evidence request's due date; its `auditItemId` is the recorded change. */
export const dueDateChanged = "control_evidence_request_due_date_changed";

export const controlEventLabels = new Map([
  ["control_created", "Control created"],
  ["control_revised", "Control revised"],
  ["control_retired", "Control retired"],
  ["control_evidence_attached", "Evidence linked to control"],
  ["control_manual_evidence_recorded", "Manual evidence recorded for control"],
  ["control_evidence_requested", "Evidence requested for control"],
  ["control_evidence_submitted", "Evidence submitted for control"],
  ["control_evidence_submission_reviewed", "Control evidence submission reviewed"],
  ["control_evidence_request_reassigned", "Evidence request reassigned"],
  [dueDateChanged, "Evidence request due date changed"],
  ["framework_requirement_mapped", "Framework requirement mapped to a control"],
  ["framework_requirement_unmapped", "Framework requirement unmapped from a control"],
  ["control_scope_unlinked", "Scope assignment removed from control"],
]);
