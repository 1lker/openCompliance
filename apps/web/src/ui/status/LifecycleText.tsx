import { translate as adminText } from "../../i18n/workspaceAdmin";
import { translate as recordText } from "../../i18n/policiesRisksChecks";
import { translate as securityText } from "../../i18n/securityOperations";
import { translate } from "../../i18n/controlsFrameworks";
import { translate as privacyText } from "../../i18n/privacy";
import { translate as commonText } from "../../i18n/common";
import { translate as soc2Text } from "../../i18n/soc2Documents";
import type { IconName } from "@astryxdesign/core/Icon";
import type { ReactNode } from "react";
import { DateText } from "../DateText";
import type { OcIconName } from "../icons";
import { formOf, StatusMark, UNKNOWN_STATUS, type StatusForm, type StatusTextSize } from "./StatusMark";

type LifecycleEntry = {
  label: string;
  form: Exclude<StatusForm, "badge">;
  /** Only a plain state that waits for a date keeps a clock. */
  icon?: IconName | OcIconName;
};

const on = (label: string): LifecycleEntry => ({ label, form: "on" });
const plain = (label: string, icon?: IconName | OcIconName): LifecycleEntry => ({ label, form: "plain", icon });
const done = (label: string): LifecycleEntry => ({ label, form: "done" });
const progress = (label: string): LifecycleEntry => ({ label, form: "progress" });
const attention = (label: string): LifecycleEntry => ({ label, form: "attention" });
const failure = (label: string): LifecycleEntry => ({ label, form: "failure" });

/**
 * The state of a record or a piece of work, per record kind. A state that is only in effect (active,
 * enabled, published) is on; ended, revoked and retired are plain words; work
 * that waits on someone is in progress; a step that finished well is done, while a conclusion the
 * product does not judge (rejected, changed, a risk accepted instead of fixed) is a plain word;
 * only a state where someone must act asks for attention.
 *
 * One rule picks between on and done: when an attention or failure state of the kind is the bad answer to the
 * same question, the state is the good answer (in force next to missing, encrypted next to not encrypted), so it
 * is done; a state that only says something is in effect is on, even when an unrelated state of its kind asks
 * for attention (a redacted copy beside an active hold, a person still within onboarding grace).
 */
export const LIFECYCLES = {
  governance: {
    get active() { return on(recordText("registers.active")); },
    get retired() { return plain(recordText("registers.retired")); },
    get not_applicable() { return plain(recordText("registers.not_applicable"), "oc:notApplicable"); },
    get planned() { return plain(recordText("registers.planned")); },
    get in_development() { return progress(recordText("registers.in_development")); },
    get in_use() { return on(recordText("registers.in_use")); },
  },
  assessment: {
    get draft() { return plain(privacyText("assessment.draft")); },
    get in_review() { return progress(privacyText("assessment.in_review")); },
    get approved() { return done(privacyText("assessment.approved")); },
    get needs_update() { return attention(privacyText("assessment.needs_update")); },
  },
  record: {
    get draft() { return plain(recordText("risks.draft")); },
    get in_review() { return progress(commonText("lifecycle.record.in_review")); },
    get approved() { return done(recordText("drafts.approved")); },
    get in_force() { return on(commonText("lifecycle.record.in_force")); },
    get superseded() { return plain(securityText("prowler.finding.superseded")); },
    get active() { return on(securityText("prowler.active")); },
    get ended() { return plain(recordText("status.ended")); },
    get revoked() { return plain(commonText("lifecycle.record.revoked")); },
    get retired() { return plain(recordText("rules.retired")); },
    get withdrawn() { return plain(commonText("lifecycle.record.withdrawn")); },
    get dismissed() { return plain(recordText("drafts.dismissed")); },
  },
  policy: {
    get draft() { return plain(recordText("policies.draft")); },
    get in_review() { return progress(recordText("policies.inReview")); },
    get changes_requested() { return attention(recordText("policies.changesRequested")); },
    get approved() { return done(recordText("policies.approved")); },
    get in_force() { return done(recordText("policies.inForce")); },
    get superseded() { return plain(recordText("policies.superseded")); },
    get retired() { return plain(recordText("policies.retired")); },
  },
  signature_request: {
    get pending() { return progress(recordText("seals.pending")); },
    get completed() { return done(recordText("seals.completed")); },
    get refused() { return plain(recordText("seals.refused")); },
    get cancelled() { return plain(recordText("seals.cancelled")); },
  },
  signature_recipient: {
    get waiting() { return progress(recordText("policies.awaitingSignature")); },
    get unsigned() { return plain(recordText("seals.unsigned")); },
  },
  policy_acknowledgement: {
    get overdue() { return failure(recordText("ack.overdue")); },
    get pending() { return progress(recordText("ack.pending")); },
    get acknowledged() { return done(recordText("ack.acknowledged")); },
    get excluded() { return plain(recordText("ack.excluded")); },
    get not_required() { return plain(recordText("ack.notRequired"), "oc:notApplicable"); },
  },
  required_policy: {
    get missing() { return attention(recordText("status.missing")); },
    get in_force() { return done(recordText("policies.inForce")); },
    get due_for_review() { return attention(recordText("status.dueForReview")); },
  },
  scope: {
    get pending() { return plain(adminText("lifecycle.scope.pending"), "clock"); },
    get active() { return on(adminText("lifecycle.scope.active")); },
    get retiring() { return plain(adminText("lifecycle.scope.retiring"), "clock"); },
    get retired() { return plain(adminText("lifecycle.scope.retired")); },
  },
  engagement: {
    get draft() { return plain(commonText("lifecycle.engagement.draft")); },
    get access_scheduled() { return plain(commonText("lifecycle.engagement.access_scheduled"), "clock"); },
    get released() { return on(commonText("lifecycle.engagement.released")); },
    get in_review() { return progress(commonText("lifecycle.engagement.in_review")); },
    get completed() { return done(commonText("lifecycle.engagement.completed")); },
    get access_ended() { return plain(commonText("lifecycle.engagement.access_ended")); },
    get reviewer_removed() { return plain(commonText("lifecycle.engagement.reviewer_removed")); },
  },
  framework: {
    get active() { return on(translate("active")); },
    get not_active() { return plain(translate("notActive")); },
  },
  vendor: {
    get proposed() { return progress(commonText("lifecycle.vendor.proposed")); },
    get approved() { return done(commonText("lifecycle.vendor.approved")); },
    get in_use() { return on(commonText("lifecycle.vendor.in_use")); },
    get ended() { return plain(commonText("lifecycle.vendor.ended")); },
  },
  member: {
    get invited() { return progress(adminText("lifecycle.member.invited")); },
    get invitation_expired() { return attention(adminText("lifecycle.member.invitation_expired")); },
    get not_signed_in() { return plain(adminText("members.notSignedIn")); },
    get active() { return on(adminText("lifecycle.member.active")); },
    get ended() { return plain(adminText("lifecycle.member.ended")); },
  },
  api_token: {
    get active() { return on(adminText("lifecycle.api_token.active")); },
    get expired() { return plain(adminText("lifecycle.api_token.expired")); },
    get revoked() { return plain(adminText("lifecycle.api_token.revoked")); },
  },
  test: {
    get enabled() { return on(securityText("tests.enabled")); },
    get disabled() { return plain(securityText("tests.disabled")); },
  },
  test_rule: {
    get unknown_version() { return attention(securityText("tests.unknownRuleVersion")); },
  },
  custom_rule: {
    get reported() { return done(securityText("tests.reported")); },
    get not_reported() { return attention(securityText("tests.notReported")); },
  },
  finding: {
    get awaiting_report() { return progress(commonText("lifecycle.finding.awaiting_report")); },
    get finding_confirmed() { return attention(commonText("lifecycle.finding.finding_confirmed")); },
    get still_open() { return attention(commonText("lifecycle.finding.still_open")); },
    get inconclusive() { return attention(commonText("lifecycle.finding.inconclusive")); },
    get resolved() { return done(commonText("lifecycle.finding.resolved")); },
  },
  control_review: {
    get confirmed_unchanged() { return done(translate("confirmedUnchanged")); },
    get changed() { return plain(translate("changed")); },
    get not_applicable() { return plain(translate("notApplicableAnyMore"), "oc:notApplicable"); },
    get needs_work() { return attention(translate("needsWork")); },
  },
  register_approval: {
    get not_approved() { return plain(commonText("lifecycle.register_approval.not_approved")); },
    get approved() { return done(commonText("lifecycle.register_approval.approved")); },
    get changed() { return attention(commonText("lifecycle.register_approval.changed")); },
  },
  remediation: {
    get unassigned() { return attention(securityText("remediation.status.unassigned")); },
    get needs_owner() { return attention(securityText("remediation.status.needs_owner")); },
    get open() { return progress(securityText("remediation.status.open")); },
    get fixed() { return progress(securityText("remediation.status.fixed")); },
    get verified() { return done(securityText("remediation.status.verified")); },
    get closed() { return done(securityText("remediation.status.closed")); },
    get not_relevant() { return plain(securityText("remediation.status.not_relevant")); },
  },
  /** A free-form task: open until its owner completes it, or program management closes it as not relevant. */
  task: {
    get open() { return progress(adminText("lifecycle.task.open")); },
    get done() { return done(adminText("lifecycle.task.done")); },
    get not_relevant() { return plain(adminText("lifecycle.task.not_relevant")); },
  },
  treatment_item: {
    get open() { return progress(commonText("lifecycle.treatment_item.open")); },
    get in_progress() { return progress(recordText("risks.inProgress")); },
    get completed() { return done(recordText("risks.completed")); },
  },
  exception: {
    get pending() { return progress(recordText("status.pendingDecision")); },
    get approved() { return done(recordText("exceptions.approved")); },
    get rejected() { return plain(recordText("exceptions.rejected")); },
    get withdrawn() { return plain(recordText("status.withdrawn")); },
    get expired() { return attention(recordText("status.expired")); },
    get lapsed() { return plain(recordText("status.lapsed")); },
    get undecidable() { return plain(recordText("status.undecidable")); },
    get ended() { return plain(recordText("policyExceptions.ended")); },
  },
  risk_acceptance: {
    get pending() { return progress(recordText("risks.awaitingApproval")); },
    get approved() { return done(recordText("risks.accepted")); },
    get review_due() { return attention(recordText("risks.reviewDue")); },
    get rejected() { return plain(recordText("status.notAccepted")); },
    get withdrawn() { return plain(recordText("status.withdrawn")); },
    get lapsed() { return plain(recordText("status.lapsed")); },
    get superseded() { return plain(recordText("status.earlierRevision")); },
  },
  follow_up: {
    get open() { return progress(commonText("lifecycle.follow_up.open")); },
    get responded() { return progress(commonText("lifecycle.follow_up.responded")); },
    get resolved() { return done(commonText("lifecycle.follow_up.resolved")); },
    get superseded() { return plain(commonText("lifecycle.follow_up.superseded")); },
  },
  evidence_request: {
    get submitted() { return done(translate("submitted")); },
    get awaiting_review() { return progress(translate("waitingForReview")); },
    get covered() { return done(translate("coveredByOtherEvidence")); },
    get returned() { return progress(translate("returnedForChangesText")); },
    get rejected() { return plain(translate("rejected")); },
    get assignee_inactive() { return attention(translate("assigneeNoLongerActive")); },
  },
  evidence_review: { get not_independent() { return attention(translate("noIndependentReviewer")); } },
  stored_file: { get reference_only() { return plain(commonText("lifecycle.stored_file.reference_only")); } },
  trust_center_document: {
    get published() { return on(commonText("lifecycle.trust_center_document.published")); },
    get withdrawn() { return plain(commonText("lifecycle.trust_center_document.withdrawn")); },
  },
  trust_center_policy: {
    get not_public() { return plain(commonText("lifecycle.trust_center_policy.not_public")); },
    get public() { return on(commonText("lifecycle.trust_center_policy.public")); },
    get page_hidden() { return plain(commonText("lifecycle.trust_center_policy.page_hidden")); },
    get waiting_for_revision() { return attention(commonText("lifecycle.trust_center_policy.waiting_for_revision")); },
    get not_in_force() { return plain(commonText("lifecycle.trust_center_policy.not_in_force")); },
  },
  trust_center_domain: {
    get unverified() { return attention(commonText("lifecycle.trust_center_domain.unverified")); },
    get verified() { return done(commonText("lifecycle.trust_center_domain.verified")); },
    get certificate_pending() { return progress(commonText("lifecycle.trust_center_domain.certificate_pending")); },
    get not_reachable() { return attention(commonText("lifecycle.trust_center_domain.not_reachable")); },
    get certificate_refused() { return attention(commonText("lifecycle.trust_center_domain.certificate_refused")); },
    get live() { return done(commonText("lifecycle.trust_center_domain.live")); },
  },
  trust_center_access: {
    get pending() { return attention(commonText("lifecycle.trust_center_access.pending")); },
    get approved() { return on(commonText("lifecycle.trust_center_access.approved")); },
    get expired() { return plain(commonText("lifecycle.trust_center_access.expired")); },
    get declined() { return plain(commonText("lifecycle.trust_center_access.declined")); },
    get revoked() { return plain(commonText("lifecycle.trust_center_access.revoked")); },
  },
  access_review: {
    get in_review() { return progress(commonText("lifecycle.access_review.in_review")); },
    get overdue() { return failure(commonText("lifecycle.access_review.overdue")); },
    get completed() { return done(commonText("lifecycle.access_review.completed")); },
  },
  access_review_account: {
    get to_decide() { return attention(commonText("lifecycle.access_review_account.to_decide")); },
    get kept() { return plain(commonText("lifecycle.access_review_account.kept")); },
    get removal_open() { return attention(commonText("lifecycle.access_review_account.removal_open")); },
    get removed() { return done(commonText("lifecycle.access_review_account.removed")); },
  },
  asset: {
    get active() { return on(commonText("lifecycle.asset.active")); },
    get not_seen() { return attention(commonText("lifecycle.asset.not_seen")); },
    get removed() { return attention(commonText("lifecycle.asset.removed")); },
    get retired() { return plain(commonText("lifecycle.asset.retired")); },
  },
  processing_activity: {
    get active() { return on(privacyText("processing.status.active")); },
    get retired() { return plain(privacyText("processing.status.retired")); },
  },
  processing_scope: {
    get pending() { return plain(privacyText("processing.scope.pending"), "clock"); },
    get active() { return on(privacyText("processing.status.active")); },
    get retiring() { return plain(privacyText("processing.scope.retiring"), "clock"); },
    get retired() { return plain(privacyText("processing.status.retired")); },
  },
  dsr_task: {
    get open() { return progress(privacyText("dsr.open")); },
    get fixed() { return progress(privacyText("dsr.awaitingVerification")); },
    get verified() { return done(privacyText("dsr.verified")); },
    get closed() { return done(privacyText("dsr.taskClosedStatus")); },
  },
  dsr_retention: {
    get active_hold() { return attention(privacyText("retention.activeHold")); },
    get tombstoned() { return plain(privacyText("retention.tombstoned")); },
  },
  soc2_document: {
    get draft() { return plain(soc2Text("state.draft")); },
    get approved() { return done(soc2Text("state.approved")); },
    get signed() { return done(soc2Text("state.signed")); },
  },
  questionnaire: {
    get open() { return progress(privacyText("questionnaires.state.open")); },
    get overdue() { return failure(privacyText("questionnaires.state.overdue")); },
    get completed() { return done(privacyText("questionnaires.state.completed")); },
  },
  questionnaire_question: {
    get open() { return plain(privacyText("questionnaires.questionState.open")); },
    get suggested() { return progress(privacyText("questionnaires.questionState.suggested")); },
    get drafted() { return progress(privacyText("questionnaires.questionState.drafted")); },
    get approved() { return done(privacyText("questionnaires.questionState.approved")); },
  },
  repository: {
    get selected() { return on(commonText("lifecycle.repository.selected")); },
    get out_of_scope() { return plain(commonText("lifecycle.repository.out_of_scope")); },
    get undecided() { return attention(commonText("lifecycle.repository.undecided")); },
  },
  repository_change: {
    get undecided() { return attention(commonText("lifecycle.repository_change.undecided")); },
    get no_scope_entry() { return attention(commonText("lifecycle.repository_change.no_scope_entry")); },
    get scope_entry_retired() { return attention(commonText("lifecycle.repository_change.scope_entry_retired")); },
    get no_longer_accessible() { return attention(commonText("lifecycle.repository_change.no_longer_accessible")); },
    get renamed() { return attention(commonText("lifecycle.repository_change.renamed")); },
    get transferred() { return attention(commonText("lifecycle.repository_change.transferred")); },
    get archived() { return attention(commonText("lifecycle.repository_change.archived")); },
  },
  pin: { get pinned() { return on(commonText("lifecycle.pin.pinned")); } },
  prowler_verdict: {
    get excepted() { return plain(securityText("prowler.excepted")); },
  },
  prowler_suggestion: {
    get pending() { return progress(securityText("prowler.suggestions.pending")); },
    get confirmed() { return done(securityText("prowler.suggestions.confirmed")); },
    get dismissed() { return plain(securityText("prowler.suggestions.dismissed")); },
  },
  engagement_at_export: {
    get open() { return on(commonText("lifecycle.engagement_at_export.open")); },
    get completed() { return done(commonText("lifecycle.engagement_at_export.completed")); },
    get revoked() { return plain(commonText("lifecycle.engagement_at_export.revoked")); },
  },
  download: {
    get matched() { return done(securityText("prowler.source.matched")); },
    get unverified() { return attention(securityText("prowler.source.unverifiedStatus")); },
  },
  two_step_enrollment: {
    get enrolled() { return done(commonText("lifecycle.two_step_enrollment.enrolled")); },
    get not_enrolled() { return attention(commonText("lifecycle.two_step_enrollment.not_enrolled")); },
  },
  two_step_enforcement: {
    get enforced() { return done(commonText("lifecycle.two_step_enforcement.enforced")); },
    get not_enforced() { return attention(commonText("lifecycle.two_step_enforcement.not_enforced")); },
  },
  connector_run: {
    get running() { return progress(adminText("lifecycle.connector_run.running")); },
  },
  task_sync_link: {
    get waiting() { return plain(adminText("lifecycle.task_sync_link.waiting")); },
    get in_sync() { return done(adminText("lifecycle.task_sync_link.in_sync")); },
    get conflict() { return attention(adminText("lifecycle.task_sync_link.conflict")); },
  },
  test_ticket: {
    get open() { return progress(adminText("lifecycle.test_ticket.open")); },
    get closed() { return plain(adminText("lifecycle.test_ticket.closed")); },
    get removed() { return plain(adminText("lifecycle.test_ticket.removed")); },
    get unfollowed() { return plain(adminText("lifecycle.test_ticket.unfollowed")); },
    get not_visible() { return attention(adminText("lifecycle.test_ticket.not_visible")); },
    get unconfirmed() { return attention(adminText("lifecycle.test_ticket.unconfirmed")); },
  },
  okta_enrollment: {
    get enrolled() { return done(commonText("lifecycle.okta_enrollment.enrolled")); },
    get not_enrolled() { return attention(commonText("lifecycle.okta_enrollment.not_enrolled")); },
    get undetermined() { return attention(commonText("lifecycle.okta_enrollment.undetermined")); },
  },
  okta_enforcement: {
    get enforced() { return done(commonText("lifecycle.okta_enforcement.enforced")); },
    get not_enforced() { return attention(commonText("lifecycle.okta_enforcement.not_enforced")); },
    get undetermined() { return attention(commonText("lifecycle.okta_enforcement.undetermined")); },
  },
  okta_standing: {
    get deactivated() { return plain(commonText("lifecycle.okta_standing.deactivated")); },
    get suspended() { return plain(commonText("lifecycle.okta_standing.suspended")); },
    get excluded() { return plain(commonText("lifecycle.okta_standing.excluded")); },
    get outside_roster() { return attention(commonText("lifecycle.okta_standing.outside_roster")); },
    get unread() { return attention(commonText("lifecycle.okta_standing.unread")); },
  },
  connector_scope: {
    get granted() { return done(adminText("lifecycle.connector_scope.granted")); },
    get missing() { return attention(adminText("lifecycle.connector_scope.missing")); },
    get unchecked() { return plain(adminText("lifecycle.connector_scope.unchecked")); },
    get unread() { return plain(adminText("lifecycle.connector_scope.unread")); },
  },
  entra_roster: {
    get not_evaluated() { return attention(commonText("lifecycle.entra_roster.not_evaluated")); },
    get outside_roster() { return attention(commonText("lifecycle.entra_roster.outside_roster")); },
    get holds_no_role() { return attention(commonText("lifecycle.entra_roster.holds_no_role")); },
    get checked() { return done(commonText("lifecycle.entra_roster.checked")); },
    get exclusion_expired() { return attention(commonText("lifecycle.entra_roster.exclusion_expired")); },
    get excluded() { return plain(commonText("lifecycle.entra_roster.excluded")); },
  },
  google_roster_difference: {
    get roles_changed() { return attention(commonText("lifecycle.google_roster_difference.roles_changed")); },
    get excluded_earlier() { return attention(commonText("lifecycle.google_roster_difference.excluded_earlier")); },
  },
  people_joins_roster: {
    get partial_export() { return attention(commonText("lifecycle.people_joins_roster.partial_export")); },
    get records_conflict() { return attention(commonText("lifecycle.people_joins_roster.records_conflict")); },
  },
  rippling_device: {
    get encrypted() { return done(commonText("lifecycle.rippling_device.encrypted")); },
    get not_encrypted() { return attention(commonText("lifecycle.rippling_device.not_encrypted")); },
    get encryption_unknown() { return attention(commonText("lifecycle.rippling_device.encryption_unknown")); },
    get sync_stale() { return attention(commonText("lifecycle.rippling_device.sync_stale")); },
    get management_unknown() { return attention(commonText("lifecycle.rippling_device.management_unknown")); },
    get lifecycle_unknown() { return attention(commonText("lifecycle.rippling_device.lifecycle_unknown")); },
    get platform_unknown() { return attention(commonText("lifecycle.rippling_device.platform_unknown")); },
    get not_decided() { return attention(commonText("lifecycle.rippling_device.not_decided")); },
    get out_of_scope() { return plain(commonText("lifecycle.rippling_device.out_of_scope")); },
  },
  intune_disk_encryption: {
    get encrypted() { return done(commonText("lifecycle.intune_disk_encryption.encrypted")); },
    get not_encrypted() { return attention(commonText("lifecycle.intune_disk_encryption.not_encrypted")); },
    get encryption_unknown() { return attention(commonText("lifecycle.intune_disk_encryption.encryption_unknown")); },
    get sync_stale() { return attention(commonText("lifecycle.intune_disk_encryption.sync_stale")); },
    get owner_type_unknown() { return attention(commonText("lifecycle.intune_disk_encryption.owner_type_unknown")); },
    get platform_unknown() { return attention(commonText("lifecycle.intune_disk_encryption.platform_unknown")); },
    get not_decided() { return attention(commonText("lifecycle.intune_disk_encryption.not_decided")); },
    get out_of_scope() { return plain(commonText("lifecycle.intune_disk_encryption.out_of_scope")); },
  },
  intune_antimalware: {
    get compliant() { return done(commonText("lifecycle.intune_antimalware.compliant")); },
    get non_compliant() { return attention(commonText("lifecycle.intune_antimalware.non_compliant")); },
    get not_assigned() { return attention(commonText("lifecycle.intune_antimalware.not_assigned")); },
    get status_stale() { return attention(commonText("lifecycle.intune_antimalware.status_stale")); },
    get status_undecided() { return attention(commonText("lifecycle.intune_antimalware.status_undecided")); },
    get owner_type_unknown() { return attention(commonText("lifecycle.intune_antimalware.owner_type_unknown")); },
    get platform_unknown() { return attention(commonText("lifecycle.intune_antimalware.platform_unknown")); },
    get not_decided() { return attention(commonText("lifecycle.intune_antimalware.not_decided")); },
    get out_of_scope() { return plain(commonText("lifecycle.intune_antimalware.out_of_scope")); },
  },
  intune_defender: {
    get protected() { return done(commonText("lifecycle.intune_defender.protected")); },
    get protection_off() { return attention(commonText("lifecycle.intune_defender.protection_off")); },
    get protection_state_missing() { return attention(commonText("lifecycle.intune_defender.protection_state_missing")); },
    get protection_fields_unknown() { return attention(commonText("lifecycle.intune_defender.protection_fields_unknown")); },
    get report_stale() { return attention(commonText("lifecycle.intune_defender.report_stale")); },
    get owner_type_unknown() { return attention(commonText("lifecycle.intune_defender.owner_type_unknown")); },
    get platform_unknown() { return attention(commonText("lifecycle.intune_defender.platform_unknown")); },
    get not_decided() { return attention(commonText("lifecycle.intune_defender.not_decided")); },
    get out_of_scope() { return plain(commonText("lifecycle.intune_defender.out_of_scope")); },
  },
  jamf_pro_filevault: {
    get encrypted() { return done(commonText("lifecycle.jamf_pro_filevault.encrypted")); },
    get not_encrypted() { return attention(commonText("lifecycle.jamf_pro_filevault.not_encrypted")); },
    get undecided_state() { return attention(commonText("lifecycle.jamf_pro_filevault.undecided_state")); },
    get state_unknown() { return attention(commonText("lifecycle.jamf_pro_filevault.state_unknown")); },
    get inventory_stale() { return attention(commonText("lifecycle.jamf_pro_filevault.inventory_stale")); },
    get management_unknown() { return attention(commonText("lifecycle.jamf_pro_filevault.management_unknown")); },
    get not_decided() { return attention(commonText("lifecycle.jamf_pro_filevault.not_decided")); },
    get out_of_scope() { return plain(commonText("lifecycle.jamf_pro_filevault.out_of_scope")); },
  },
  jamf_pro_antimalware: {
    get installed() { return done(commonText("lifecycle.jamf_pro_antimalware.installed")); },
    get missing() { return attention(commonText("lifecycle.jamf_pro_antimalware.missing")); },
    get applications_unknown() { return attention(commonText("lifecycle.jamf_pro_antimalware.applications_unknown")); },
    get inventory_stale() { return attention(commonText("lifecycle.jamf_pro_antimalware.inventory_stale")); },
    get management_unknown() { return attention(commonText("lifecycle.jamf_pro_antimalware.management_unknown")); },
    get not_decided() { return attention(commonText("lifecycle.jamf_pro_antimalware.not_decided")); },
    get out_of_scope() { return plain(commonText("lifecycle.jamf_pro_antimalware.out_of_scope")); },
  },
  kandji_filevault: {
    get encrypted() { return done(commonText("lifecycle.kandji_filevault.encrypted")); },
    get not_encrypted() { return attention(commonText("lifecycle.kandji_filevault.not_encrypted")); },
    get key_not_escrowed() { return attention(commonText("lifecycle.kandji_filevault.key_not_escrowed")); },
    get missing_encryption_report() { return attention(commonText("lifecycle.kandji_filevault.missing_encryption_report")); },
    get missing_from_roster() { return attention(commonText("lifecycle.kandji_filevault.missing_from_roster")); },
    get missing_serial() { return attention(commonText("lifecycle.kandji_filevault.missing_serial")); },
    get checkin_stale() { return attention(commonText("lifecycle.kandji_filevault.checkin_stale")); },
    get state_unknown() { return attention(commonText("lifecycle.kandji_filevault.state_unknown")); },
    get platform_unknown() { return attention(commonText("lifecycle.kandji_filevault.platform_unknown")); },
    get management_unknown() { return attention(commonText("lifecycle.kandji_filevault.management_unknown")); },
    get not_decided() { return attention(commonText("lifecycle.kandji_filevault.not_decided")); },
    get out_of_scope() { return plain(commonText("lifecycle.kandji_filevault.out_of_scope")); },
  },
  jumpcloud_disk_encryption: {
    get encrypted() { return done(commonText("lifecycle.jumpcloud_disk_encryption.encrypted")); },
    get not_encrypted() { return attention(commonText("lifecycle.jumpcloud_disk_encryption.not_encrypted")); },
    get key_not_escrowed() { return attention(commonText("lifecycle.jumpcloud_disk_encryption.key_not_escrowed")); },
    get missing_encryption_report() { return attention(commonText("lifecycle.jumpcloud_disk_encryption.missing_encryption_report")); },
    get missing_from_roster() { return attention(commonText("lifecycle.jumpcloud_disk_encryption.missing_from_roster")); },
    get missing_serial() { return attention(commonText("lifecycle.jumpcloud_disk_encryption.missing_serial")); },
    get checkin_stale() { return attention(commonText("lifecycle.jumpcloud_disk_encryption.checkin_stale")); },
    get undecided_state() { return attention(commonText("lifecycle.jumpcloud_disk_encryption.undecided_state")); },
    get platform_unknown() { return attention(commonText("lifecycle.jumpcloud_disk_encryption.platform_unknown")); },
    get not_decided() { return attention(commonText("lifecycle.jumpcloud_disk_encryption.not_decided")); },
    get out_of_scope() { return plain(commonText("lifecycle.jumpcloud_disk_encryption.out_of_scope")); },
  },
  fleet_disk_encryption: {
    get encrypted() { return done(adminText("lifecycle.fleet_disk_encryption.encrypted")); },
    get not_encrypted() { return attention(adminText("lifecycle.fleet_disk_encryption.not_encrypted")); },
    get not_reported() { return attention(adminText("lifecycle.fleet_disk_encryption.not_reported")); },
    get stale() { return attention(adminText("lifecycle.fleet_disk_encryption.stale")); },
    get platform_unknown() { return attention(adminText("lifecycle.fleet_disk_encryption.platform_unknown")); },
    get not_decided() { return attention(adminText("lifecycle.fleet_disk_encryption.not_decided")); },
    get superseded() { return plain(adminText("lifecycle.fleet_disk_encryption.superseded")); },
    get out_of_scope() { return plain(adminText("lifecycle.fleet_disk_encryption.out_of_scope")); },
  },
  personio_roster: {
    get complete() { return done(adminText("lifecycle.personio_roster.complete")); },
    get missing_email() { return attention(adminText("lifecycle.personio_roster.missing_email")); },
    get status_unknown() { return attention(adminText("lifecycle.personio_roster.status_unknown")); },
    get out_of_scope() { return plain(adminText("lifecycle.personio_roster.out_of_scope")); },
  },
  hibob_roster: {
    get complete() { return done(adminText("lifecycle.hibob_roster.complete")); },
    get missing_email() { return attention(adminText("lifecycle.hibob_roster.missing_email")); },
    get email_hidden() { return attention(adminText("lifecycle.hibob_roster.email_hidden")); },
    get status_unknown() { return attention(adminText("lifecycle.hibob_roster.status_unknown")); },
    get not_started() { return plain(adminText("lifecycle.hibob_roster.not_started")); },
    get left() { return plain(adminText("lifecycle.hibob_roster.left")); },
  },
  auth0_factor: {
    get enabled() { return done(adminText("lifecycle.auth0_factor.enabled")); },
    get fallback() { return plain(adminText("lifecycle.auth0_factor.fallback")); },
    get off() { return plain(adminText("lifecycle.auth0_factor.off")); },
  },
  tailscale_key_expiry: {
    get expires() { return done(adminText("lifecycle.tailscale_key_expiry.expires")); },
    get expiry_off() { return attention(adminText("lifecycle.tailscale_key_expiry.expiry_off")); },
    get not_reported() { return attention(adminText("lifecycle.tailscale_key_expiry.not_reported")); },
    get out_of_scope() { return plain(adminText("lifecycle.tailscale_key_expiry.out_of_scope")); },
  },
  sentinelone_protection: {
    get protected() { return done(adminText("lifecycle.sentinelone_protection.protected")); },
    get disabled() { return attention(adminText("lifecycle.sentinelone_protection.disabled")); },
    get detect_only() { return attention(adminText("lifecycle.sentinelone_protection.detect_only")); },
    get not_reported() { return attention(adminText("lifecycle.sentinelone_protection.not_reported")); },
    get stale() { return attention(adminText("lifecycle.sentinelone_protection.stale")); },
    get not_decided() { return attention(adminText("lifecycle.sentinelone_protection.not_decided")); },
    get out_of_scope() { return plain(adminText("lifecycle.sentinelone_protection.out_of_scope")); },
  },
  connector_account: {
    get two_factor() { return done(adminText("lifecycle.connector_account.two_factor")); },
    get sso() { return done(adminText("lifecycle.connector_account.sso")); },
    get allowed_domain() { return done(adminText("lifecycle.connector_account.allowed_domain")); },
    get no_two_factor() { return attention(adminText("lifecycle.connector_account.no_two_factor")); },
    get other_domain() { return attention(adminText("lifecycle.connector_account.other_domain")); },
    get sso_unconfirmed() { return attention(adminText("lifecycle.connector_account.sso_unconfirmed")); },
    get not_reported() { return attention(adminText("lifecycle.connector_account.not_reported")); },
    get no_email() { return attention(adminText("lifecycle.connector_account.no_email")); },
    get not_decided() { return attention(adminText("lifecycle.connector_account.not_decided")); },
    get invited() { return plain(adminText("lifecycle.connector_account.invited")); },
    get suspended() { return plain(adminText("lifecycle.connector_account.suspended")); },
    get bot() { return plain(adminText("lifecycle.connector_account.bot")); },
    get excluded() { return plain(adminText("lifecycle.connector_account.excluded")); },
  },
  confluence_space: {
    get restricted() { return done(adminText("lifecycle.confluence_space.restricted")); },
    get anonymous() { return attention(adminText("lifecycle.confluence_space.anonymous")); },
    get not_read() { return attention(adminText("lifecycle.confluence_space.not_read")); },
    get excluded() { return plain(adminText("lifecycle.confluence_space.excluded")); },
  },
  terraform_workspace: {
    get needs_approval() { return done(adminText("lifecycle.terraform_workspace.needs_approval")); },
    get applies_automatically() { return attention(adminText("lifecycle.terraform_workspace.applies_automatically")); },
    get runs_locally() { return attention(adminText("lifecycle.terraform_workspace.runs_locally")); },
    get not_reported() { return attention(adminText("lifecycle.terraform_workspace.not_reported")); },
  },
  sophos_central_computer: {
    get covered() { return done(adminText("lifecycle.sophos_central_computer.covered")); },
    get unhealthy() { return attention(adminText("lifecycle.sophos_central_computer.unhealthy")); },
    get stale() { return attention(adminText("lifecycle.sophos_central_computer.stale")); },
    get unmatched() { return attention(adminText("lifecycle.sophos_central_computer.unmatched")); },
    get ambiguous() { return attention(adminText("lifecycle.sophos_central_computer.ambiguous")); },
    get health_unknown() { return attention(adminText("lifecycle.sophos_central_computer.health_unknown")); },
    get last_seen_unknown() { return attention(adminText("lifecycle.sophos_central_computer.last_seen_unknown")); },
    get no_match_key() { return attention(adminText("lifecycle.sophos_central_computer.no_match_key")); },
    get platform_unknown() { return attention(adminText("lifecycle.sophos_central_computer.platform_unknown")); },
    get excluded() { return plain(adminText("lifecycle.sophos_central_computer.excluded")); },
    get out_of_scope() { return plain(adminText("lifecycle.sophos_central_computer.out_of_scope")); },
    get not_decided() { return attention(adminText("lifecycle.sophos_central_computer.not_decided")); },
  },
  scanner_asset: {
    get recent() { return done(adminText("lifecycle.scanner_asset.recent")); },
    get stale() { return attention(adminText("lifecycle.scanner_asset.stale")); },
    get never_scanned() { return attention(adminText("lifecycle.scanner_asset.never_scanned")); },
    get missing_from_scanner() { return attention(adminText("lifecycle.scanner_asset.missing_from_scanner")); },
    get not_decided() { return attention(adminText("lifecycle.scanner_asset.not_decided")); },
  },
  scanner_finding: {
    get past_deadline() { return attention(adminText("lifecycle.scanner_finding.past_deadline")); },
    get missing_first_found() { return attention(adminText("lifecycle.scanner_finding.missing_first_found")); },
    get deadline_unset() { return attention(adminText("lifecycle.scanner_finding.deadline_unset")); },
    get within_deadline() { return progress(adminText("lifecycle.scanner_finding.within_deadline")); },
    get accepted() { return plain(adminText("lifecycle.scanner_finding.accepted")); },
    get false_positive() { return plain(adminText("lifecycle.scanner_finding.false_positive")); },
  },
  snowflake_user: {
    get mfa_on() { return done(adminText("lifecycle.snowflake_user.mfa_on")); },
    get sso_verified() { return done(adminText("lifecycle.snowflake_user.sso_verified")); },
    get mfa_and_sso_off() { return attention(adminText("lifecycle.snowflake_user.mfa_and_sso_off")); },
    get mfa_bypassed() { return attention(adminText("lifecycle.snowflake_user.mfa_bypassed")); },
    get service_account() { return plain(adminText("lifecycle.snowflake_user.service_account")); },
    get disabled_or_deleted() { return plain(adminText("lifecycle.snowflake_user.disabled_or_deleted")); },
  },
  crowdstrike_falcon_computer: {
    get covered() { return done(commonText("lifecycle.crowdstrike_falcon_computer.covered")); },
    get stale() { return attention(commonText("lifecycle.crowdstrike_falcon_computer.stale")); },
    get unmatched() { return attention(commonText("lifecycle.crowdstrike_falcon_computer.unmatched")); },
    get ambiguous() { return attention(commonText("lifecycle.crowdstrike_falcon_computer.ambiguous")); },
    get last_seen_unknown() { return attention(commonText("lifecycle.crowdstrike_falcon_computer.last_seen_unknown")); },
    get no_match_key() { return attention(commonText("lifecycle.crowdstrike_falcon_computer.no_match_key")); },
    get platform_unknown() { return attention(commonText("lifecycle.crowdstrike_falcon_computer.platform_unknown")); },
    get excluded() { return plain(commonText("lifecycle.crowdstrike_falcon_computer.excluded")); },
    get out_of_scope() { return plain(commonText("lifecycle.crowdstrike_falcon_computer.out_of_scope")); },
    get not_decided() { return attention(commonText("lifecycle.crowdstrike_falcon_computer.not_decided")); },
  },
  microsoft_defender_endpoint_computer: {
    get onboarded() { return done(commonText("lifecycle.microsoft_defender_endpoint_computer.onboarded")); },
    get not_onboarded() { return attention(commonText("lifecycle.microsoft_defender_endpoint_computer.not_onboarded")); },
    get stale() { return attention(commonText("lifecycle.microsoft_defender_endpoint_computer.stale")); },
    get unmatched() { return attention(commonText("lifecycle.microsoft_defender_endpoint_computer.unmatched")); },
    get onboarding_unknown() { return attention(commonText("lifecycle.microsoft_defender_endpoint_computer.onboarding_unknown")); },
    get last_seen_unknown() { return attention(commonText("lifecycle.microsoft_defender_endpoint_computer.last_seen_unknown")); },
    get ambiguous() { return attention(commonText("lifecycle.microsoft_defender_endpoint_computer.ambiguous")); },
    get no_match_key() { return attention(commonText("lifecycle.microsoft_defender_endpoint_computer.no_match_key")); },
    get platform_unknown() { return attention(commonText("lifecycle.microsoft_defender_endpoint_computer.platform_unknown")); },
    get excluded() { return plain(commonText("lifecycle.microsoft_defender_endpoint_computer.excluded")); },
    get out_of_scope() { return plain(commonText("lifecycle.microsoft_defender_endpoint_computer.out_of_scope")); },
  },
  datadog_index: {
    get meets_retention() { return done(commonText("lifecycle.datadog_index.meets_retention")); },
    get short_retention() { return attention(commonText("lifecycle.datadog_index.short_retention")); },
    get no_retention() { return attention(commonText("lifecycle.datadog_index.no_retention")); },
    get unset_threshold() { return plain(commonText("lifecycle.datadog_index.unset_threshold")); },
  },
  datadog_archive: {
    get working() { return done(commonText("lifecycle.datadog_archive.working")); },
    get working_auth_legacy() { return done(commonText("lifecycle.datadog_archive.working_auth_legacy")); },
    get failing() { return failure(commonText("lifecycle.datadog_archive.failing")); },
    get unknown() { return attention(commonText("lifecycle.datadog_archive.unknown")); },
  },
  knowbe4_person: {
    get completed() { return done(commonText("lifecycle.knowbe4_person.completed")); },
    get within_onboarding_grace() { return on(commonText("lifecycle.knowbe4_person.within_onboarding_grace")); },
    get overdue() { return failure(commonText("lifecycle.knowbe4_person.overdue")); },
    get not_enrolled() { return attention(commonText("lifecycle.knowbe4_person.not_enrolled")); },
    get incomplete() { return attention(commonText("lifecycle.knowbe4_person.incomplete")); },
    get no_work_email() { return attention(commonText("lifecycle.knowbe4_person.no_work_email")); },
    get ambiguous() { return attention(commonText("lifecycle.knowbe4_person.ambiguous")); },
    get completion_date_unknown() { return attention(commonText("lifecycle.knowbe4_person.completion_date_unknown")); },
    get unknown_status() { return attention(commonText("lifecycle.knowbe4_person.unknown_status")); },
    get not_decided() { return attention(commonText("lifecycle.knowbe4_person.not_decided")); },
    get excluded() { return plain(commonText("lifecycle.knowbe4_person.excluded")); },
  },
  onepassword_person: {
    get active_enrolled() { return done(commonText("lifecycle.onepassword_person.active_enrolled")); },
    get leaver_suspended() { return done(commonText("lifecycle.onepassword_person.leaver_suspended")); },
    get leaver_no_account() { return done(commonText("lifecycle.onepassword_person.leaver_no_account")); },
    get leaver_within_grace() { return plain(commonText("lifecycle.onepassword_person.leaver_within_grace"), "clock"); },
    get not_started() { return plain(commonText("lifecycle.onepassword_person.not_started")); },
    get active_no_vault_account() { return attention(commonText("lifecycle.onepassword_person.active_no_vault_account")); },
    get active_vault_suspended() { return attention(commonText("lifecycle.onepassword_person.active_vault_suspended")); },
    get leaver_active_after_grace() { return attention(commonText("lifecycle.onepassword_person.leaver_active_after_grace")); },
    get leaver_grace_not_set() { return attention(commonText("lifecycle.onepassword_person.leaver_grace_not_set")); },
    get leaver_no_end_date() { return attention(commonText("lifecycle.onepassword_person.leaver_no_end_date")); },
    get no_work_email() { return attention(commonText("lifecycle.onepassword_person.no_work_email")); },
    get ambiguous() { return attention(commonText("lifecycle.onepassword_person.ambiguous")); },
    get vault_state_unknown() { return attention(commonText("lifecycle.onepassword_person.vault_state_unknown")); },
    get roster_status_unknown() { return attention(commonText("lifecycle.onepassword_person.roster_status_unknown")); },
  },
  onepassword_mfa_standing: {
    get no_disable_event() { return done(commonText("lifecycle.onepassword_mfa_standing.no_disable_event")); },
    get reenrolled() { return done(commonText("lifecycle.onepassword_mfa_standing.reenrolled")); },
    get mfa_disabled() { return failure(commonText("lifecycle.onepassword_mfa_standing.mfa_disabled")); },
    get timestamp_ambiguous() { return attention(commonText("lifecycle.onepassword_mfa_standing.timestamp_ambiguous")); },
    get vault_state_unknown() { return attention(commonText("lifecycle.onepassword_mfa_standing.vault_state_unknown")); },
    get inactive_suspended() { return plain(commonText("lifecycle.onepassword_mfa_standing.inactive_suspended")); },
    get sso_enforced() { return plain(commonText("lifecycle.onepassword_mfa_standing.sso_enforced")); },
    get sso_setting_not_set() { return attention(commonText("lifecycle.onepassword_mfa_standing.sso_setting_not_set")); },
  },
  onepassword_unmatched_standing: {
    get approved() { return done(commonText("lifecycle.onepassword_unmatched_standing.approved")); },
    get unapproved_active() { return failure(commonText("lifecycle.onepassword_unmatched_standing.unapproved_active")); },
    get approval_not_set() { return attention(commonText("lifecycle.onepassword_unmatched_standing.approval_not_set")); },
    get suspended() { return plain(commonText("lifecycle.onepassword_unmatched_standing.suspended")); },
    get vault_state_unknown() { return attention(commonText("lifecycle.onepassword_unmatched_standing.vault_state_unknown")); },
    get recorded_only() { return plain(commonText("lifecycle.onepassword_unmatched_standing.recorded_only")); },
  },
  pagerduty_service: {
    get covered() { return done(commonText("lifecycle.pagerduty_service.covered")); },
    get missing_escalation_policy() { return attention(commonText("lifecycle.pagerduty_service.missing_escalation_policy")); },
    get no_schedule() { return attention(commonText("lifecycle.pagerduty_service.no_schedule")); },
    get no_active_oncall() { return attention(commonText("lifecycle.pagerduty_service.no_active_oncall")); },
  },
  pagerduty_timing: {
    get recorded() { return done(commonText("lifecycle.pagerduty_timing.recorded")); },
    get open_acknowledged() { return progress(commonText("lifecycle.pagerduty_timing.open_acknowledged")); },
    get open_unacknowledged() { return progress(commonText("lifecycle.pagerduty_timing.open_unacknowledged")); },
    get missing_lifecycle_timestamps() { return attention(commonText("lifecycle.pagerduty_timing.missing_lifecycle_timestamps")); },
    get not_evaluated() { return plain(commonText("lifecycle.pagerduty_timing.not_evaluated")); },
  },
  pagerduty_review: {
    get completed() { return done(commonText("lifecycle.pagerduty_review.completed")); },
    get missing_review() { return attention(commonText("lifecycle.pagerduty_review.missing_review")); },
    get review_incomplete() { return attention(commonText("lifecycle.pagerduty_review.review_incomplete")); },
    get follow_ups_incomplete() { return attention(commonText("lifecycle.pagerduty_review.follow_ups_incomplete")); },
    get not_major() { return plain(commonText("lifecycle.pagerduty_review.not_major")); },
    get not_resolved() { return plain(commonText("lifecycle.pagerduty_review.not_resolved")); },
    get plan_gated() { return attention(commonText("lifecycle.pagerduty_review.plan_gated")); },
    get not_evaluated() { return plain(commonText("lifecycle.pagerduty_review.not_evaluated")); },
  },
  pagerduty_scope: {
    get granted() { return done(commonText("lifecycle.pagerduty_scope.granted")); },
    get missing() { return attention(commonText("lifecycle.pagerduty_scope.missing")); },
    get plan_gated() { return attention(commonText("lifecycle.pagerduty_scope.plan_gated")); },
    get unchecked() { return plain(commonText("lifecycle.pagerduty_scope.unchecked")); },
  },
  ticketing_approval: {
    get approved() { return done(commonText("lifecycle.ticketing_approval.approved")); },
    get retrospectively_approved() { return done(commonText("lifecycle.ticketing_approval.retrospectively_approved")); },
    get self_approved() { return failure(commonText("lifecycle.ticketing_approval.self_approved")); },
    get unapproved() { return failure(commonText("lifecycle.ticketing_approval.unapproved")); },
    get approved_after_implementation() { return failure(commonText("lifecycle.ticketing_approval.approved_after_implementation")); },
    get approved_after_grant() { return failure(commonText("lifecycle.ticketing_approval.approved_after_grant")); },
    get emergency_approval_pending() { return progress(commonText("lifecycle.ticketing_approval.emergency_approval_pending")); },
    get approval_record_unavailable() { return attention(commonText("lifecycle.ticketing_approval.approval_record_unavailable")); },
    get unreadable_history() { return attention(commonText("lifecycle.ticketing_approval.unreadable_history")); },
    get unreadable_approval() { return attention(commonText("lifecycle.ticketing_approval.unreadable_approval")); },
    get missing_requester() { return attention(commonText("lifecycle.ticketing_approval.missing_requester")); },
    get approver_identity_missing() { return attention(commonText("lifecycle.ticketing_approval.approver_identity_missing")); },
    get setting_not_set() { return attention(commonText("lifecycle.ticketing_approval.setting_not_set")); },
  },
  snyk_repository: {
    get monitored_recent() { return done(commonText("lifecycle.snyk_repository.monitored_recent")); },
    get never_scanned() { return attention(commonText("lifecycle.snyk_repository.never_scanned")); },
    get stale_scan() { return attention(commonText("lifecycle.snyk_repository.stale_scan")); },
    get not_decided() { return attention(commonText("lifecycle.snyk_repository.not_decided")); },
  },
  snyk_finding: {
    get overdue() { return failure(commonText("lifecycle.snyk_finding.overdue")); },
    get within_deadline() { return progress(commonText("lifecycle.snyk_finding.within_deadline")); },
    get deadline_unset() { return attention(commonText("lifecycle.snyk_finding.deadline_unset")); },
    get accepted() { return plain(commonText("lifecycle.snyk_finding.accepted")); },
    get false_positive() { return plain(commonText("lifecycle.snyk_finding.false_positive")); },
    get ignored() { return plain(commonText("lifecycle.snyk_finding.ignored")); },
  },
  hr_person: {
    get active() { return on(commonText("lifecycle.hr_person.active")); },
    get not_started() { return plain(commonText("lifecycle.hr_person.not_started")); },
    get leaver() { return plain(commonText("lifecycle.hr_person.leaver")); },
    get other() { return plain(commonText("lifecycle.hr_person.other")); },
  },
  directory_person: {
    get active() { return on(commonText("lifecycle.directory_person.active")); },
    get left() { return plain(commonText("lifecycle.directory_person.left")); },
    get excluded() { return plain(commonText("lifecycle.directory_person.excluded")); },
  },
  offboarding_checklist: {
    get on_time() { return done(commonText("lifecycle.offboarding_checklist.on_time")); },
    get late() { return failure(commonText("lifecycle.offboarding_checklist.late")); },
    get open() { return progress(commonText("lifecycle.offboarding_checklist.open")); },
    get overdue() { return failure(commonText("lifecycle.offboarding_checklist.overdue")); },
    get nothing_to_check() { return plain(commonText("lifecycle.offboarding_checklist.nothing_to_check")); },
  },
  offboarding: {
    get on_time() { return done(commonText("lifecycle.offboarding.on_time")); },
    get late() { return failure(commonText("lifecycle.offboarding.late")); },
    get open() { return progress(commonText("lifecycle.offboarding.open")); },
    get overdue() { return failure(commonText("lifecycle.offboarding.overdue")); },
    get nothing_to_check() { return plain(commonText("lifecycle.offboarding.nothing_to_check")); },
  },
  new_hire: {
    get in_progress() { return progress(commonText("lifecycle.new_hire.in_progress")); },
    get overdue() { return failure(commonText("lifecycle.new_hire.overdue")); },
    get completed() { return done(commonText("lifecycle.new_hire.completed")); },
    get completed_late() { return plain(commonText("lifecycle.new_hire.completed_late")); },
    get left() { return plain(commonText("lifecycle.new_hire.left")); },
  },
  new_hire_step: {
    get on_time() { return done(commonText("lifecycle.new_hire_step.on_time")); },
    get late() { return plain(commonText("lifecycle.new_hire_step.late"), "clock"); },
    get done() { return done(commonText("lifecycle.new_hire_step.done")); },
    get open() { return progress(commonText("lifecycle.new_hire_step.open")); },
    get overdue() { return failure(commonText("lifecycle.new_hire_step.overdue")); },
    get left_open() { return plain(commonText("lifecycle.new_hire_step.left_open")); },
    get not_required() { return plain(commonText("lifecycle.new_hire_step.not_required"), "oc:notApplicable"); },
  },
  training: {
    get complete() { return done(commonText("lifecycle.training.complete")); },
    get due() { return progress(commonText("lifecycle.training.due")); },
    get overdue() { return failure(commonText("lifecycle.training.overdue")); },
    get excluded() { return plain(commonText("lifecycle.training.excluded")); },
  },
  screening: {
    get completed() { return done(commonText("lifecycle.screening.completed")); },
    get pending() { return progress(commonText("lifecycle.screening.pending")); },
    get unknown() { return attention(commonText("lifecycle.screening.unknown")); },
    get not_recorded() { return plain(commonText("lifecycle.screening.not_recorded")); },
  },
  migration: {
    get completed() { return done(adminText("lifecycle.migration.completed")); },
  },
  migration_action: {
    get create() { return on(adminText("lifecycle.migration_action.create")); },
    get reuse() { return plain(adminText("lifecycle.migration_action.reuse")); },
  },
  migration_disposition: {
    get created() { return on(adminText("lifecycle.migration_disposition.created")); },
    get reused() { return plain(adminText("lifecycle.migration_disposition.reused")); },
  },
  migration_finding: {
    get missing_link() { return attention(adminText("lifecycle.migration_finding.missing_link")); },
    get unsupported_field() { return attention(adminText("lifecycle.migration_finding.unsupported_field")); },
    get unsupported_entity() { return attention(adminText("lifecycle.migration_finding.unsupported_entity")); },
    get outside_period() { return attention(adminText("lifecycle.migration_finding.outside_period")); },
    get validation_rejected() { return attention(adminText("lifecycle.migration_finding.validation_rejected")); },
    get no_inferred_pass() { return plain(adminText("lifecycle.migration_finding.no_inferred_pass")); },
  },
  retention: {
    get active_hold() { return attention(adminText("lifecycle.retention.active_hold")); },
    get released() { return plain(adminText("lifecycle.retention.released")); },
    get redacted() { return on(adminText("lifecycle.retention.redacted")); },
    get withdrawn() { return plain(adminText("lifecycle.retention.withdrawn")); },
    get tombstoned() { return plain(adminText("lifecycle.retention.tombstoned")); },
    get not_set() { return plain(adminText("lifecycle.retention.not_set")); },
    get restricted_export() { return on(adminText("lifecycle.retention.restricted_export")); },
  },
  trust_center_subprocessors: {
    get shown() { return on(commonText("lifecycle.trust_center_subprocessors.shown")); },
    get hidden() { return plain(commonText("lifecycle.trust_center_subprocessors.hidden")); },
  },
  restore_drill: {
    get passed() { return done(adminText("lifecycle.restore_drill.passed")); },
    get failed() { return failure(adminText("lifecycle.restore_drill.failed")); },
  },
  /** A vendor's public signal: a fact read from outside, never a rating; what could not be read is not known. */
  public_signal: {
    get met() { return done(commonText("lifecycle.public_signal.met")); },
    get not_met() { return attention(commonText("lifecycle.public_signal.not_met")); },
    get unknown() { return plain(commonText("lifecycle.public_signal.unknown")); },
  },
} as const satisfies Record<string, Record<string, LifecycleEntry>>;

export type LifecycleKind = keyof typeof LIFECYCLES;
export type LifecycleState<K extends LifecycleKind> = keyof (typeof LIFECYCLES)[K] & string;
/** The generic record lifecycle, for records that have no kind of their own. */
export type Lifecycle = LifecycleState<"record">;

export function lifecycleEntry<K extends LifecycleKind>(kind: K, state: LifecycleState<K>): LifecycleEntry {
  const states = formOf<Record<string, LifecycleEntry>, Record<string, LifecycleEntry>>(LIFECYCLES, kind, {});
  return formOf<LifecycleEntry, LifecycleEntry>(states, state, UNKNOWN_STATUS);
}

/**
 * A record's state as its form and word. `date` belongs to the state (`Retires on 3 Dec 2026`);
 * `detail` is supporting text beside it (`Active · since 3 Dec 2026`).
 */
export function LifecycleText<K extends LifecycleKind>({ kind, state, date, detail, size }: {
  kind: K;
  state: LifecycleState<K>;
  date?: string;
  detail?: ReactNode;
  size?: StatusTextSize;
}) {
  const entry = lifecycleEntry(kind, state);
  const label = date ? <>{entry.label} <DateText value={date} /></> : entry.label;
  return entry.form === "plain"
    ? <StatusMark form="plain" label={label} icon={entry.icon} detail={detail} size={size} />
    : <StatusMark
      form={entry.form}
      label={label}
      detail={detail}
      size={size}
      symbol={entry.form === "done" && (state === "completed" || state === "done" || state === "verified") ? "complete" : undefined}
    />;
}
