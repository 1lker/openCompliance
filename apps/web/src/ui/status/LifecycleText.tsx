import { translate as adminText } from "../../i18n/workspaceAdmin";
import { translate as recordText } from "../../i18n/policiesRisksChecks";
import { translate as securityText } from "../../i18n/securityOperations";
import { translate } from "../../i18n/controlsFrameworks";
import { translate as privacyText } from "../../i18n/privacy";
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
    get not_applicable() { return plain(recordText("registers.not_applicable")); },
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
    in_review: progress("In review"),
    get approved() { return done(recordText("drafts.approved")); },
    in_force: on("In force"),
    get superseded() { return plain(securityText("prowler.finding.superseded")); },
    get active() { return on(securityText("prowler.active")); },
    get ended() { return plain(recordText("status.ended")); },
    revoked: plain("Revoked"),
    get retired() { return plain(recordText("rules.retired")); },
    withdrawn: plain("Withdrawn"),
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
    get pending() { return progress(recordText("ack.pending")); },
    get acknowledged() { return done(recordText("ack.acknowledged")); },
    get excluded() { return plain(recordText("ack.excluded")); },
    get not_required() { return plain(recordText("ack.notRequired")); },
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
    draft: plain("Draft"),
    access_scheduled: plain("Released", "clock"),
    released: on("Released"),
    in_review: progress("In review"),
    completed: done("Completed"),
    access_ended: plain("Access ended"),
    reviewer_removed: plain("Reviewer removed"),
  },
  framework: { get active() { return on(translate("active")); }, get not_active() { return plain(translate("notActive")); } },
  vendor: { proposed: progress("Proposed"), approved: done("Approved"), in_use: on("In use"), ended: plain("Ended") },
  member: {
    get invited() { return progress(adminText("lifecycle.member.invited")); },
    get invitation_expired() { return attention(adminText("lifecycle.member.invitation_expired")); },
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
    awaiting_report: progress("Awaiting original report"),
    finding_confirmed: attention("Finding confirmed"),
    still_open: attention("Still open"),
    inconclusive: attention("Inconclusive"),
    resolved: done("Resolved"),
  },
  control_review: {
    get confirmed_unchanged() { return done(translate("confirmedUnchanged")); },
    get changed() { return plain(translate("changed")); },
    get not_applicable() { return plain(translate("notApplicableAnyMore")); },
    get needs_work() { return attention(translate("needsWork")); },
  },
  register_approval: {
    not_approved: plain("Not approved"),
    approved: done("Approved"),
    changed: attention("Changed since approval"),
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
    get open() { return progress(recordText("risks.open")); },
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
    open: progress("Open"),
    responded: progress("Responded"),
    resolved: done("Resolved"),
    superseded: plain("Superseded"),
  },
  evidence_request: {
    get submitted() { return done(translate("submitted")); },
    get covered() { return done(translate("coveredByOtherEvidence")); },
    get returned() { return progress(translate("returnedForChangesText")); },
    get rejected() { return plain(translate("rejected")); },
    get assignee_inactive() { return attention(translate("assigneeNoLongerActive")); },
  },
  evidence_review: { get not_independent() { return attention(translate("noIndependentReviewer")); } },
  stored_file: { reference_only: plain("Reference only, no stored file") },
  trust_center_document: { published: on("Published"), withdrawn: plain("Withdrawn") },
  trust_center_domain: {
    unverified: attention("Not verified"),
    verified: done("Verified"),
    certificate_pending: progress("Getting certificate"),
    not_reachable: attention("Not reachable"),
    certificate_refused: attention("Certificate refused"),
    live: done("Live"),
  },
  trust_center_access: {
    pending: attention("Waiting for decision"),
    approved: on("Access open"),
    expired: plain("Expired"),
    declined: plain("Declined"),
    revoked: plain("Revoked"),
  },
  access_review: { in_review: progress("In review"), overdue: attention("Overdue"), completed: done("Signed off") },
  access_review_account: {
    to_decide: attention("To decide"),
    kept: plain("Kept"),
    removal_open: attention("Removal open"),
    removed: done("Removed"),
  },
  asset: {
    active: on("Active"),
    not_seen: attention("Not seen"),
    removed: attention("Removed"),
    retired: plain("Retired"),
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
  questionnaire: {
    get open() { return progress(privacyText("questionnaires.state.open")); },
    get overdue() { return attention(privacyText("questionnaires.state.overdue")); },
    get completed() { return done(privacyText("questionnaires.state.completed")); },
  },
  questionnaire_question: {
    get open() { return plain(privacyText("questionnaires.questionState.open")); },
    get suggested() { return progress(privacyText("questionnaires.questionState.suggested")); },
    get drafted() { return progress(privacyText("questionnaires.questionState.drafted")); },
    get approved() { return done(privacyText("questionnaires.questionState.approved")); },
  },
  repository: {
    selected: on("Selected"),
    out_of_scope: plain("Out of scope"),
    undecided: attention("Not decided"),
  },
  repository_change: {
    undecided: attention("Not decided"),
    no_scope_entry: attention("Needs a scope entry"),
    scope_entry_retired: attention("Scope entry retired"),
    no_longer_accessible: attention("No longer accessible"),
    renamed: attention("Renamed"),
    transferred: attention("Transferred"),
    archived: attention("Archived"),
  },
  pin: { pinned: on("Pinned") },
  prowler_verdict: {
    get excepted() { return plain(securityText("prowler.excepted")); },
  },
  prowler_suggestion: {
    get pending() { return progress(securityText("prowler.suggestions.pending")); },
    get confirmed() { return done(securityText("prowler.suggestions.confirmed")); },
    get dismissed() { return plain(securityText("prowler.suggestions.dismissed")); },
  },
  engagement_at_export: { open: on("Open at export"), completed: done("Completed at export"), revoked: plain("Revoked at export") },
  download: {
    get matched() { return done(securityText("prowler.source.matched")); },
    get unverified() { return attention(securityText("prowler.source.unverifiedStatus")); },
  },
  two_step_enrollment: { enrolled: done("Enrolled"), not_enrolled: attention("Not enrolled") },
  two_step_enforcement: { enforced: done("Enforced"), not_enforced: attention("Not enforced") },
  connector_run: {
    get running() { return progress(adminText("lifecycle.connector_run.running")); },
  },
  task_sync_link: {
    get waiting() { return plain(adminText("lifecycle.task_sync_link.waiting")); },
    get in_sync() { return done(adminText("lifecycle.task_sync_link.in_sync")); },
    get conflict() { return attention(adminText("lifecycle.task_sync_link.conflict")); },
  },
  okta_enrollment: { enrolled: done("Enrolled"), not_enrolled: attention("Not enrolled"), undetermined: attention("Not decided") },
  okta_enforcement: {
    enforced: done("Two factors required"),
    not_enforced: attention("One factor allowed"),
    undetermined: attention("Not decided"),
  },
  okta_standing: {
    deactivated: plain("Deactivated"),
    suspended: plain("Suspended"),
    excluded: plain("Excluded"),
    outside_roster: attention("Not in the roster"),
    unread: attention("Not read"),
  },
  connector_scope: {
    get granted() { return done(adminText("lifecycle.connector_scope.granted")); },
    get missing() { return attention(adminText("lifecycle.connector_scope.missing")); },
    get unchecked() { return plain(adminText("lifecycle.connector_scope.unchecked")); },
  },
  resource_check: {
    reachable: done("Reachable"),
    missing_permission: attention("Not reachable: permission missing"),
    credential_invalid: attention("Not reachable: credential refused"),
    rate_limited: attention("Not checked: rate limited"),
    unreachable: attention("Not reachable"),
  },
  entra_roster: {
    not_evaluated: attention("Not evaluated"),
    outside_roster: attention("Outside roster"),
    holds_no_role: attention("Holds no role"),
    checked: done("Checked"),
    exclusion_expired: attention("Exclusion expired"),
    excluded: plain("Excluded"),
  },
  google_roster_difference: {
    roles_changed: attention("Role changed since it was excluded"),
    excluded_earlier: attention("Excluded earlier"),
  },
  people_joins_roster: {
    partial_export: attention("Partial export"),
    records_conflict: attention("Records conflict"),
  },
  rippling_device: {
    encrypted: done("Encrypted"),
    not_encrypted: attention("Not encrypted"),
    encryption_unknown: attention("No encryption state"),
    sync_stale: attention("Sync too old"),
    management_unknown: attention("Management not reported"),
    lifecycle_unknown: attention("Lifecycle not reported"),
    platform_unknown: attention("Unknown platform"),
    not_decided: attention("Not decided"),
    out_of_scope: plain("Out of scope"),
  },
  intune_disk_encryption: {
    encrypted: done("Encrypted"),
    not_encrypted: attention("Not encrypted"),
    encryption_unknown: attention("No encryption state"),
    sync_stale: attention("Sync too old"),
    owner_type_unknown: attention("Ownership not reported"),
    platform_unknown: attention("Unknown platform"),
    not_decided: attention("Not decided"),
    out_of_scope: plain("Out of scope"),
  },
  intune_antimalware: {
    compliant: done("Compliant"),
    non_compliant: attention("Non-compliant"),
    not_assigned: attention("Policy not assigned"),
    status_stale: attention("Status too old"),
    status_undecided: attention("Status undecided"),
    owner_type_unknown: attention("Ownership not reported"),
    platform_unknown: attention("Unknown platform"),
    not_decided: attention("Not decided"),
    out_of_scope: plain("Out of scope"),
  },
  intune_defender: {
    protected: done("Protected"),
    protection_off: attention("Protection off"),
    protection_state_missing: attention("No Defender state"),
    protection_fields_unknown: attention("Protection fields unknown"),
    report_stale: attention("Report too old"),
    owner_type_unknown: attention("Ownership not reported"),
    platform_unknown: attention("Unknown platform"),
    not_decided: attention("Not decided"),
    out_of_scope: plain("Out of scope"),
  },
  jamf_pro_filevault: {
    encrypted: done("Encrypted"),
    not_encrypted: attention("Not encrypted"),
    undecided_state: attention("FileVault undecided"),
    state_unknown: attention("No FileVault state"),
    inventory_stale: attention("Inventory too old"),
    management_unknown: attention("Management not reported"),
    not_decided: attention("Not decided"),
    out_of_scope: plain("Out of scope"),
  },
  jamf_pro_antimalware: {
    installed: done("Installed"),
    missing: attention("Missing"),
    applications_unknown: attention("Applications not reported"),
    inventory_stale: attention("Inventory too old"),
    management_unknown: attention("Management not reported"),
    not_decided: attention("Not decided"),
    out_of_scope: plain("Out of scope"),
  },
  kandji_filevault: {
    encrypted: done("Encrypted"),
    not_encrypted: attention("Not encrypted"),
    key_not_escrowed: attention("Key not escrowed"),
    missing_encryption_report: attention("No FileVault report"),
    missing_from_roster: attention("Missing from roster"),
    missing_serial: attention("Missing serial"),
    checkin_stale: attention("Check-in too old"),
    state_unknown: attention("FileVault state unknown"),
    platform_unknown: attention("Unknown platform"),
    management_unknown: attention("Management not reported"),
    not_decided: attention("Not decided"),
    out_of_scope: plain("Out of scope"),
  },
  jumpcloud_disk_encryption: {
    encrypted: done("Encrypted"),
    not_encrypted: attention("Not encrypted"),
    key_not_escrowed: attention("Key not escrowed"),
    missing_encryption_report: attention("No encryption report"),
    missing_from_roster: attention("Missing from roster"),
    missing_serial: attention("Missing serial"),
    checkin_stale: attention("Check-in too old"),
    undecided_state: attention("Encryption undecided"),
    platform_unknown: attention("Unknown platform"),
    not_decided: attention("Not decided"),
    out_of_scope: plain("Out of scope"),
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
    covered: done("Covered"),
    stale: attention("Sensor stale"),
    unmatched: attention("No Falcon host"),
    ambiguous: attention("Ambiguous match"),
    last_seen_unknown: attention("Last seen unknown"),
    no_match_key: attention("No match key"),
    platform_unknown: attention("Unknown platform"),
    excluded: plain("Excluded"),
    out_of_scope: plain("Out of scope"),
    not_decided: attention("Not decided"),
  },
  microsoft_defender_endpoint_computer: {
    onboarded: done("Onboarded"),
    not_onboarded: attention("Not onboarded"),
    stale: attention("Report too old"),
    unmatched: attention("Not in Defender"),
    onboarding_unknown: attention("Onboarding undecided"),
    last_seen_unknown: attention("Last seen unknown"),
    ambiguous: attention("Ambiguous match"),
    no_match_key: attention("No match key"),
    platform_unknown: attention("Unknown platform"),
    excluded: plain("Excluded"),
    out_of_scope: plain("Out of scope"),
  },
  datadog_index: {
    meets_retention: done("Meets retention"),
    short_retention: attention("Short retention"),
    no_retention: attention("No retention"),
    unset_threshold: plain("Threshold not set"),
  },
  datadog_archive: {
    working: done("Working"),
    working_auth_legacy: done("Working (legacy auth)"),
    failing: failure("Failing"),
    unknown: attention("Unknown"),
  },
  knowbe4_person: {
    completed: done("Completed"),
    within_onboarding_grace: on("Within onboarding grace"),
    overdue: attention("Overdue"),
    not_enrolled: attention("Not enrolled"),
    incomplete: attention("Incomplete"),
    no_work_email: attention("No work email"),
    ambiguous: attention("Ambiguous match"),
    completion_date_unknown: attention("Completion date unknown"),
    unknown_status: attention("Status unknown"),
    not_decided: attention("Not decided"),
    excluded: plain("Excluded"),
  },
  onepassword_person: {
    active_enrolled: done("Enrolled"),
    leaver_suspended: done("Suspended"),
    leaver_no_account: done("No account"),
    leaver_within_grace: plain("Within grace", "clock"),
    not_started: plain("Not started"),
    active_no_vault_account: attention("No vault account"),
    active_vault_suspended: attention("Vault suspended"),
    leaver_active_after_grace: attention("Active past grace"),
    leaver_grace_not_set: attention("Grace period unset"),
    leaver_no_end_date: attention("No end date"),
    no_work_email: attention("No work email"),
    ambiguous: attention("Ambiguous match"),
    vault_state_unknown: attention("Vault state unknown"),
    roster_status_unknown: attention("Roster status unknown"),
  },
  onepassword_mfa_standing: {
    no_disable_event: done("No disable event"),
    reenrolled: done("Re-enrolled"),
    mfa_disabled: failure("MFA disabled"),
    timestamp_ambiguous: attention("Timestamps missing"),
    vault_state_unknown: attention("Vault state unknown"),
    inactive_suspended: plain("Suspended"),
    sso_enforced: plain("SSO enforced"),
    sso_setting_not_set: attention("SSO setting not set"),
  },
  onepassword_unmatched_standing: {
    approved: done("Approved"),
    unapproved_active: failure("Unapproved active"),
    approval_not_set: attention("Approval not set"),
    suspended: plain("Suspended"),
    vault_state_unknown: attention("Vault state unknown"),
    recorded_only: plain("Recorded only"),
  },
  pagerduty_service: {
    covered: done("Covered"),
    missing_escalation_policy: attention("No escalation policy"),
    no_schedule: attention("No on-call schedule"),
    no_active_oncall: attention("No active responder"),
  },
  pagerduty_timing: {
    recorded: done("Times recorded"),
    open_acknowledged: progress("Acknowledged"),
    open_unacknowledged: progress("Triggered"),
    missing_lifecycle_timestamps: attention("Missing timestamps"),
    not_evaluated: plain("Not evaluated"),
  },
  pagerduty_review: {
    completed: done("Review completed"),
    missing_review: attention("Missing review"),
    review_incomplete: attention("Review incomplete"),
    follow_ups_incomplete: attention("Follow-ups incomplete"),
    not_major: plain("No review required"),
    not_resolved: plain("Open incident"),
    plan_gated: attention("Reviews not on this plan"),
    not_evaluated: plain("Review not evaluated"),
  },
  pagerduty_scope: {
    granted: done("Granted"),
    missing: attention("Missing"),
    plan_gated: attention("Not on this plan"),
    unchecked: plain("Not checked yet"),
  },
  ticketing_approval: {
    approved: done("Approved"),
    retrospectively_approved: done("Retrospectively approved"),
    self_approved: failure("Self-approved"),
    unapproved: failure("Unapproved"),
    approved_after_implementation: failure("Approved after implementation"),
    approved_after_grant: failure("Approved after grant"),
    emergency_approval_pending: progress("Awaiting retrospective approval"),
    approval_record_unavailable: attention("Approval record unavailable"),
    unreadable_history: attention("History unreadable"),
    unreadable_approval: attention("Approval unreadable"),
    missing_requester: attention("Requester missing"),
    approver_identity_missing: attention("Approver identity missing"),
    setting_not_set: attention("Setting not set"),
  },
  snyk_repository: {
    monitored_recent: done("Monitored"),
    never_scanned: attention("Never scanned"),
    stale_scan: attention("Scan stale"),
    not_decided: attention("Not decided"),
  },
  snyk_finding: {
    overdue: attention("Past deadline"),
    within_deadline: progress("Within deadline"),
    deadline_unset: attention("Deadline not set"),
    accepted: plain("Accepted"),
    false_positive: plain("False positive"),
    ignored: plain("Ignored in Snyk"),
  },
  hr_person: { active: on("Active"), not_started: plain("Not started"), leaver: plain("Left"), other: plain("Other status") },
  directory_person: { active: on("Active"), left: plain("Left"), excluded: plain("Excluded") },
  offboarding_checklist: {
    on_time: done("On time"),
    late: failure("Late"),
    open: progress("Open"),
    overdue: attention("Overdue"),
  },
  offboarding: {
    on_time: done("Removed on time"),
    late: failure("Removed late"),
    open: progress("Open"),
    overdue: attention("Overdue"),
  },
  training: { complete: done("Complete"), due: progress("Due"), overdue: attention("Overdue"), excluded: plain("Excluded") },
  screening: {
    completed: done("Screened"),
    pending: progress("Screening pending"),
    unknown: attention("Screening unknown"),
    not_recorded: plain("Not recorded"),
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
  trust_center_subprocessors: { shown: on("Shown"), hidden: plain("Hidden") },
  restore_drill: {
    get passed() { return done(adminText("lifecycle.restore_drill.passed")); },
    get failed() { return failure(adminText("lifecycle.restore_drill.failed")); },
  },
  /** A vendor's public signal: a fact read from outside, never a rating; what could not be read is not known. */
  public_signal: {
    met: done("Met"),
    not_met: attention("Not met"),
    unknown: plain("Not known"),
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
    : <StatusMark form={entry.form} label={label} detail={detail} size={size} />;
}
