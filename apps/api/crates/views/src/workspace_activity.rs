use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member, Role},
    check_review, errors,
    people::{PersonRef, person_json},
    validation::positive_id,
};

const PAGE_SIZE: usize = 30;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityQuery {
    before: Option<String>,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ActivityEvent {
    id: String,
    recorded_at: DateTime<Utc>,
    kind: String,
    /// Recorded member. For access issuance and revocation this is the affected member.
    member_id: String,
    #[schema(required = true)]
    check_id: Option<String>,
    #[schema(required = true)]
    external_finding_id: Option<String>,
    #[schema(required = true)]
    audit_engagement_id: Option<String>,
    #[schema(required = true)]
    audit_item_id: Option<String>,
    #[schema(required = true)]
    control_id: Option<String>,
    #[schema(required = true)]
    control_revision: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    applicability_statement_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_revision: Option<i32>,
    /// Operator who made a membership change from the app.
    #[serde(skip_serializing_if = "Option::is_none")]
    actor_member_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_role: Option<Role>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<Role>,
    #[serde(skip_serializing_if = "Option::is_none")]
    document_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    document_version: Option<i32>,
    /// Member whose session an example role switch ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_member_id: Option<String>,
    /// The recorded member by display name.
    #[sqlx(json)]
    member: PersonRef,
    /// The operator who made a membership change, by display name.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    actor: Option<PersonRef>,
    /// The member whose session an example role switch ended, by display name.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    previous_member: Option<PersonRef>,
    /// Stored report file a report file download read.
    #[serde(skip_serializing_if = "Option::is_none")]
    report_file_id: Option<String>,
    /// Title of the audit engagement the event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    audit_engagement_title: Option<String>,
    /// The reviewer an audit team invitation or removal is about, by display name.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    reviewer: Option<PersonRef>,
    /// Reason recorded with an extension of audit team access, a reopening, or a change to what an
    /// engagement assures during fieldwork.
    #[serde(skip_serializing_if = "Option::is_none")]
    access_change_reason: Option<String>,
    /// New last UTC date of audit team access, for an extension.
    #[serde(skip_serializing_if = "Option::is_none")]
    access_ends_on: Option<NaiveDate>,
    /// Name of the vendor an audit reviewer's vendor read is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    vendor_name: Option<String>,
    /// The Google administrator a roster decision is about: the primary email, else the user ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    google_administrator: Option<String>,
    /// The roster decision: added, removed, excluded or returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    google_roster_decision: Option<String>,
    /// The reason the operator gave for the roster decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    google_roster_reason: Option<String>,
    /// Title of the check the event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    check_title: Option<String>,
    /// Title of the external finding the event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    external_finding_title: Option<String>,
    /// Title of the control the event is about, in the revision the event names.
    #[serde(skip_serializing_if = "Option::is_none")]
    control_title: Option<String>,
    /// Title of the policy the event is about, in the revision the event names (or the latest
    /// revision when the event targets the policy without a specific revision).
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_title: Option<String>,
    /// Title of the evidence document the event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    document_title: Option<String>,
    /// Title of the applicability statement the event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    statement_title: Option<String>,
    /// Current `owner/name` of the GitHub repository a repository decision is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    github_repository_name: Option<String>,
    /// Name of the API token the event is about. A token's use is recorded under the member who
    /// created it.
    #[serde(skip_serializing_if = "Option::is_none")]
    api_token_name: Option<String>,
    /// Why a request with the API token was refused: expired, revoked or out_of_scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    api_token_refusal: Option<String>,
    /// The test whose setting changed, by its rule ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    test_rule_id: Option<String>,
    /// The test's title, from the catalog.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(skip)]
    test_title: Option<String>,
    /// The setting that changed, by its key, and its label.
    #[serde(skip_serializing_if = "Option::is_none")]
    test_setting: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(skip)]
    test_setting_label: Option<String>,
    /// The setting's state before and after the change.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    test_setting_before: Option<crate::test_settings::State>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    test_setting_after: Option<crate::test_settings::State>,
    /// Title of the custom rule the event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    custom_rule_title: Option<String>,
    /// The due date an evidence request had before a due date change.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_due_on: Option<NaiveDate>,
    /// The due date an evidence request was given by a due date change.
    #[serde(skip_serializing_if = "Option::is_none")]
    due_on: Option<NaiveDate>,
    /// The reason recorded with a due date change.
    #[serde(skip_serializing_if = "Option::is_none")]
    due_change_reason: Option<String>,
    /// What the evidence request a due date change is about asks for.
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_request_prompt: Option<String>,
    /// For a check exception decision that names its exception (`auditItemId`): who proposed the
    /// exception and the rule that allowed the decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    exception_decision: Option<ActivityExceptionDecision>,
    /// The risk a risk acceptance event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    risk_id: Option<String>,
    /// The title of the risk revision the acceptance is for.
    #[serde(skip_serializing_if = "Option::is_none")]
    risk_title: Option<String>,
    /// The acceptance a risk acceptance event proposed or decided.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    risk_acceptance: Option<ActivityRiskAcceptance>,
    /// The restore drill recorded by a `restore_drill_recorded` event.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    #[sqlx(json(nullable))]
    restore_drill: Option<ActivityRestoreDrill>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ActivityRiskAcceptance {
    proposed_by: PersonRef,
    reason_code: crate::control_register::program_risks::acceptances::RiskAcceptanceReason,
    review_on: NaiveDate,
    /// An approval by the proposer or the risk owner without an independent approver; false on a
    /// proposal and a rejection.
    single_operator: bool,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ActivityRestoreDrill {
    id: String,
    performed_at: DateTime<Utc>,
    source_backup_digest: String,
    verify_recovery_passed: bool,
    duration_seconds: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    notes: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ActivityExceptionDecision {
    /// The member who proposed the exception, by display name.
    proposed_by: PersonRef,
    /// The role the decider held when deciding.
    decided_as: Role,
    /// The proposer or owner approved it without an independent approver.
    single_operator: bool,
}

impl ActivityEvent {
    fn retain_target_ids(&mut self) {
        for target in [
            &mut self.check_id,
            &mut self.external_finding_id,
            &mut self.audit_engagement_id,
            &mut self.audit_item_id,
        ] {
            *target = target.take().filter(|id| {
                check_review::valid_revision(id)
                    || (!id.is_empty()
                        && !matches!(id.as_str(), "." | "..")
                        && id.len() <= 256
                        && id
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)))
            });
        }
        if self.audit_engagement_id.is_none() {
            self.audit_engagement_title = None;
        }
        if self.check_id.is_none() {
            self.check_title = None;
        }
        if self.external_finding_id.is_none() {
            self.external_finding_title = None;
        }
        if self.policy_id.is_none()
            && (self.kind != "audit_policy_roster_read"
                || self.audit_engagement_id.is_none()
                || self.audit_item_id.is_none())
        {
            self.policy_title = None;
        }
    }

    /// Names the test and the setting a test setting event is about, from the catalog.
    fn name_test_setting(&mut self) {
        let Some(rule_id) = self.test_rule_id.as_deref() else {
            return;
        };
        self.test_title = crate::test_catalog::SHIPPED
            .iter()
            .find(|entry| entry.rule.id == rule_id)
            .map(|entry| entry.rule.title.to_owned());
        self.test_setting_label = crate::test_catalog::parameters(rule_id).and_then(|rule| {
            rule.parameters
                .iter()
                .find(|parameter| Some(parameter.key) == self.test_setting.as_deref())
                .map(|parameter| parameter.label.to_owned())
        });
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ActivityPage {
    access: Member,
    events: Vec<ActivityEvent>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/workspace/activity", operation_id = "listWorkspaceActivity",
    params(("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 recorded workspace events, newest IDs first", body = ActivityPage),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Activity unavailable in this scope", body = ApiError),
        (status = 500, description = "Activity could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ActivityQuery>, QueryRejection>,
) -> Result<Json<ActivityPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let cursor = if before.is_some() {
        "AND a.id < $3"
    } else {
        ""
    };
    let statement = format!(
        "SELECT a.id::text AS id, a.occurred_at AS recorded_at, a.kind, a.member_id, a.check_id,
                {member}, {actor}, {previous_member}, {reviewer},
                a.external_finding_id, a.audit_engagement_id, a.audit_item_id,
                a.control_id::text AS control_id, a.control_revision,
                a.applicability_statement_id::text AS applicability_statement_id,
                a.policy_id::text AS policy_id, a.policy_revision,
                a.actor_member_id, a.previous_role, a.role, a.previous_member_id,
                a.document_id::text AS document_id, a.document_version,
                a.report_file_id::text AS report_file_id,
                engagement.title AS audit_engagement_title,
                COALESCE(change.reason, assurance_change.reason) AS access_change_reason,
                CASE WHEN change.kind = 'extended' THEN change.ends_on END AS access_ends_on,
                CASE WHEN a.kind IN ('audit_vendor_read', 'audit_vendor_revisions_read')
                     THEN (SELECT revision.name FROM vendor_revisions revision
                           WHERE (revision.workspace_id, revision.vendor_id)
                               = (a.workspace_id, a.audit_item_id::bigint)
                           ORDER BY revision.revision DESC LIMIT 1)
                END AS vendor_name,
                COALESCE(google_account.primary_email, roster_decision.user_id)
                    AS google_administrator,
                roster_decision.decision AS google_roster_decision,
                roster_decision.reason AS google_roster_reason,
                check_record.title AS check_title,
                finding.title AS external_finding_title,
                CASE WHEN a.control_revision = 1 THEN control.title
                     ELSE COALESCE(control_revision.title, control.title) END AS control_title,
                COALESCE(
                    policy_revision.title,
                    CASE WHEN a.kind = 'audit_policy_roster_read'
                              AND a.audit_item_id ~ '^[1-9][0-9]*$'
                         THEN (SELECT roster.policy_title
                               FROM audit_engagement_policy_rosters roster
                               WHERE (roster.workspace_id, roster.engagement_id, roster.id)
                                   = (a.workspace_id, a.audit_engagement_id, a.audit_item_id::bigint))
                    END
                ) AS policy_title,
                document.title AS document_title,
                statement.title AS statement_title,
                (SELECT repo.full_name FROM github_repositories repo
                 WHERE (repo.workspace_id, repo.repository_id) = (a.workspace_id, a.github_repository_id)
                 ORDER BY repo.observed_at DESC NULLS LAST, repo.installation_id DESC
                 LIMIT 1) AS github_repository_name,
                api_token.name AS api_token_name, a.api_token_refusal,
                a.test_rule_id, a.test_setting, a.test_setting_before, a.test_setting_after,
                custom_rule.title AS custom_rule_title,
                due_change.from_due_on AS previous_due_on, due_change.to_due_on AS due_on,
                due_change.reason AS due_change_reason, due_request.prompt AS evidence_request_prompt,
                {exception_decision},
                a.risk_id::text AS risk_id,
                (SELECT snapshot.title FROM program_risk_snapshots snapshot
                 WHERE (snapshot.workspace_id, snapshot.risk_id, snapshot.revision)
                     = (risk_acceptance.workspace_id, risk_acceptance.risk_id, risk_acceptance.risk_revision))
                    AS risk_title,
                {risk_acceptance},
                {restore_drill}
         FROM access_events a
         LEFT JOIN checks check_record
           ON (check_record.workspace_id, check_record.id) = (a.workspace_id, a.check_id)
         LEFT JOIN external_findings finding
           ON (finding.workspace_id, finding.id) = (a.workspace_id, a.external_finding_id)
         LEFT JOIN program_controls control
           ON (control.workspace_id, control.id) = (a.workspace_id, a.control_id)
         LEFT JOIN LATERAL (
              SELECT revision.definition->>'title' AS title FROM program_control_revisions revision
              WHERE (revision.workspace_id, revision.control_id) = (a.workspace_id, a.control_id)
                AND (a.control_revision IS NULL OR revision.revision = a.control_revision)
              ORDER BY revision.revision DESC LIMIT 1
         ) control_revision ON true
         LEFT JOIN LATERAL (
              SELECT revision.title FROM program_policy_revisions revision
              WHERE a.policy_id IS NOT NULL
                AND (revision.workspace_id, revision.policy_id) = (a.workspace_id, a.policy_id)
                AND (a.policy_revision IS NULL OR revision.revision = a.policy_revision)
              ORDER BY revision.revision DESC LIMIT 1
         ) policy_revision ON true
         LEFT JOIN evidence_documents document
           ON (document.workspace_id, document.id) = (a.workspace_id, a.document_id)
         LEFT JOIN program_applicability_statements statement
           ON (statement.workspace_id, statement.id) = (a.workspace_id, a.applicability_statement_id)
         LEFT JOIN audit_engagements engagement
           ON (engagement.workspace_id, engagement.id) = (a.workspace_id, a.audit_engagement_id)
         LEFT JOIN audit_engagement_access_changes change
           ON a.kind IN ('audit_access_extended', 'audit_engagement_reopened')
          AND (change.workspace_id, change.engagement_id, change.id::text)
            = (a.workspace_id, a.audit_engagement_id, a.audit_item_id)
         LEFT JOIN audit_engagement_assurance_changes assurance_change
           ON a.kind = 'audit_engagement_assurance_set'
          AND (assurance_change.workspace_id, assurance_change.engagement_id, assurance_change.id::text)
            = (a.workspace_id, a.audit_engagement_id, a.audit_item_id)
         LEFT JOIN google_roster_decisions roster_decision
           ON a.kind = 'google_roster_changed'
          AND (roster_decision.workspace_id, roster_decision.id::text)
            = (a.workspace_id, a.audit_item_id)
         LEFT JOIN google_admin_accounts google_account
           ON (google_account.workspace_id, google_account.user_id)
            = (roster_decision.workspace_id, roster_decision.user_id)
         LEFT JOIN api_tokens api_token
           ON (api_token.workspace_id, api_token.id) = (a.workspace_id, a.api_token_id)
         LEFT JOIN custom_rules custom_rule
           ON (custom_rule.workspace_id, custom_rule.id) = (a.workspace_id, a.custom_rule_id)
         LEFT JOIN control_evidence_request_due_changes due_change
           ON a.kind = 'control_evidence_request_due_date_changed'
          AND (due_change.workspace_id, due_change.control_id, due_change.id::text)
            = (a.workspace_id, a.control_id, a.audit_item_id)
         LEFT JOIN control_evidence_requests due_request
           ON (due_request.workspace_id, due_request.control_id, due_request.id)
            = (due_change.workspace_id, due_change.control_id, due_change.evidence_request_id)
         LEFT JOIN check_exception_decisions exception_decision
           ON a.kind IN ('check_exception_approved', 'check_exception_rejected')
          AND (exception_decision.workspace_id, exception_decision.check_id,
               exception_decision.exception_id::text)
            = (a.workspace_id, a.check_id, a.audit_item_id)
         LEFT JOIN check_exception_proposals exception_proposal
           ON (exception_proposal.workspace_id, exception_proposal.check_id, exception_proposal.id)
            = (exception_decision.workspace_id, exception_decision.check_id,
               exception_decision.exception_id)
         LEFT JOIN program_risk_acceptances risk_acceptance
           ON (risk_acceptance.workspace_id, risk_acceptance.risk_id, risk_acceptance.id)
            = (a.workspace_id, a.risk_id, a.risk_acceptance_id)
         LEFT JOIN program_risk_acceptance_decisions risk_decision
           ON a.kind = 'risk_acceptance_approved'
          AND (risk_decision.workspace_id, risk_decision.risk_id, risk_decision.acceptance_id)
            = (risk_acceptance.workspace_id, risk_acceptance.risk_id, risk_acceptance.id)
         LEFT JOIN restore_drills restore_drill
           ON (restore_drill.workspace_id, restore_drill.id) = (a.workspace_id, a.restore_drill_id)
         WHERE a.workspace_id=$1 {cursor}
         ORDER BY a.id DESC LIMIT $2",
        member = format_args!("{} AS member", person_json("$1", "a.member_id")),
        actor = format_args!("{} AS actor", person_json("$1", "a.actor_member_id")),
        previous_member = format_args!(
            "{} AS previous_member",
            person_json("$1", "a.previous_member_id")
        ),
        exception_decision = format_args!(
            "CASE WHEN exception_proposal.id IS NOT NULL THEN jsonb_build_object(
                  'proposedBy', {}, 'decidedAs', exception_decision.decided_as,
                  'singleOperator', exception_decision.single_operator) END AS exception_decision",
            person_json("$1", "exception_proposal.proposed_by_member_id")
        ),
        risk_acceptance = format_args!(
            "CASE WHEN risk_acceptance.id IS NOT NULL THEN jsonb_build_object(
                  'proposedBy', {}, 'reasonCode', risk_acceptance.reason_code,
                  'reviewOn', risk_acceptance.review_on,
                  'singleOperator', COALESCE(risk_decision.single_operator, false)) END AS risk_acceptance",
            person_json("$1", "risk_acceptance.proposed_by_member_id")
        ),
        restore_drill = "CASE WHEN restore_drill.id IS NOT NULL THEN jsonb_build_object(
                  'id', restore_drill.id::text,
                  'performedAt', restore_drill.performed_at,
                  'sourceBackupDigest', 'sha256:' || restore_drill.source_backup_digest,
                  'verifyRecoveryPassed', restore_drill.verify_recovery_passed,
                  'durationSeconds', restore_drill.duration_seconds,
                  'notes', restore_drill.notes) END AS restore_drill",
        reviewer = format_args!(
            "CASE WHEN a.kind IN ('audit_reviewer_invited', 'audit_reviewer_removed')
                  THEN {} END AS reviewer",
            person_json("$1", "a.audit_item_id")
        ),
    );
    let query = sqlx::query_as::<_, ActivityEvent>(&statement)
        .bind(&member.workspace_id)
        .bind((PAGE_SIZE + 1) as i64);
    let query = if let Some(id) = before {
        query.bind(id)
    } else {
        query
    };
    let mut events = query
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let next_before = if events.len() > PAGE_SIZE {
        events.truncate(PAGE_SIZE);
        events.last().map(|event| event.id.clone())
    } else {
        None
    };
    for event in &mut events {
        event.retain_target_ids();
        event.name_test_setting();
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ActivityPage {
        access: member,
        events,
        next_before,
    }))
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn sample_event(kind: &str) -> ActivityEvent {
        ActivityEvent {
            id: "1".to_owned(),
            recorded_at: Utc.with_ymd_and_hms(2026, 3, 15, 10, 0, 0).unwrap(),
            kind: kind.to_owned(),
            member_id: "priya".to_owned(),
            check_id: None,
            external_finding_id: None,
            audit_engagement_id: None,
            audit_item_id: None,
            control_id: None,
            control_revision: None,
            applicability_statement_id: None,
            policy_id: None,
            policy_revision: None,
            actor_member_id: None,
            previous_role: None,
            role: None,
            document_id: None,
            document_version: None,
            previous_member_id: None,
            member: PersonRef {
                id: "priya".to_owned(),
                display_name: "Priya Shah".to_owned(),
                active: Some(true),
            },
            actor: None,
            previous_member: None,
            report_file_id: None,
            audit_engagement_title: None,
            reviewer: None,
            access_change_reason: None,
            access_ends_on: None,
            vendor_name: None,
            google_administrator: None,
            google_roster_decision: None,
            google_roster_reason: None,
            check_title: None,
            external_finding_title: None,
            control_title: None,
            policy_title: None,
            document_title: None,
            statement_title: None,
            github_repository_name: None,
            api_token_name: None,
            api_token_refusal: None,
            test_rule_id: None,
            test_title: None,
            test_setting: None,
            test_setting_label: None,
            test_setting_before: None,
            test_setting_after: None,
            custom_rule_title: None,
            previous_due_on: None,
            due_on: None,
            due_change_reason: None,
            evidence_request_prompt: None,
            exception_decision: None,
            risk_id: None,
            risk_title: None,
            risk_acceptance: None,
            restore_drill: None,
        }
    }

    #[test]
    fn retain_target_ids_preserves_policy_distribution_and_audit_policy_targets() {
        let title = Some("Access Control Policy");
        let engagement = Some("FY2026 SOC 2");

        for kind in [
            "policy_distribution_round_created",
            "policy_acknowledgement_reassigned",
            "policy_acknowledgement_reminded",
        ] {
            let mut event = sample_event(kind);
            event.policy_id = Some("7".to_owned());
            event.policy_revision = Some(2);
            event.policy_title = Some("Access Control Policy".to_owned());
            event.retain_target_ids();
            assert_eq!(event.policy_id.as_deref(), Some("7"));
            assert_eq!(event.policy_revision, Some(2));
            assert_eq!(event.policy_title.as_deref(), title);
        }

        for kind in [
            "policy_distribution_settings_updated",
            "policy_directory_exclusion_recorded",
        ] {
            let mut with_policy = sample_event(kind);
            with_policy.policy_id = Some("7".to_owned());
            with_policy.policy_title = Some("Access Control Policy".to_owned());
            with_policy.retain_target_ids();
            assert_eq!(with_policy.policy_id.as_deref(), Some("7"));
            assert_eq!(with_policy.policy_revision, None);
            assert_eq!(with_policy.policy_title.as_deref(), title);

            let mut workspace_wide = sample_event(kind);
            workspace_wide.retain_target_ids();
            assert_eq!(workspace_wide.policy_id, None);
            assert_eq!(workspace_wide.policy_revision, None);
            assert_eq!(workspace_wide.policy_title, None);
        }

        let mut group_updated = sample_event("policy_audience_group_updated");
        group_updated.retain_target_ids();
        assert_eq!(group_updated.policy_id, None);
        assert_eq!(group_updated.policy_title, None);

        for kind in [
            "audit_policy_read",
            "audit_policy_roster_read",
            "audit_policy_access_denied",
        ] {
            let mut paired = sample_event(kind);
            paired.audit_engagement_id = Some("eng-1".to_owned());
            paired.audit_engagement_title = Some("FY2026 SOC 2".to_owned());
            paired.policy_id = Some("7".to_owned());
            paired.policy_revision = Some(2);
            paired.policy_title = Some("Access Control Policy".to_owned());
            if kind == "audit_policy_roster_read" {
                paired.audit_item_id = Some("15".to_owned());
            }
            paired.retain_target_ids();
            assert_eq!(paired.audit_engagement_id.as_deref(), Some("eng-1"));
            assert_eq!(paired.audit_engagement_title.as_deref(), engagement);
            assert_eq!(paired.policy_id.as_deref(), Some("7"));
            assert_eq!(paired.policy_revision, Some(2));
            assert_eq!(paired.policy_title.as_deref(), title);
        }

        let mut denied_unknown = sample_event("audit_policy_access_denied");
        denied_unknown.audit_engagement_id = Some("eng-1".to_owned());
        denied_unknown.audit_engagement_title = Some("FY2026 SOC 2".to_owned());
        denied_unknown.policy_title = Some("Should Be Cleared".to_owned());
        denied_unknown.retain_target_ids();
        assert_eq!(denied_unknown.audit_engagement_id.as_deref(), Some("eng-1"));
        assert_eq!(denied_unknown.policy_id, None);
        assert_eq!(denied_unknown.policy_title, None);
    }
}
