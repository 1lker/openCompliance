use std::sync::LazyLock;

use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderName, HeaderValue},
    response::Response,
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_audit::{audit_engagement::phases::AuditPhaseChange, trust_center::privacy};
use open_compliance_controls::{
    control_register::reviews::ControlReviewOutcome,
    people_register::details::{PersonDetail, PersonDetails},
};
use open_compliance_core::{
    ApiError, AppError, AppState,
    access::{self, Member, Role},
    capabilities::Preset,
    errors,
    evidence_store::MAX_OBJECT_BYTES,
    people::{PersonRef, person_json},
    route_guard::MANAGE_PROGRAM,
    validation::positive_id,
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Postgres, QueryBuilder, postgres::PgRow};
use tokio::sync::Semaphore;
use utoipa::ToSchema;

use crate::{
    check_review,
    record_comments::{RecordKind, record_sql},
    test_catalog::SHIPPED,
};

pub mod export;
pub mod filters;
pub mod labels;
pub mod records;

pub use filters::{
    ActivityExportFormat, ActivityExportQuery, ActivityQuery, ActivityReadFilter,
    ActivityRecordType, ParsedActivityFilters, RawActivityFilterParams,
};
pub use labels::{EVENT_LABELS, VIEWED_EVENT_KINDS, event_label, is_known_kind};

use open_compliance_core::limits::PAGE_SIZE;
/// How many events an export reads at a time: PostgreSQL plans the long event query again for each
/// batch, and the server holds one batch in memory.
const EXPORT_BATCH_SIZE: i64 = 5000;

/// How many exports are read at once; the others wait without a database connection. On a long
/// activity record one takes seconds, and a small server has few connections for everyone.
static EXPORTS: Semaphore = Semaphore::const_new(2);

/// A name before and after it was changed. AI assistants never receive either.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivityNameChange {
    #[schema(required = true)]
    pub(crate) previous_name: Option<String>,
    pub(crate) current_name: String,
}

/// The optional areas a change switched off (`hidden`) and on (`shown`), by the names `hiddenAreas` uses.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivityAreasChange {
    pub(crate) hidden: Vec<String>,
    pub(crate) shown: Vec<String>,
}

/// The framework an event is about, named as it was then, or the person or asset, by the name they have now;
/// or a setting, with no name of its own and its values before and after as the other two names.
/// The three names can be people's names, which AI assistants never receive. A person has none for a
/// reader who may not open People, or once they were erased; an asset has none for a reader who may not
/// open Assets, or once it was deleted.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProgramRecord {
    pub(crate) id: String,
    #[schema(required = true)]
    pub(crate) display_name: Option<String>,
    #[schema(required = true)]
    pub(crate) previous_name: Option<String>,
    #[schema(required = true)]
    pub(crate) current_name: Option<String>,
}

/// What a correction changed about a person added by hand. Everybody who reads Activity sees which
/// details were corrected; the name and the values only those who may open People, until the person
/// is erased.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PersonChange {
    pub(crate) person_id: String,
    /// The name they have now.
    #[schema(required = true)]
    pub(crate) display_name: Option<String>,
    pub(crate) changed_fields: Vec<PersonDetail>,
    #[schema(required = true)]
    pub(crate) previous: Option<PersonDetails>,
    #[schema(required = true)]
    pub(crate) new: Option<PersonDetails>,
}

/// SQL: the name in People now of the person whose ID the text expression `id` gives; NULL for a
/// person who was erased.
fn directory_name_sql(id: &str) -> String {
    format!(
        "(SELECT person.display_name FROM policy_directory_people person
          WHERE person.workspace_id = a.workspace_id AND person.id = ({id})::bigint
            AND NOT EXISTS (
                SELECT 1 FROM workspace_member_profiles erased
                WHERE (erased.workspace_id, erased.member_id) = (person.workspace_id, person.member_id)
                  AND erased.tombstoned_at IS NOT NULL))"
    )
}

/// SQL: the name the asset an event is about has now; NULL for an event about anything else and for an asset
/// that was deleted.
const ASSET_NAME_SQL: &str = "CASE WHEN a.kind LIKE 'asset\\_%' THEN (
    SELECT asset.name FROM assets asset
    WHERE asset.workspace_id = a.workspace_id AND asset.id = (a.program_record->>'id')::bigint) END";

/// SQL: `person_change` and `program_record` as [`PersonChange`] and [`ProgramRecord`]. A manager
/// without a name is given as `#` and their ID, so that they do not read as nobody.
fn people_sql() -> String {
    let manager = |key: &str| {
        let id = format!("a.program_record->>'{key}'");
        format!("COALESCE({}, '#' || ({id}))", directory_name_sql(&id))
    };
    format!(
        "a.person_change || jsonb_build_object('displayName', {corrected}) AS person_change,
         CASE WHEN a.kind LIKE 'people\\_%' AND a.program_record IS NOT NULL THEN jsonb_build_object(
                  'id', a.program_record->>'id', 'displayName', {person},
                  'previousName', {previous}, 'currentName', {current})
              WHEN a.kind LIKE 'asset\\_%' AND a.program_record IS NOT NULL THEN
                  a.program_record || jsonb_build_object('displayName', {ASSET_NAME_SQL})
              ELSE a.program_record END AS program_record",
        corrected = directory_name_sql("a.person_change->>'personId'"),
        person = directory_name_sql("a.program_record->>'id'"),
        previous = manager("previousId"),
        current = manager("currentId"),
    )
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivityEvent {
    pub(crate) id: String,
    pub(crate) recorded_at: DateTime<Utc>,
    pub(crate) kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) sync_record: Option<String>,
    /// Recorded member. For access issuance and revocation this is the affected member.
    pub(crate) member_id: String,
    #[schema(required = true)]
    pub(crate) check_id: Option<String>,
    #[schema(required = true)]
    pub(crate) external_finding_id: Option<String>,
    #[schema(required = true)]
    pub(crate) audit_engagement_id: Option<String>,
    #[schema(required = true)]
    pub(crate) audit_item_id: Option<String>,
    #[schema(required = true)]
    pub(crate) control_id: Option<String>,
    #[schema(required = true)]
    pub(crate) control_revision: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) applicability_statement_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) policy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) policy_revision: Option<i32>,
    /// A self-declared name, never a verified workspace member.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) typed_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) acknowledged_revision_digest: Option<String>,
    /// Operator who made a membership change from the app.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) actor_member_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) previous_role: Option<Role>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) role: Option<Role>,
    /// What the member could do beside the role, before and after a membership change.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) previous_presets: Option<Vec<Preset>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) presets: Option<Vec<Preset>>,
    /// The custom role an event created, deleted, assigned or removed, by the name it had then.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) custom_role_name: Option<String>,
    /// A member's or the workspace's name before and after `member_name_changed` or
    /// `workspace_name_changed`. Absent when it was not kept, or once the member was erased.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    #[sqlx(json(nullable))]
    pub(crate) name_change: Option<ActivityNameChange>,
    /// The optional areas a `workspace_areas_changed` event switched off and on. Absent when it was not kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    #[sqlx(json(nullable))]
    pub(crate) areas_change: Option<ActivityAreasChange>,
    /// The title now of the task `syncRecord` names.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) task_title: Option<String>,
    /// What a `control_reviewed` event's review found.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) control_review_outcome: Option<ControlReviewOutcome>,
    /// The evidence a `control_evidence_removed` or `control_evidence_confirmed` event is about, and who linked it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    #[sqlx(json(nullable))]
    pub(crate) linked_evidence: Option<ActivityLinkedEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) document_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) document_version: Option<i32>,
    /// Member whose session an example role switch ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) previous_member_id: Option<String>,
    /// The recorded member by display name.
    #[sqlx(json)]
    pub(crate) member: PersonRef,
    /// The operator who made a membership change, by display name.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub(crate) actor: Option<PersonRef>,
    /// The member whose session an example role switch ended, by display name.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub(crate) previous_member: Option<PersonRef>,
    /// Stored report file a report file download read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) report_file_id: Option<String>,
    /// Title of the audit engagement the event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) audit_engagement_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    pub(crate) audit_phase_change: Option<AuditPhaseChange>,
    /// The details of a person added by hand, before and after somebody corrected them.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    pub(crate) person_change: Option<PersonChange>,
    /// The framework or person a program change is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    pub(crate) program_record: Option<ProgramRecord>,
    /// Label of the reviewed item an audit feedback event is about, formatted the same way the
    /// engagement screens name it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) audit_feedback_item_title: Option<String>,
    /// The reviewer an audit team invitation or removal is about, by display name.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub(crate) reviewer: Option<PersonRef>,
    /// Reason recorded with an extension of audit team access, a reopening, or a change to what an
    /// engagement assures during fieldwork.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) access_change_reason: Option<String>,
    /// New last UTC date of audit team access, for an extension.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) access_ends_on: Option<NaiveDate>,
    /// Name of the vendor an audit reviewer's vendor read is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) vendor_name: Option<String>,
    /// The Google administrator a roster decision is about: the primary email, else the user ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) google_administrator: Option<String>,
    /// The roster decision: added, removed, excluded or returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) google_roster_decision: Option<String>,
    /// The reason the operator gave for the roster decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) google_roster_reason: Option<String>,
    /// The project or folder left out of the Google Cloud connection, or read again: its name and
    /// its resource name (`projects/<project ID>` or `folders/<folder number>`).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) google_cloud_resource: Option<String>,
    /// Why that project or folder was left out.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) google_cloud_exclusion_reason: Option<String>,
    /// The Okta administrator a roster decision is about: the login, else the user ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) okta_administrator: Option<String>,
    /// The Okta roster decision: expected, excluded or removed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) okta_roster_decision: Option<String>,
    /// The reason the operator gave for the Okta roster decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) okta_roster_reason: Option<String>,
    /// The last UTC date an Okta roster exclusion covers.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) okta_roster_expires_on: Option<NaiveDate>,
    /// The Microsoft Entra ID administrator a roster decision is about: the display name, else
    /// UPN, else the object ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) entra_administrator: Option<String>,
    /// The Microsoft Entra ID roster decision: expected, excluded or removed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) entra_roster_decision: Option<String>,
    /// The reason the operator gave for the Microsoft Entra ID roster decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) entra_roster_reason: Option<String>,
    /// The last UTC date a Microsoft Entra ID roster exclusion covers.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) entra_roster_expires_on: Option<NaiveDate>,
    /// Title of the check the event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) check_title: Option<String>,
    /// Title of the external finding the event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) external_finding_title: Option<String>,
    /// Title of the control the event is about, in the revision the event names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) control_title: Option<String>,
    /// Title of the policy the event is about, in the revision the event names (or the latest
    /// revision when the event targets the policy without a specific revision).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) policy_title: Option<String>,
    /// Title of the evidence document or Trust Center publication the event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) document_title: Option<String>,
    /// Title of the applicability statement the event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) statement_title: Option<String>,
    /// Current `owner/name` of the GitHub repository a repository decision is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) github_repository_name: Option<String>,
    /// A grant's target type and identifier, retained after revocation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) service_grant: Option<String>,
    /// Name of the personal token or service account.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) api_token_name: Option<String>,
    /// Why a request with the API token was refused: expired, revoked or out_of_scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) api_token_refusal: Option<String>,
    /// The MCP tool an AI assistant called, such as list_controls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) ai_assistant_tool: Option<String>,
    /// The test whose setting changed, by its rule ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) test_rule_id: Option<String>,
    /// The test's title, from the catalog.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(skip)]
    pub(crate) test_title: Option<String>,
    /// The setting that changed, by its key, and its label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) test_setting: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(skip)]
    pub(crate) test_setting_label: Option<String>,
    /// The setting's state before and after the change.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    pub(crate) test_setting_before: Option<crate::test_settings::State>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    pub(crate) test_setting_after: Option<crate::test_settings::State>,
    /// Identifier of the custom rule the event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) custom_rule_id: Option<String>,
    /// Title of the custom rule the event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) custom_rule_title: Option<String>,
    /// The due date an evidence request had before a due date change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) previous_due_on: Option<NaiveDate>,
    /// The due date an evidence request was given by a due date change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) due_on: Option<NaiveDate>,
    /// The reason recorded with a due date change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) due_change_reason: Option<String>,
    /// What the evidence request a due date change is about asks for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) evidence_request_prompt: Option<String>,
    /// For a check exception decision that names its exception (`auditItemId`): who proposed the
    /// exception and the rule that allowed the decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    pub(crate) exception_decision: Option<ActivityExceptionDecision>,
    /// Structured reason code of a check exception proposal or decision, when recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) exception_reason_code:
        Option<crate::control_register::program_risks::acceptances::RiskAcceptanceReason>,
    /// Free-text rationale recorded on a check exception proposal or decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) exception_reason: Option<String>,
    /// The risk a risk acceptance event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) risk_id: Option<String>,
    /// The title of the risk revision the acceptance is for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) risk_title: Option<String>,
    /// The acceptance a risk acceptance event proposed, decided, or withdrawn.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    pub(crate) risk_acceptance: Option<ActivityRiskAcceptance>,
    /// Written reason recorded when closing or reopening a risk.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) risk_lifecycle_reason: Option<String>,
    /// The record a comment event is about. The comment's text stays with the record and is never
    /// part of the activity.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    #[sqlx(json(nullable))]
    pub(crate) record_comment: Option<ActivityRecordComment>,
    /// The restore drill recorded by a `restore_drill_recorded` event.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    #[sqlx(json(nullable))]
    pub(crate) restore_drill: Option<ActivityRestoreDrill>,
    /// The responsibility whose holder a `program_responsibility_holder_changed` event changed,
    /// with who holds it since and who held it before.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    #[sqlx(json(nullable))]
    pub(crate) responsibility: Option<ActivityResponsibility>,
    /// Scheduled deletion date for this activity event when an `activity_log` retention rule is
    /// configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) retention_due_at: Option<DateTime<Utc>>,
    /// Structured non-sensitive metadata for evidence retention, legal hold, redaction, restricted
    /// export, auditor withdrawal, denial, and DSR erasure events.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    #[sqlx(json(nullable))]
    pub(crate) lifecycle_event: Option<LifecycleEventDetail>,
    /// Summarized sign-in throttling details for `sign_in_throttled` (never contains codes).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    #[sqlx(json(nullable))]
    pub(crate) sign_in_throttle: Option<ActivitySignInThrottle>,
    /// Incident ID and title when the event concerns an incident.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) incident_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) incident_title: Option<String>,
    /// Change record ID and title when the event concerns one change record. Events recorded before the ID was
    /// kept, a CSV import and a settings change carry none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) change_record_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) change_record_title: Option<String>,
    /// Vulnerability ID and title when the event concerns a vulnerability.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) vulnerability_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) vulnerability_title: Option<String>,
    /// Requester reference of a data subject request event.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) dsr_ref: Option<String>,
    /// Title of an internal audit, management review, or nonconformity event.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) internal_audit_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) management_review_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) nonconformity_title: Option<String>,
    /// Title of the ISO/IEC 27001:2022 Statement of Applicability version an event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) iso27001_soa_title: Option<String>,
    /// Title of the frozen Risk Assessment Snapshot an event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) risk_snapshot_title: Option<String>,
    /// Title of the risk treatment plan item an event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) risk_treatment_item_title: Option<String>,
    /// Title of the Clause 6.2 ISMS objective an event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) isms_objective_title: Option<String>,
    /// Name of the new hire whose onboarding checklist an event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) new_hire_name: Option<String>,
    /// Current name of the processing activity an event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) processing_activity_name: Option<String>,
    /// Current title of the governance record (an obligation or an AI system) an event is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) governance_record_title: Option<String>,
    /// Program scope entry ID and current name when the event concerns a scope entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) scope_entry_id: Option<String>,
    /// The access review the event is about, by its number only.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) access_review_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) scope_entry_name: Option<String>,
    /// The first in-scope UTC day before a first-day correction.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) previous_in_scope_from: Option<NaiveDate>,
    /// The corrected first in-scope UTC day.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) in_scope_from: Option<NaiveDate>,
    /// The written reason recorded with a scope entry first-day correction.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) scope_first_day_reason: Option<String>,
    /// Explicit operator disclosure acknowledgement recorded on `trust_center_document_published`
    /// or a version-switching `trust_center_document_updated` for a non-public evidence document.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    #[sqlx(json(nullable))]
    pub(crate) disclosure_acknowledgement: Option<ActivityDisclosureAcknowledgement>,
    /// What changed in an in-place `trust_center_document_updated` event (title, summary, version, or access).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    #[sqlx(json(nullable))]
    pub(crate) trust_center_document_update: Option<ActivityTrustCenterDocumentUpdate>,
    /// What visitors read about the frameworks a withdrawn Trust Center document proved: still compliant (`keep`),
    /// `in_progress`, or the name only (`unset`). Absent when it proved none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) trust_center_unproven_status: Option<String>,
    /// True when the member accepted that an encrypted PDF shared on request is downloaded as uploaded, without the
    /// line that names its requester. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) trust_center_unstamped: Option<bool>,
    /// True when this server could not read the details recorded with the event, for example a value a newer
    /// version wrote. The event then carries only its kind, time, people and control.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    #[sqlx(skip)]
    pub(crate) details_unreadable: bool,
}

/// What every recorded event carries, read alone when the rest of the row cannot be read.
#[derive(FromRow)]
pub(crate) struct EventCore {
    pub(crate) id: String,
    pub(crate) recorded_at: DateTime<Utc>,
    pub(crate) kind: String,
    pub(crate) member_id: String,
    #[sqlx(json)]
    pub(crate) member: PersonRef,
    pub(crate) actor_member_id: Option<String>,
    #[sqlx(json(nullable))]
    pub(crate) actor: Option<PersonRef>,
    pub(crate) control_id: Option<String>,
    pub(crate) control_title: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivityDisclosureAcknowledgement {
    /// The operator who explicitly confirmed publishing the non-public document.
    pub(crate) confirmed_by: PersonRef,
    /// The evidence document's classification at the time it was published.
    pub(crate) classification: crate::evidence_documents::Classification,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TrustCenterDocumentChangedField {
    Title,
    Summary,
    Version,
    Access,
    ValidUntil,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivityTrustCenterDocumentUpdate {
    /// Which fields changed in the in-place update (`title`, `summary`, `version`, `access` or
    /// `valid_until`).
    pub(crate) changed_fields: Vec<TrustCenterDocumentChangedField>,
    /// The previously published evidence document version when `version` changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) previous_document_version: Option<i32>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LifecycleEventDetail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub evidence_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub target_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub target_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub reason: Option<String>,
    #[schema(value_type = Object)]
    pub metadata: serde_json::Value,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivitySignInThrottle {
    pub(crate) scope: String,
    pub(crate) attempts: i32,
    pub(crate) window_seconds: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) source: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivityRiskAcceptance {
    pub(crate) proposed_by: PersonRef,
    pub(crate) reason_code:
        crate::control_register::program_risks::acceptances::RiskAcceptanceReason,
    pub(crate) review_on: NaiveDate,
    /// An approval by the proposer or the risk owner without an independent approver; false on a
    /// proposal, withdrawal, and rejection.
    pub(crate) single_operator: bool,
}

/// Activity also retains comments made before tests stopped taking comments.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ActivityCommentKind {
    Control,
    Policy,
    Risk,
    EvidenceRequest,
    Vendor,
    Test,
}

impl ActivityCommentKind {
    const fn as_str(&self) -> &'static str {
        match self {
            Self::Control => RecordKind::Control.as_str(),
            Self::Policy => RecordKind::Policy.as_str(),
            Self::Risk => RecordKind::Risk.as_str(),
            Self::EvidenceRequest => RecordKind::EvidenceRequest.as_str(),
            Self::Vendor => RecordKind::Vendor.as_str(),
            Self::Test => "test",
        }
    }
}

/// The record a comment was added to, or whose thread was resolved or reopened.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivityRecordComment {
    pub(crate) record_kind: ActivityCommentKind,
    /// The record's ID: the rule ID of a test.
    pub(crate) record_id: String,
    /// The record's current title; null when the record no longer exists.
    #[schema(required = true)]
    pub(crate) record_title: Option<String>,
    /// The control of an evidence request; null for every other kind.
    #[schema(required = true)]
    pub(crate) control_id: Option<String>,
    /// The comment the event names: the comment added, or the one that opened the thread.
    pub(crate) comment_id: String,
}

/// Evidence a member took off a control, or confirmed after the control changed.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivityLinkedEvidence {
    /// The title of the document, the check, or the approved policy or statement.
    pub(crate) title: String,
    /// The document version; absent for any other evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) version: Option<i32>,
    /// Absent when no member linked it: the starter library matched the policy or statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) linked_by: Option<PersonRef>,
    pub(crate) linked_at: DateTime<Utc>,
}

/// A program responsibility after a change of holder.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivityResponsibility {
    /// The responsibility's name when the holder changed.
    pub(crate) name: String,
    /// Who holds it since the change; absent when it was left without a holder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) holder: Option<PersonRef>,
    /// Who held it before; absent when nobody did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) previous_holder: Option<PersonRef>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivityRestoreDrill {
    pub(crate) id: String,
    pub(crate) performed_at: DateTime<Utc>,
    pub(crate) source_backup_digest: String,
    pub(crate) verify_recovery_passed: bool,
    pub(crate) duration_seconds: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub(crate) notes: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivityExceptionDecision {
    /// The member who proposed the exception, by display name.
    pub(crate) proposed_by: PersonRef,
    /// The role the decider held when deciding.
    pub(crate) decided_as: Role,
    /// The proposer or owner approved it without an independent approver.
    pub(crate) single_operator: bool,
}

impl ActivityEvent {
    /// The event with only what `core` names.
    pub(crate) fn without_details(core: EventCore) -> Self {
        Self {
            id: core.id,
            recorded_at: core.recorded_at,
            kind: core.kind,
            member_id: core.member_id,
            member: core.member,
            actor_member_id: core.actor_member_id,
            actor: core.actor,
            control_id: core.control_id,
            control_title: core.control_title,
            sync_record: None,
            check_id: None,
            external_finding_id: None,
            audit_engagement_id: None,
            audit_item_id: None,
            control_revision: None,
            applicability_statement_id: None,
            policy_id: None,
            policy_revision: None,
            typed_name: None,
            acknowledged_revision_digest: None,
            previous_role: None,
            role: None,
            previous_presets: None,
            presets: None,
            custom_role_name: None,
            name_change: None,
            areas_change: None,
            task_title: None,
            control_review_outcome: None,
            linked_evidence: None,
            document_id: None,
            document_version: None,
            previous_member_id: None,
            previous_member: None,
            report_file_id: None,
            audit_engagement_title: None,
            audit_phase_change: None,
            person_change: None,
            program_record: None,
            audit_feedback_item_title: None,
            reviewer: None,
            access_change_reason: None,
            access_ends_on: None,
            vendor_name: None,
            google_administrator: None,
            google_roster_decision: None,
            google_roster_reason: None,
            google_cloud_resource: None,
            google_cloud_exclusion_reason: None,
            okta_administrator: None,
            okta_roster_decision: None,
            okta_roster_reason: None,
            okta_roster_expires_on: None,
            entra_administrator: None,
            entra_roster_decision: None,
            entra_roster_reason: None,
            entra_roster_expires_on: None,
            check_title: None,
            external_finding_title: None,
            policy_title: None,
            document_title: None,
            statement_title: None,
            github_repository_name: None,
            service_grant: None,
            api_token_name: None,
            api_token_refusal: None,
            ai_assistant_tool: None,
            test_rule_id: None,
            test_title: None,
            test_setting: None,
            test_setting_label: None,
            test_setting_before: None,
            test_setting_after: None,
            custom_rule_id: None,
            custom_rule_title: None,
            previous_due_on: None,
            due_on: None,
            due_change_reason: None,
            evidence_request_prompt: None,
            exception_decision: None,
            exception_reason_code: None,
            exception_reason: None,
            risk_id: None,
            risk_title: None,
            risk_acceptance: None,
            risk_lifecycle_reason: None,
            record_comment: None,
            restore_drill: None,
            responsibility: None,
            retention_due_at: None,
            lifecycle_event: None,
            sign_in_throttle: None,
            incident_id: None,
            incident_title: None,
            change_record_id: None,
            change_record_title: None,
            vulnerability_id: None,
            vulnerability_title: None,
            dsr_ref: None,
            internal_audit_title: None,
            management_review_title: None,
            nonconformity_title: None,
            iso27001_soa_title: None,
            risk_snapshot_title: None,
            risk_treatment_item_title: None,
            isms_objective_title: None,
            new_hire_name: None,
            processing_activity_name: None,
            governance_record_title: None,
            scope_entry_id: None,
            access_review_id: None,
            scope_entry_name: None,
            previous_in_scope_from: None,
            in_scope_from: None,
            scope_first_day_reason: None,
            disclosure_acknowledgement: None,
            trust_center_document_update: None,
            trust_center_unproven_status: None,
            trust_center_unstamped: None,
            details_unreadable: false,
        }
    }

    /// One row of the list. A detail this server cannot read marks the event instead of failing every page that
    /// holds it; a row without its core is still an error.
    fn read(row: &PgRow) -> Result<Self, sqlx::Error> {
        Self::from_row(row).or_else(|error| {
            let core = EventCore::from_row(row)?;
            // The column only: the error's own text can repeat the recorded value.
            let column = match &error {
                sqlx::Error::ColumnDecode { index, .. } => index.as_str(),
                _ => "unknown",
            };
            tracing::warn!(event_id = %core.id, column, "Details of an activity event could not be read");
            Ok(Self {
                details_unreadable: true,
                ..Self::without_details(core)
            })
        })
    }

    /// Leaves out what only the People register shows about a person (names, emails, departments), an asset's name, which
    /// for an account is a person's email, and the names only
    /// Privacy and Governance show: a processing activity's name and a governance record's title.
    fn withhold_people(&mut self) {
        if let Some(change) = &mut self.person_change {
            change.display_name = None;
            change.previous = None;
            change.new = None;
        }
        if (self.kind.starts_with("people_") || self.kind.starts_with("asset_"))
            && let Some(record) = &mut self.program_record
        {
            record.display_name = None;
            record.previous_name = None;
            record.current_name = None;
        }
        self.new_hire_name = None;
        self.processing_activity_name = None;
        self.governance_record_title = None;
    }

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
            self.audit_phase_change = None;
        }
        if self.audit_engagement_id.is_none() || self.audit_item_id.is_none() {
            self.audit_feedback_item_title = None;
        }
        if self.check_id.is_none() {
            self.check_title = None;
            self.exception_reason_code = None;
            self.exception_reason = None;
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

/// SQL: the record the audit feedback event aliased `f` is about, by its title and its revision or
/// version, as Activity names it; NULL when the event names no record.
pub(crate) const AUDIT_FEEDBACK_ITEM_TITLE: &str = "CASE
    WHEN f.check_id IS NOT NULL THEN COALESCE(
      (SELECT NULLIF(btrim(receipt.evidence->>'title'), '')
       FROM review_evidence_receipts receipt
       WHERE (receipt.workspace_id, receipt.check_id, receipt.evidence_revision_digest)
           = (f.workspace_id, f.check_id, f.evidence_revision_digest)),
      (SELECT chk.title
       FROM checks chk
       WHERE (chk.workspace_id, chk.id) = (f.workspace_id, f.check_id)),
      'Check'
    )
    WHEN f.finding_id IS NOT NULL THEN COALESCE(
      (SELECT 'External report · ' || ef.title || ', revision ' || r.revision_number::text
       FROM external_finding_reports r
       JOIN external_findings ef
         ON (ef.workspace_id, ef.id) = (r.workspace_id, r.finding_id)
       WHERE (r.workspace_id, r.finding_id, r.id)
           = (f.workspace_id, f.finding_id, f.report_id)),
      'External report'
    )
    WHEN f.manual_evidence_id IS NOT NULL THEN COALESCE(
      (SELECT 'Manual evidence · ' || e.title || ', control '
              || COALESCE(rev.definition->>'title', ctl.title)
              || ', revision ' || f.manual_control_revision::text
       FROM control_manual_evidence e
       JOIN program_controls ctl
         ON (ctl.workspace_id, ctl.id) = (e.workspace_id, e.control_id)
       LEFT JOIN program_control_revisions rev
         ON (rev.workspace_id, rev.control_id, rev.revision)
          = (e.workspace_id, e.control_id, f.manual_control_revision)
       WHERE (e.workspace_id, e.control_id, e.id)
           = (f.workspace_id, f.control_id, f.manual_evidence_id)),
      'Manual evidence'
    )
    WHEN f.policy_id IS NOT NULL THEN COALESCE(
      (SELECT 'Policy · ' || prev.title || ', version ' || f.policy_revision::text
       FROM program_policy_revisions prev
       WHERE (prev.workspace_id, prev.policy_id, prev.revision)
           = (f.workspace_id, f.policy_id, f.policy_revision)),
      'Policy version ' || f.policy_revision::text
    )
    WHEN f.policy_roster_id IS NOT NULL THEN COALESCE(
      (SELECT 'Policy roster · ' || r.policy_title || ', version '
              || r.revision::text || ' (' || to_char(r.as_of_on, 'FMDD Mon YYYY') || ')'
       FROM audit_engagement_policy_rosters r
       WHERE (r.workspace_id, r.engagement_id, r.id)
           = (f.workspace_id, f.engagement_id, f.policy_roster_id)),
      'Policy acknowledgement roster'
    )
    WHEN f.iso27001_soa_version_id IS NOT NULL THEN COALESCE(
      (SELECT 'ISO 27001 Statement of Applicability · Version '
              || soa.version_number::text || ' · ' || soa.title
       FROM iso27001_soa_versions soa
       WHERE (soa.workspace_id, soa.id) = (f.workspace_id, f.iso27001_soa_version_id)),
      'ISO 27001 Statement of Applicability'
    )
    WHEN f.risk_snapshot_id IS NOT NULL THEN COALESCE(
      (SELECT 'Risk assessment snapshot · ' || snap.title
       FROM program_risk_assessment_snapshots snap
       WHERE (snap.workspace_id, snap.id) = (f.workspace_id, f.risk_snapshot_id)),
      'Risk assessment snapshot'
    )
    WHEN f.document_id IS NOT NULL THEN COALESCE(
      (SELECT CASE WHEN dv.evidence_request_id IS NOT NULL
                   THEN 'Evidence upload · '
                   ELSE 'Document · '
              END || doc.title || ', version ' || f.document_version::text
       FROM audit_engagement_document_versions dv
       JOIN evidence_documents doc
         ON (doc.workspace_id, doc.id) = (dv.workspace_id, dv.document_id)
       WHERE (dv.workspace_id, dv.engagement_id, dv.document_id, dv.document_version)
           = (f.workspace_id, f.engagement_id, f.document_id, f.document_version)),
      'Document version ' || f.document_version::text
    )
    WHEN f.pinned_control_id IS NOT NULL THEN COALESCE(
      (SELECT 'Control · ' || COALESCE(rev.definition->>'title', ctl.title)
              || ', revision ' || f.pinned_control_revision::text
       FROM program_controls ctl
       LEFT JOIN program_control_revisions rev
         ON (rev.workspace_id, rev.control_id, rev.revision)
          = (ctl.workspace_id, ctl.id, f.pinned_control_revision)
       WHERE (ctl.workspace_id, ctl.id)
           = (f.workspace_id, f.pinned_control_id)),
      'Control revision ' || f.pinned_control_revision::text
    )
    WHEN f.risk_id IS NOT NULL THEN COALESCE(
      (SELECT 'Risk · ' || snap.title || ', revision ' || f.risk_revision::text
       FROM program_risk_snapshots snap
       WHERE (snap.workspace_id, snap.risk_id, snap.revision)
           = (f.workspace_id, f.risk_id, f.risk_revision)),
      'Risk revision ' || f.risk_revision::text
    )
    WHEN f.applicability_statement_id IS NOT NULL THEN COALESCE(
      (SELECT 'Applicability statement · ' || st.title
       FROM program_applicability_statements st
       WHERE (st.workspace_id, st.id)
           = (f.workspace_id, f.applicability_statement_id)),
      'Applicability statement'
    )
    WHEN f.prowler_evidence_id IS NOT NULL THEN COALESCE(
      (SELECT 'Prowler · ' || COALESCE(
                NULLIF(btrim(ape.evidence->>'checkId'), ''),
                cpe.check_id
              )
       FROM audit_engagement_prowler_evidence ape
       LEFT JOIN control_prowler_evidence cpe
         ON (cpe.workspace_id, cpe.control_id, cpe.id)
          = (ape.workspace_id, ape.control_id, ape.prowler_evidence_id)
       WHERE (ape.workspace_id, ape.engagement_id, ape.control_id,
              ape.prowler_evidence_id, ape.control_revision)
           = (f.workspace_id, f.engagement_id, f.prowler_control_id,
              f.prowler_evidence_id, f.prowler_control_revision)),
      'Prowler result'
    )
    ELSE NULL
END";

/// SQL: the shipped test catalogue as rows of `test_rule(rule_id,title)`, the catalogue every
/// workspace reads.
static TEST_RULES: LazyLock<String> = LazyLock::new(|| {
    let literal = |value: &str| format!("'{}'", value.replace('\'', "''"));
    let rows = SHIPPED
        .iter()
        .map(|entry| format!("({},{})", literal(entry.rule.id), literal(entry.rule.title)))
        .collect::<Vec<_>>()
        .join(",");
    format!("(VALUES {rows}) test_rule(rule_id,title)")
});

/// SQL: the title and control of the record the comment `commented` is on, as one row of `title`
/// and `control_id`; no row when there is no comment or the record no longer exists. The record is
/// read in the workspace `$1` binds.
fn commented_record_sql() -> String {
    RecordKind::ALL
        .into_iter()
        .map(|kind| {
            format!(
                "SELECT record.title,record.control_id FROM ({record}) record
                 WHERE commented.record_kind='{kind}'",
                record = record_sql(kind, "commented.record_id"),
                kind = kind.as_str(),
            )
        })
        .chain(std::iter::once(format!(
            "SELECT test_rule.title,NULL::bigint AS control_id FROM {}
             WHERE commented.record_kind='test' AND test_rule.rule_id=commented.record_id",
            *TEST_RULES,
        )))
        .collect::<Vec<_>>()
        .join(" UNION ALL ")
}

fn select_prefix() -> String {
    format!(
        "SELECT a.id::text AS id, a.occurred_at AS recorded_at, a.kind, a.sync_record, a.member_id, a.check_id,
                {member}, {actor}, {previous_member}, {reviewer},
                a.external_finding_id, a.audit_engagement_id, a.audit_item_id,
                a.control_id::text AS control_id, a.control_revision,
                a.applicability_statement_id::text AS applicability_statement_id,
                a.policy_id::text AS policy_id, a.policy_revision, receipt.typed_name, receipt.acknowledged_revision_digest,
                a.actor_member_id, a.previous_role, a.role, a.previous_member_id,
                a.previous_presets, a.presets, a.custom_role_change->>'name' AS custom_role_name,
                {name_change}, a.workspace_areas_change AS areas_change, resolved.task_title, resolved.control_review_outcome,
                resolved.linked_evidence,
                a.document_id::text AS document_id, a.document_version,
                a.report_file_id::text AS report_file_id,
                engagement.title AS audit_engagement_title, a.audit_phase_change, {people},
                resolved.audit_feedback_item_title,
                COALESCE(change.reason, assurance_change.reason) AS access_change_reason,
                CASE WHEN change.kind = 'extended' THEN change.ends_on END AS access_ends_on,
                resolved.vendor_name,
                COALESCE(google_account.primary_email, roster_decision.user_id)
                    AS google_administrator,
                roster_decision.decision AS google_roster_decision,
                roster_decision.reason AS google_roster_reason,
                cloud_exclusion.name || ' (' || cloud_exclusion.resource || ')'
                    AS google_cloud_resource,
                cloud_exclusion.reason AS google_cloud_exclusion_reason,
                COALESCE(okta_account.login, okta_decision.user_id)
                    AS okta_administrator,
                okta_decision.decision AS okta_roster_decision,
                okta_decision.reason AS okta_roster_reason,
                okta_decision.expires_on AS okta_roster_expires_on,
                COALESCE(
                    NULLIF(btrim(entra_account.display_name), ''),
                    NULLIF(btrim(entra_account.user_principal_name), ''),
                    entra_decision.object_id
                ) AS entra_administrator,
                entra_decision.decision AS entra_roster_decision,
                entra_decision.reason AS entra_roster_reason,
                entra_decision.expires_on AS entra_roster_expires_on,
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
                COALESCE(tc_doc.public_title, document.title) AS document_title,
                statement.title AS statement_title,
                resolved.github_repository_name,
                api_token.name AS api_token_name, a.service_grant, a.api_token_refusal, a.ai_assistant_tool,
                COALESCE(a.test_rule_id, CASE WHEN a.kind = 'test_ticket_requested'
                    AND custom_rule.id IS NULL THEN a.sync_record END) AS test_rule_id,
                a.test_setting, a.test_setting_before, a.test_setting_after,
                custom_rule.id AS custom_rule_id, custom_rule.title AS custom_rule_title,
                due_change.from_due_on AS previous_due_on, due_change.to_due_on AS due_on,
                due_change.reason AS due_change_reason, due_request.prompt AS evidence_request_prompt,
                {exception_decision},
                COALESCE(exception_proposal.reason_code, proposed_exception.reason_code)
                    AS exception_reason_code,
                COALESCE(exception_decision.reason, proposed_exception.reason)
                    AS exception_reason,
                a.risk_id::text AS risk_id,
                resolved.risk_title,
                {risk_acceptance},
                risk_lifecycle_event.reason AS risk_lifecycle_reason,
                CASE WHEN commented.id IS NOT NULL THEN jsonb_build_object(
                      'recordKind', commented.record_kind,
                      'recordId', commented.record_id,
                      'recordTitle', commented_record.title,
                      'controlId', commented_record.control_id::text,
                      'commentId', commented.id::text) END AS record_comment,
                {restore_drill},
                {responsibility},
                a.retention_due_at,
                {lifecycle_event},
                {sign_in_throttle},
                a.incident_id::text AS incident_id,
                incident.title AS incident_title,
                a.change_record_id::text AS change_record_id,
                change_record.title AS change_record_title,
                a.vulnerability_id::text AS vulnerability_id,
                vulnerability.title AS vulnerability_title,
                resolved.dsr_ref,
                resolved.internal_audit_title,
                resolved.management_review_title,
                resolved.nonconformity_title,
                resolved.iso27001_soa_title,
                resolved.risk_snapshot_title,
                resolved.risk_treatment_item_title,
                resolved.isms_objective_title,
                resolved.new_hire_name,
                resolved.processing_activity_name,
                resolved.governance_record_title,
                a.access_review_id::text AS access_review_id, a.scope_entry_id::text AS scope_entry_id,
                scope_entry.name AS scope_entry_name,
                scope_correction.previous_in_scope_from,
                scope_correction.in_scope_from,
                scope_correction.reason AS scope_first_day_reason,
                {disclosure_acknowledgement},
                {trust_center_document_update},
                a.trust_center_unproven_status, a.trust_center_unstamped
         FROM access_events a
         LEFT JOIN policy_distribution_recipients receipt
           ON (receipt.workspace_id,receipt.id)=(a.workspace_id,a.policy_recipient_id)
          AND receipt.acknowledgement_method='by_link'
         LEFT JOIN checks check_record
           ON (check_record.workspace_id, check_record.id) = (a.workspace_id, a.check_id)
         LEFT JOIN external_findings finding
           ON (finding.workspace_id, finding.id) = (a.workspace_id, a.external_finding_id)
         LEFT JOIN program_controls control
           ON (control.workspace_id, control.id) = (a.workspace_id, a.control_id)
         LEFT JOIN LATERAL (
              SELECT revision.definition->>'title' AS title FROM program_control_revisions revision
              WHERE a.control_id IS NOT NULL
                AND (revision.workspace_id, revision.control_id) = (a.workspace_id, a.control_id)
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
         LEFT JOIN trust_center_documents tc_doc
           ON (tc_doc.workspace_id, tc_doc.id) = (a.workspace_id, a.trust_center_document_id)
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
         LEFT JOIN google_cloud_exclusions cloud_exclusion
           ON a.kind IN ('google_cloud_exclusion_added', 'google_cloud_exclusion_removed')
          AND (cloud_exclusion.workspace_id, cloud_exclusion.id::text)
            = (a.workspace_id, a.audit_item_id)
         LEFT JOIN okta_roster_decisions okta_decision
           ON a.kind = 'okta_roster_changed'
          AND (okta_decision.workspace_id, okta_decision.id::text)
            = (a.workspace_id, a.audit_item_id)
         LEFT JOIN okta_admin_accounts okta_account
           ON (okta_account.workspace_id, okta_account.user_id)
            = (okta_decision.workspace_id, okta_decision.user_id)
         LEFT JOIN entra_roster_decisions entra_decision
           ON a.kind = 'entra_roster_changed'
          AND (entra_decision.workspace_id, entra_decision.id::text)
            = (a.workspace_id, a.audit_item_id)
         LEFT JOIN entra_admin_accounts entra_account
           ON (entra_account.workspace_id, entra_account.object_id)
            = (entra_decision.workspace_id, entra_decision.object_id)
         LEFT JOIN api_tokens api_token
           ON (api_token.workspace_id, api_token.id) = (a.workspace_id, a.api_token_id)
         LEFT JOIN custom_rules custom_rule
           ON (custom_rule.workspace_id, custom_rule.id)
            = (a.workspace_id, CASE WHEN a.kind = 'test_ticket_requested' THEN a.sync_record
                                    ELSE a.custom_rule_id END)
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
         LEFT JOIN LATERAL (
              SELECT proposal.reason_code, proposal.reason
              FROM check_exception_proposals proposal
              WHERE a.kind IN ('check_exception_proposed', 'check_exception_withdrawn')
                AND (proposal.workspace_id, proposal.check_id, proposal.proposed_by_member_id)
                  = (a.workspace_id, a.check_id, a.member_id)
                AND (
                    (a.audit_item_id ~ '^[1-9][0-9]*$' AND proposal.id = a.audit_item_id::bigint)
                    OR a.audit_item_id IS NULL
                )
              ORDER BY
                CASE WHEN a.audit_item_id ~ '^[1-9][0-9]*$' AND proposal.id = a.audit_item_id::bigint THEN 0 ELSE 1 END,
                CASE WHEN proposal.proposed_at <= a.occurred_at THEN 0 ELSE 1 END,
                abs(extract(epoch FROM (a.occurred_at - proposal.proposed_at))),
                proposal.id DESC
              LIMIT 1
         ) proposed_exception ON true
         LEFT JOIN program_risk_acceptances risk_acceptance
           ON (risk_acceptance.workspace_id, risk_acceptance.risk_id, risk_acceptance.id)
            = (a.workspace_id, a.risk_id, a.risk_acceptance_id)
         LEFT JOIN program_risk_acceptance_decisions risk_decision
           ON a.kind = 'risk_acceptance_approved'
          AND (risk_decision.workspace_id, risk_decision.risk_id, risk_decision.acceptance_id)
            = (risk_acceptance.workspace_id, risk_acceptance.risk_id, risk_acceptance.id)
         LEFT JOIN program_risk_lifecycle_events risk_lifecycle_event
           ON (risk_lifecycle_event.workspace_id, risk_lifecycle_event.risk_id, risk_lifecycle_event.id)
            = (a.workspace_id, a.risk_id, a.risk_lifecycle_event_id)
         LEFT JOIN record_comments commented
           ON (commented.workspace_id, commented.id) = (a.workspace_id, a.record_comment_id)
         LEFT JOIN LATERAL ({commented_record}) commented_record ON true
         LEFT JOIN restore_drills restore_drill
           ON (restore_drill.workspace_id, restore_drill.id) = (a.workspace_id, a.restore_drill_id)
         LEFT JOIN evidence_lifecycle_event_details led
           ON (led.workspace_id, led.id) = (a.workspace_id, a.lifecycle_event_id)
         LEFT JOIN incidents incident
           ON (incident.workspace_id, incident.id) = (a.workspace_id, a.incident_id)
         LEFT JOIN change_records change_record
           ON (change_record.workspace_id, change_record.id) = (a.workspace_id, a.change_record_id)
         LEFT JOIN vulnerabilities vulnerability
           ON (vulnerability.workspace_id, vulnerability.id) = (a.workspace_id, a.vulnerability_id)
         LEFT JOIN program_scope_current_entries scope_entry
           ON (scope_entry.workspace_id, scope_entry.id) = (a.workspace_id, a.scope_entry_id)
         LEFT JOIN program_scope_first_day_corrections scope_correction
           ON (scope_correction.workspace_id, scope_correction.scope_entry_id, scope_correction.id)
            = (a.workspace_id, a.scope_entry_id, a.scope_first_day_correction_id)
         LEFT JOIN LATERAL (
              SELECT
                CASE WHEN a.kind IN ('audit_vendor_read', 'audit_vendor_revisions_read',
                                     'audit_vendor_comments_read')
                          AND a.audit_item_id ~ '^[0-9]+$'
                     THEN (SELECT revision.name FROM vendor_revisions revision
                           WHERE (revision.workspace_id, revision.vendor_id)
                               = (a.workspace_id, a.audit_item_id::bigint)
                           ORDER BY revision.revision DESC LIMIT 1)
                END AS vendor_name,
                CASE WHEN a.github_repository_id IS NOT NULL
                     THEN (SELECT repo.full_name FROM github_repositories repo
                           WHERE (repo.workspace_id, repo.repository_id)
                               = (a.workspace_id, a.github_repository_id)
                           ORDER BY repo.observed_at DESC NULLS LAST, repo.installation_id DESC
                           LIMIT 1)
                END AS github_repository_name,
                CASE WHEN risk_acceptance.risk_id IS NOT NULL
                     THEN (SELECT snapshot.title FROM program_risk_snapshots snapshot
                           WHERE (snapshot.workspace_id, snapshot.risk_id, snapshot.revision)
                               = (risk_acceptance.workspace_id, risk_acceptance.risk_id, risk_acceptance.risk_revision))
                     WHEN risk_lifecycle_event.risk_id IS NOT NULL
                     THEN (SELECT snapshot.title FROM program_risk_snapshots snapshot
                           WHERE (snapshot.workspace_id, snapshot.risk_id, snapshot.revision)
                               = (risk_lifecycle_event.workspace_id, risk_lifecycle_event.risk_id, risk_lifecycle_event.risk_revision))
                     WHEN a.kind IN ('risk_revised', 'risk_reviewed', 'risk_review_date_changed', 'risk_closed', 'risk_reopened', 'risk_treatment_item_cancelled')
                     THEN (SELECT snapshot.title FROM program_risk_snapshots snapshot
                           WHERE (snapshot.workspace_id, snapshot.risk_id) = (a.workspace_id, a.risk_id)
                           ORDER BY snapshot.revision DESC LIMIT 1)
                END AS risk_title,
                CASE WHEN (a.kind LIKE 'dsr_%' OR a.kind = 'audit_dsr_read')
                          AND a.audit_item_id ~ '^[0-9]+$'
                     THEN (SELECT d.requester_ref FROM data_subject_requests d
                           WHERE (d.workspace_id, d.id) = (a.workspace_id, a.audit_item_id::bigint))
                END AS dsr_ref,
                CASE WHEN a.kind IN ('internal_audit_created', 'internal_audit_revised',
                                     'internal_audit_finding_recorded', 'audit_internal_audit_read')
                          AND a.audit_item_id ~ '^[0-9]+$'
                     THEN (SELECT rev.title FROM internal_audit_revisions rev
                           WHERE (rev.workspace_id, rev.audit_id) = (a.workspace_id, a.audit_item_id::bigint)
                           ORDER BY rev.revision DESC LIMIT 1)
                END AS internal_audit_title,
                CASE WHEN a.kind IN ('management_review_created', 'management_review_revised',
                                     'management_review_completed', 'audit_management_review_read')
                          AND a.audit_item_id ~ '^[0-9]+$'
                     THEN (SELECT rev.title FROM management_review_revisions rev
                           WHERE (rev.workspace_id, rev.review_id) = (a.workspace_id, a.audit_item_id::bigint)
                           ORDER BY rev.revision DESC LIMIT 1)
                END AS management_review_title,
                CASE WHEN a.kind IN ('nonconformity_created', 'nonconformity_revised',
                                     'nonconformity_effectiveness_reviewed', 'audit_nonconformity_read')
                          AND a.audit_item_id ~ '^[0-9]+$'
                     THEN (SELECT rev.title FROM nonconformity_revisions rev
                           WHERE (rev.workspace_id, rev.nonconformity_id) = (a.workspace_id, a.audit_item_id::bigint)
                           ORDER BY rev.revision DESC LIMIT 1)
                END AS nonconformity_title,
                CASE WHEN a.kind IN (
                    'iso27001_soa_draft_created', 'iso27001_soa_draft_updated',
                    'iso27001_soa_approved', 'iso27001_soa_exported',
                    'audit_iso27001_soa_selected', 'audit_iso27001_soa_removed',
                    'audit_iso27001_soa_read'
                ) AND a.audit_item_id ~ '^[1-9][0-9]*$'
                     THEN (SELECT soa.title FROM iso27001_soa_versions soa
                           WHERE (soa.workspace_id, soa.id) = (a.workspace_id, a.audit_item_id::bigint))
                END AS iso27001_soa_title,
                CASE WHEN a.kind IN (
                    'risk_snapshot_created', 'risk_snapshot_exported',
                    'audit_risk_snapshot_selected', 'audit_risk_snapshot_removed',
                    'audit_risk_snapshot_read'
                ) AND a.audit_item_id ~ '^[1-9][0-9]*$'
                     THEN (SELECT snap.title FROM program_risk_assessment_snapshots snap
                           WHERE (snap.workspace_id, snap.id) = (a.workspace_id, a.audit_item_id::bigint))
                END AS risk_snapshot_title,
                CASE WHEN a.kind IN ('risk_treatment_item_created', 'risk_treatment_item_updated', 'risk_treatment_item_cancelled')
                      AND a.audit_item_id ~ '^[1-9][0-9]*$'
                     THEN (SELECT item.title FROM program_risk_treatment_items item
                           WHERE (item.workspace_id, item.id) = (a.workspace_id, a.audit_item_id::bigint))
                END AS risk_treatment_item_title,
                CASE WHEN a.kind = 'isms_objective_recorded'
                      AND a.audit_item_id ~ '^[1-9][0-9]*$'
                     THEN (SELECT obj.title FROM isms_objectives obj
                           WHERE (obj.workspace_id, obj.id) = (a.workspace_id, a.audit_item_id::bigint))
                END AS isms_objective_title,
                CASE WHEN a.kind LIKE 'new_hire_%' AND a.audit_item_id ~ '^[1-9][0-9]*$'
                     THEN (SELECT person.display_name FROM new_hires hire
                           JOIN policy_directory_people person
                             ON (person.workspace_id, person.id) = (hire.workspace_id, hire.person_id)
                           WHERE (hire.workspace_id, hire.id) = (a.workspace_id, a.audit_item_id::bigint))
                END AS new_hire_name,
                CASE WHEN a.kind IN ('processing_activity_created', 'processing_activity_revised',
                                     'processing_activity_reviewed', 'processing_dpia_screened',
                                     'processing_dpia_recorded')
                      AND a.audit_item_id ~ '^[1-9][0-9]*$'
                     THEN (SELECT rev.name FROM processing_activity_revisions rev
                           WHERE (rev.workspace_id, rev.activity_id) = (a.workspace_id, a.audit_item_id::bigint)
                           ORDER BY rev.revision DESC LIMIT 1)
                END AS processing_activity_name,
                CASE WHEN a.kind = 'governance_recorded' AND a.audit_item_id ~ '^[1-9][0-9]*$'
                     THEN (SELECT rev.title FROM governance_revisions rev
                           WHERE (rev.workspace_id, rev.record_id) = (a.workspace_id, a.audit_item_id::bigint)
                           ORDER BY rev.revision DESC LIMIT 1)
                END AS governance_record_title,
                CASE WHEN a.sync_record ~ '^task [1-9][0-9]{{0,17}}$'
                     THEN (SELECT task.title FROM ad_hoc_tasks task
                           WHERE (task.workspace_id, task.id)
                               = (a.workspace_id, substr(a.sync_record, 6)::bigint))
                END AS task_title,
                CASE WHEN a.kind = 'control_reviewed'
                     THEN (SELECT review.outcome FROM program_control_reviews review
                           WHERE (review.workspace_id, review.control_id, review.id)
                               = (a.workspace_id, a.control_id, a.audit_item_id::bigint))
                END AS control_review_outcome,
                CASE WHEN a.kind IN ('control_evidence_removed', 'control_evidence_confirmed')
                      AND a.audit_item_id LIKE 'document:%'
                     THEN (SELECT jsonb_build_object(
                                      'title', held.title, 'version', pin.document_version,
                                      'linkedBy', {pinned_by}, 'linkedAt', pin.pinned_at)
                           FROM control_document_pins pin
                           JOIN evidence_documents held
                             ON (held.workspace_id, held.id) = (pin.workspace_id, pin.document_id)
                           WHERE (pin.workspace_id, pin.control_id, pin.id)
                               = (a.workspace_id, a.control_id, split_part(a.audit_item_id, ':', 2)::bigint))
                     WHEN a.kind = 'control_evidence_removed' AND a.audit_item_id LIKE 'record:%'
                     THEN (SELECT jsonb_build_object(
                                      'title', COALESCE((
                                          SELECT draft.title FROM program_policy_revisions draft
                                          WHERE (draft.workspace_id, draft.policy_id)
                                              = (record.workspace_id, record.policy_id)
                                          ORDER BY draft.revision DESC LIMIT 1
                                      ), (
                                          SELECT statement.title FROM iso27001_soa_versions statement
                                          WHERE statement.workspace_id = record.workspace_id
                                            AND statement.status = 'approved'
                                          ORDER BY statement.version_number DESC LIMIT 1
                                      ), ''),
                                      'linkedBy', CASE WHEN record.linked_by_member_id IS NOT NULL THEN {record_by} END, 'linkedAt', record.linked_at)
                           FROM control_evidence_item_records record
                           WHERE (record.workspace_id, record.control_id, record.id)
                               = (a.workspace_id, a.control_id, split_part(a.audit_item_id, ':', 2)::bigint))
                     WHEN a.kind = 'control_evidence_removed'
                     THEN (SELECT jsonb_build_object(
                                      'title', linked.check_title,
                                      'linkedBy', {linked_by}, 'linkedAt', linked.linked_at)
                           FROM control_evidence_links linked
                           WHERE (linked.workspace_id, linked.control_id, linked.id)
                               = (a.workspace_id, a.control_id, split_part(a.audit_item_id, ':', 2)::bigint))
                END AS linked_evidence,
                CASE WHEN a.kind IN ('audit_feedback_recorded', 'audit_feedback_read')
                      AND a.audit_engagement_id IS NOT NULL
                      AND a.audit_item_id ~ '^[1-9][0-9]*$'
                     THEN (SELECT
                             {AUDIT_FEEDBACK_ITEM_TITLE}
                           FROM audit_engagement_feedback f
                           WHERE (f.workspace_id, f.engagement_id, f.id)
                               = (a.workspace_id, a.audit_engagement_id, a.audit_item_id::bigint))
                END AS audit_feedback_item_title
              OFFSET 0
         ) resolved ON true
         WHERE a.workspace_id = ",
        people = people_sql(),
        pinned_by = person_json("pin.workspace_id", "pin.pinned_by_member_id"),
        linked_by = person_json("linked.workspace_id", "linked.linked_by_member_id"),
        record_by = person_json("record.workspace_id", "record.linked_by_member_id"),
        name_change = "CASE WHEN COALESCE(a.member_name_change, a.workspace_name_change) IS NOT NULL
                  THEN jsonb_build_object(
                        'previousName', COALESCE(a.member_name_change, a.workspace_name_change)->>'previous',
                        'currentName', COALESCE(a.member_name_change, a.workspace_name_change)->>'new')
             END AS name_change",
        member = format_args!("{} AS member", person_json("a.workspace_id", "a.member_id")),
        commented_record = commented_record_sql(),
        actor = format_args!(
            "{} AS actor",
            person_json("a.workspace_id", "a.actor_member_id")
        ),
        previous_member = format_args!(
            "{} AS previous_member",
            person_json("a.workspace_id", "a.previous_member_id")
        ),
        exception_decision = format_args!(
            "CASE WHEN exception_proposal.id IS NOT NULL THEN jsonb_build_object(
                  'proposedBy', {}, 'decidedAs', exception_decision.decided_as,
                  'singleOperator', exception_decision.single_operator) END AS exception_decision",
            person_json("a.workspace_id", "exception_proposal.proposed_by_member_id")
        ),
        risk_acceptance = format_args!(
            "CASE WHEN risk_acceptance.id IS NOT NULL THEN jsonb_build_object(
                  'proposedBy', {}, 'reasonCode', risk_acceptance.reason_code,
                  'reviewOn', risk_acceptance.review_on,
                  'singleOperator', COALESCE(risk_decision.single_operator, false)) END AS risk_acceptance",
            person_json("a.workspace_id", "risk_acceptance.proposed_by_member_id")
        ),
        responsibility = format_args!(
            "CASE WHEN a.kind = 'program_responsibility_holder_changed'
                       AND a.audit_item_id ~ '^[1-9][0-9]*$'
                  THEN (SELECT jsonb_strip_nulls(jsonb_build_object(
                            'name', holder_change.name,
                            'holder', {},
                            'previousHolder', {}))
                        FROM program_responsibility_changes holder_change
                        WHERE (holder_change.workspace_id, holder_change.id)
                            = (a.workspace_id, a.audit_item_id::bigint))
             END AS responsibility",
            person_json("holder_change.workspace_id", "holder_change.holder_member_id"),
            person_json(
                "holder_change.workspace_id",
                "holder_change.previous_holder_member_id"
            )
        ),
        restore_drill = "CASE WHEN restore_drill.id IS NOT NULL THEN jsonb_build_object(
                  'id', restore_drill.id::text,
                  'performedAt', restore_drill.performed_at,
                  'sourceBackupDigest', 'sha256:' || restore_drill.source_backup_digest,
                  'verifyRecoveryPassed', restore_drill.verify_recovery_passed,
                  'durationSeconds', restore_drill.duration_seconds,
                  'notes', restore_drill.notes) END AS restore_drill",
        // Earlier versions stored one of these two sentences when nobody wrote a reason.
        lifecycle_event = "CASE WHEN led.id IS NOT NULL THEN jsonb_build_object(
                  'evidenceClass', led.evidence_class::text,
                  'targetKind', led.target_kind,
                  'targetRef', led.target_ref,
                  'reason', CASE WHEN a.kind = 'retention_rule_updated'
                                      AND led.reason IN ('Retention period configured', 'Retention period cleared')
                                 THEN NULL ELSE led.reason END,
                  'metadata', led.metadata) END AS lifecycle_event",
        sign_in_throttle = "CASE WHEN a.kind = 'sign_in_throttled' AND a.sign_in_throttle_scope IS NOT NULL THEN jsonb_build_object(
                  'scope', a.sign_in_throttle_scope,
                  'attempts', a.sign_in_throttle_attempts,
                  'windowSeconds', a.sign_in_throttle_window_seconds,
                  'source', a.sign_in_throttle_source) END AS sign_in_throttle",
        reviewer = format_args!(
            "CASE WHEN a.kind IN ('audit_reviewer_invited', 'audit_reviewer_removed')
                  THEN {} END AS reviewer",
            person_json("a.workspace_id", "a.audit_item_id")
        ),
        disclosure_acknowledgement = format_args!(
            "CASE WHEN a.kind IN ('trust_center_document_published', 'trust_center_document_updated')
                       AND a.disclosure_confirmed_by_member_id IS NOT NULL
                       AND a.disclosure_document_classification IS NOT NULL
                  THEN jsonb_build_object(
                        'confirmedBy', {},
                        'classification', a.disclosure_document_classification)
             END AS disclosure_acknowledgement",
            person_json("a.workspace_id", "a.disclosure_confirmed_by_member_id")
        ),
        trust_center_document_update = "CASE WHEN a.kind = 'trust_center_document_updated'
                       AND a.trust_center_changed_fields IS NOT NULL
                  THEN jsonb_strip_nulls(jsonb_build_object(
                        'changedFields', to_jsonb(a.trust_center_changed_fields),
                        'previousDocumentVersion', a.trust_center_previous_document_version))
             END AS trust_center_document_update",
    )
}

async fn fetch_activity_batch(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    member: &Member,
    filters: &ParsedActivityFilters,
    before: Option<i64>,
    limit: i64,
) -> Result<Vec<ActivityEvent>, AppError> {
    // Activity is an administrator's page and People is the program managers' register.
    let opens_people = MANAGE_PROGRAM.admits(member);
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(select_prefix());
    qb.push_bind(&member.workspace_id);
    if let Some(id) = before {
        qb.push(" AND a.id < ");
        qb.push_bind(id);
    }
    filters.push_where(&mut qb, opens_people);
    qb.push(" ORDER BY a.id DESC LIMIT ");
    qb.push_bind(limit);

    let mut events = qb
        .build()
        .fetch_all(&mut **tx)
        .await
        .and_then(|rows| {
            rows.iter()
                .map(ActivityEvent::read)
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(errors::database_unavailable)?;
    for event in &mut events {
        privacy::identify_actor(&mut event.member);
        event.retain_target_ids();
        event.name_test_setting();
        if !opens_people {
            event.withhold_people();
        }
    }
    Ok(events)
}

#[utoipa::path(
    get, path = "/api/workspace/activity", operation_id = "listWorkspaceActivity",
    params(ActivityQuery),
    responses(
        (status = 200, description = "Up to 30 recorded workspace events matching the filters, newest IDs first. Read/viewed events are excluded unless `reads=include`, `reads=only`, or an explicit read event kind is requested; example-workspace role switches (`example_role_switched`) are excluded from default changes unless `recordType=member`, `reads=include`, or an explicit `kind` is requested.", body = ActivityPage),
        (status = 400, description = "Invalid filter or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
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
    let filters = ParsedActivityFilters::parse(RawActivityFilterParams {
        multi_workspace: state.access.multi_workspace,
        id: query.id.as_deref(),
        actor: query.actor.as_deref(),
        record_type: query.record_type.as_deref(),
        record_id: query.record_id.as_deref(),
        kind: query.kind.as_deref(),
        exclude_kind: query.exclude_kind.as_deref(),
        from: query.from.as_deref(),
        to: query.to.as_deref(),
        reads: query.reads,
        q: query.q.as_deref(),
    })?;

    let mut events =
        fetch_activity_batch(&mut tx, &member, &filters, before, (PAGE_SIZE + 1) as i64).await?;
    let next_before = if events.len() > PAGE_SIZE {
        events.truncate(PAGE_SIZE);
        events.last().map(|event| event.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ActivityPage {
        access: member,
        events,
        next_before,
    }))
}

#[utoipa::path(
    get, path = "/api/workspace/activity/export", operation_id = "exportWorkspaceActivity",
    params(ActivityExportQuery),
    responses(
        (status = 200, description = "Filtered workspace activity attachment in CSV or JSON format, newest IDs first", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 400, description = "Invalid format or filter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 404, description = "Activity unavailable in this scope", body = ApiError),
        (status = 422, description = "Export exceeds the maximum object size", body = ApiError),
        (status = 500, description = "Activity export could not be generated", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ActivityExportQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    // The semaphore is never closed.
    let _turn = EXPORTS
        .acquire()
        .await
        .map_err(|_| errors::database_unavailable(sqlx::Error::PoolClosed))?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let filters = ParsedActivityFilters::parse(RawActivityFilterParams {
        multi_workspace: state.access.multi_workspace,
        actor: query.actor.as_deref(),
        record_type: query.record_type.as_deref(),
        record_id: query.record_id.as_deref(),
        kind: query.kind.as_deref(),
        from: query.from.as_deref(),
        to: query.to.as_deref(),
        reads: query.reads,
        q: query.q.as_deref(),
        ..Default::default()
    })?;

    let mut encoder = export::ActivityExportEncoder::new(
        &member.workspace_id,
        query.format,
        query.separator,
        &filters,
        MAX_OBJECT_BYTES,
    )?;
    let mut cursor: Option<i64> = None;
    loop {
        let batch =
            fetch_activity_batch(&mut tx, &member, &filters, cursor, EXPORT_BATCH_SIZE).await?;
        let batch_len = batch.len();
        if batch_len == 0 {
            break;
        }
        cursor = batch.last().and_then(|event| event.id.parse::<i64>().ok());
        encoder.push_batch(&batch)?;
        if (batch_len as i64) < EXPORT_BATCH_SIZE {
            break;
        }
    }
    tx.commit().await.map_err(errors::database_unavailable)?;

    let rendered = encoder.finish()?;
    let digest_value =
        HeaderValue::from_str(&rendered.content_digest).map_err(|_| errors::invalid())?;
    Ok(open_compliance_core::attachment::response_with_headers(
        query.format.content_type(),
        &rendered.filename,
        rendered.bytes,
        [
            (HeaderName::from_static("x-content-digest"), digest_value),
            (
                HeaderName::from_static("x-activity-notice"),
                HeaderValue::from_static(export::AUDITOR_NOTICE),
            ),
        ],
    ))
}
