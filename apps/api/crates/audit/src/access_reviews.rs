//! Dated access reviews freeze each account and its source at campaign start.
//! Reviewers decide assigned accounts. A connected system can have a reviewer of its own, who reads
//! and decides only that system's accounts. Program managers can cover for another reviewer.
//! Nobody decides on their own account or records its removal. Sign-off requires a manager
//! who took no part, or in a team too small for that another one than the reviewer, and a removal
//! record for every revocation.
//! A workspace members review also freezes the service accounts whose credential still works; the
//! member who created one and the member responsible for it count as its owners, so neither decides
//! on it.

mod departures;
pub mod evidence;
pub mod keep;
pub mod list_file;
pub mod live;
pub mod schedule;
pub mod work;
pub use departures::{AccessReviewDeparture, AccessReviewDepartureState};

use axum::response::{IntoResponse, Response};
use open_compliance_connectors::connector_inventory::accounts;
use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    capabilities::{Capability, Preset},
    control_register::{PAGE_SIZE, evidence_schedule::EvidenceInterval},
    errors,
    limits::{EMAIL_MAX, TEXT_MAX, TITLE_MAX},
    people::{self, NamesPeople, PersonRef, person_sql},
    route_guard::ANY_INTERNAL_MEMBER,
    valid_id,
    validation::{self, stated},
};

/// Where a review's frozen list of accounts came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum AccessReviewSource {
    /// This workspace's members, the people who can sign in to Open Compliance, and its service
    /// accounts whose credential still works.
    WorkspaceMembers,
    /// A list pasted from the system's own export, with a note naming that export.
    PastedList,
    Connected,
    Csv,
}

/// Whether a review is still being worked on or signed off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum AccessReviewStatus {
    InReview,
    Completed,
}

/// The reviewer's decision on one account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum AccessDecision {
    Keep,
    Change,
    Revoke,
}

/// The decision and, for revoked access, whether removal has been recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum AccessReviewAccountState {
    ToDecide,
    Kept,
    Changed,
    RemovalOpen,
    Removed,
}

/// One access review with its progress.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessReview {
    pub id: String,
    pub system_name: String,
    pub source: AccessReviewSource,
    /// Export provenance or the selected providers. Null for workspace members.
    #[schema(required = true)]
    pub source_note: Option<String>,
    /// When the review started and its list of accounts was frozen.
    pub as_of: DateTime<Utc>,
    pub due_on: NaiveDate,
    #[sqlx(json)]
    pub reviewer: PersonRef,
    #[sqlx(json)]
    pub started_by: PersonRef,
    pub status: AccessReviewStatus,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub signed_off_by: Option<PersonRef>,
    #[schema(required = true)]
    pub signed_off_at: Option<DateTime<Utc>>,
    /// Whether whoever signed off also decided accounts of the review or reviewed one of its
    /// systems, because no program manager was left who had not.
    pub signer_took_part: bool,
    pub account_count: i64,
    pub decided_count: i64,
    pub revoked_count: i64,
    /// Revoked accounts whose removal is not recorded yet.
    pub open_removal_count: i64,
    pub open_change_count: i64,
    /// Still in review after its due date (UTC).
    pub overdue: bool,
    /// The systems whose accounts another member reviews instead of `reviewer`.
    #[sqlx(json)]
    pub system_reviewers: Vec<AccessReviewSystemReviewer>,
    /// The schedule that starts the next review like this one; null when it does not repeat.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub repeat: Option<AccessReviewRepeat>,
}

/// The reviewer of one connected system of a review.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
pub struct AccessReviewSystemReviewer {
    pub provider: String,
    pub reviewer: PersonRef,
}

/// How a review repeats.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessReviewRepeat {
    pub interval: EvidenceInterval,
    /// The day the next review starts (UTC).
    pub next_on: NaiveDate,
}

impl NamesPeople for AccessReview {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.reviewer, &mut self.started_by];
        people.extend(self.signed_off_by.iter_mut());
        people.extend(
            self.system_reviewers
                .iter_mut()
                .map(|system| &mut system.reviewer),
        );
        people
    }
}

/// One account of a review's frozen list, with its decision and removal.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessReviewAccount {
    pub id: String,
    /// The account's identifier in the system: a member ID, a login or an email.
    pub account: String,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub role: Option<String>,
    pub provider: Option<String>,
    pub fetched_at: Option<DateTime<Utc>>,
    pub email: Option<String>,
    pub groups: Option<Vec<String>>,
    pub mfa: Option<bool>,
    pub last_activity: Option<DateTime<Utc>>,
    /// Whether the account belongs to a member of this workspace.
    pub is_member: bool,
    pub state: AccessReviewAccountState,
    #[schema(required = true)]
    pub decision: Option<AccessDecision>,
    #[schema(required = true)]
    pub reason: Option<String>,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub decided_by: Option<PersonRef>,
    #[schema(required = true)]
    pub decided_at: Option<DateTime<Utc>>,
    /// The decisions this one replaced, oldest first.
    #[sqlx(json)]
    pub earlier_decisions: Vec<EarlierAccessDecision>,
    /// The day the access was removed in the system.
    #[schema(required = true)]
    pub removed_on: Option<NaiveDate>,
    pub changed_on: Option<NaiveDate>,
    pub change_reference: Option<String>,
    #[sqlx(json(nullable))]
    pub change_recorded_by: Option<PersonRef>,
    pub change_recorded_at: Option<DateTime<Utc>>,
    /// The ticket or change that removed it.
    #[schema(required = true)]
    pub removal_reference: Option<String>,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub removal_recorded_by: Option<PersonRef>,
    #[schema(required = true)]
    pub removal_recorded_at: Option<DateTime<Utc>>,
    /// The viewer's own account, which they may not decide.
    pub own: bool,
    /// Whether somebody other than who decided it has to decide it again before anybody may sign
    /// the open review off: they could be the signer, and nobody else looked at it.
    #[sqlx(default)]
    pub decide_again: bool,
    /// The account's person has left or is leaving: now while the review is open, and as the decider
    /// could see it once it is signed off. Null on the viewer's own account, when nobody or more
    /// than one person may own the account, and for a decision made before this was kept.
    #[sqlx(skip)]
    #[schema(required = true)]
    pub departure: Option<AccessReviewDeparture>,
    /// A service account of the workspace, as it stood when a workspace members review started.
    /// Null for a member or an account of another system.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub service_account: Option<AccessReviewServiceAccount>,
}

/// A decision on an account that a later one replaced.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EarlierAccessDecision {
    pub decision: AccessDecision,
    #[schema(required = true)]
    pub reason: Option<String>,
    pub decided_by: PersonRef,
    pub decided_at: DateTime<Utc>,
    /// That the account's person had left or was leaving, as whoever decided could see it.
    #[schema(required = true)]
    pub departure: Option<AccessReviewDeparture>,
}

/// A service account frozen in a workspace members review. Its last use is the account's
/// `lastActivity`.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessReviewServiceAccount {
    /// The service account's ID, as Settings names it.
    pub id: String,
    pub created_by: PersonRef,
    /// The member who answered for the account when the review started: its creator, unless an
    /// administrator handed it to another member.
    pub responsible: PersonRef,
    /// Whether that member still belonged to the workspace when the review started.
    pub responsible_active: bool,
    /// When its first credential was issued.
    pub created_at: DateTime<Utc>,
    /// When its credential was last rotated; null if never.
    #[schema(required = true)]
    pub last_rotated_at: Option<DateTime<Utc>>,
    /// What its credential may do.
    pub scopes: Vec<String>,
    /// The controls, evidence requests and custom rules it is granted, with their titles then.
    pub grants: Vec<AccessReviewServiceGrant>,
}

/// One object grant of a frozen service account.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessReviewServiceGrant {
    /// `control`, `request` or `rule`.
    pub kind: String,
    pub id: String,
    pub title: String,
}

impl NamesPeople for AccessReviewAccount {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let service = self
            .service_account
            .iter_mut()
            .flat_map(|account| [&mut account.created_by, &mut account.responsible]);
        self.decided_by
            .iter_mut()
            .chain(self.removal_recorded_by.iter_mut())
            .chain(self.change_recorded_by.iter_mut())
            .chain(service)
            .chain(
                self.earlier_decisions
                    .iter_mut()
                    .map(|earlier| &mut earlier.decided_by),
            )
            .collect()
    }
}

/// A program manager who lost that role, or left the workspace, while a review was open.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessReviewFormerManager {
    #[sqlx(json)]
    pub person: PersonRef,
    pub ended_at: DateTime<Utc>,
}

impl NamesPeople for AccessReviewFormerManager {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.person]
    }
}

/// A page of access reviews, newest first.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessReviewPage {
    pub access: Member,
    pub reviews: Vec<AccessReview>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

/// One access review with its frozen list and what the viewer may do with it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessReviewDetail {
    pub access: Member,
    pub review: AccessReview,
    /// Every account for program management, otherwise the accounts the viewer reviews.
    pub accounts: Vec<AccessReviewAccount>,
    /// When the newest decision on one of these accounts was recorded.
    #[schema(required = true)]
    pub latest_decision_at: Option<DateTime<Utc>>,
    /// Whether `accounts` is the review's whole list, which exporting it needs.
    pub all_accounts: bool,
    /// Whether the viewer may decide accounts (other than their own) and record removals.
    pub can_decide: bool,
    /// Whether the viewer may sign the review off once it is ready: a program manager who is not
    /// a reviewer of it and decided none of its accounts, or while there is nobody like that,
    /// another program manager than the review's reviewer.
    pub can_sign_off: bool,
    /// Whether the viewer may sign off although they took part, because no program manager is
    /// left who did not. The signed-off review then says so.
    pub signs_as_participant: bool,
    /// Whether the open review has nobody in the workspace who may sign it off.
    pub lacks_signer: bool,
    /// Whether it lacks a signer only until somebody else decides the accounts with `decideAgain`
    /// again.
    pub needs_other_decision: bool,
    /// Whether everybody who may sign the open review off took part in it, so that the signed-off
    /// review will say so. The same for every viewer.
    pub participant_signs: bool,
    /// The members who may sign the open review off. Empty for a viewer who reads only a part of the review.
    pub next_signers: Vec<PersonRef>,
    /// Whether the list of the HR system or identity provider that people come from is missing,
    /// incomplete or too old, so that some who left or are leaving may carry no mark. False for a
    /// viewer who may not read the people records.
    pub leavers_unread: bool,
    /// When somebody who took part signs or signed: the program managers who could have signed
    /// instead, but lost that role or left the workspace after the review started. Empty for a viewer
    /// who reads only a part of the review.
    pub former_managers: Vec<AccessReviewFormerManager>,
    /// For program management, where a signed-off review was added as evidence; null while it was not.
    #[schema(required = true)]
    pub evidence: Option<evidence::AccessReviewEvidence>,
    /// For program management, once the review is signed off: the control to offer first.
    #[schema(required = true)]
    pub suggested_control: Option<evidence::AccessReviewControl>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessReviewQuery {
    before: Option<String>,
    status: Option<AccessReviewStatus>,
}

/// One account of a pasted list.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PastedAccount {
    pub account: String,
    #[serde(default)]
    #[schema(required = false)]
    pub display_name: Option<String>,
    #[serde(default)]
    #[schema(required = false)]
    pub role: Option<String>,
}

/// Starts a review: freezes the list of accounts now.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartAccessReview {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    pub system_name: String,
    pub source: AccessReviewSource,
    /// Which export the pasted list came from; required for a pasted list, absent otherwise.
    #[serde(default)]
    #[schema(required = false)]
    pub source_note: Option<String>,
    /// The pasted list; required for a pasted list, absent otherwise.
    #[serde(default)]
    #[schema(required = false)]
    pub accounts: Option<Vec<PastedAccount>>,
    pub providers: Option<Vec<String>>,
    /// The text of an uploaded CSV; required for one, absent otherwise. Its first row names the
    /// columns: the account (`account`, `email` or another usual name for it), and optionally the
    /// name and the role. Other columns are left out.
    pub csv: Option<String>,
    pub reviewer_member_id: String,
    /// The connected systems another member reviews, by provider. The rest are the reviewer's.
    #[serde(default)]
    #[schema(required = false)]
    pub system_reviewers: BTreeMap<String, String>,
    /// Starts the same review again at this interval; only for connected systems and workspace
    /// members, whose accounts the server reads itself.
    #[serde(default)]
    #[schema(required = false)]
    pub repeat: Option<EvidenceInterval>,
    pub due_on: NaiveDate,
}

/// Changes and revocations require a reason.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordAccessDecision {
    pub workspace_id: String,
    pub member_id: String,
    pub account_id: String,
    pub decision: AccessDecision,
    #[serde(default)]
    #[schema(required = false)]
    pub reason: Option<String>,
    /// The account's `decidedAt` as the member read it, null when nobody had decided it. If someone decided it since,
    /// nothing is saved and the answer is `revision_changed`.
    #[serde(default, deserialize_with = "stated")]
    #[schema(value_type = Option<DateTime<Utc>>, required = false)]
    pub expected_decided_at: Option<Option<DateTime<Utc>>>,
    /// The account's `departure` as the member read it, null when it had none. The decision keeps it. If the account
    /// has another one now, nothing is saved and the answer is `revision_changed`.
    #[serde(default)]
    #[schema(required = false)]
    pub expected_departure: Option<AccessReviewDeparture>,
}

/// Records the removal of one revoked account.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordAccessRemoval {
    pub workspace_id: String,
    pub member_id: String,
    pub account_id: String,
    /// The day the access was removed in the system (UTC), between the review's start and today.
    pub removed_on: NaiveDate,
    /// The ticket or change that removed it.
    pub reference: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordAccessChange {
    pub workspace_id: String,
    pub member_id: String,
    pub account_id: String,
    pub changed_on: NaiveDate,
    pub reference: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportAccessReview {
    pub workspace_id: String,
    pub member_id: String,
}

/// Signs a review off.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignOffAccessReview {
    /// The signer's explicit second decision for each unlinked account kept.
    #[serde(default)]
    #[schema(required = false)]
    pub confirmed_keep_ids: Vec<String>,
    /// The review's `latestDecisionAt` as the signer read it; a sign-off after a later decision is refused.
    #[schema(required = true, value_type = DateTime<Utc>)]
    #[serde(default)]
    pub expected_latest_decision_at: Option<DateTime<Utc>>,
    pub workspace_id: String,
    pub member_id: String,
}

/// SQL: whether the member reviews `review`, whole or one of its systems. A null member reads every
/// review.
macro_rules! reviewed_by {
    ($member:literal) => {
        concat!(
            "(",
            $member,
            "::text IS NULL OR review.reviewer_member_id = ",
            $member,
            " OR EXISTS (SELECT 1 FROM access_review_accounts mine
                         WHERE (mine.workspace_id, mine.review_id) = (review.workspace_id, review.id)
                           AND mine.reviewer_member_id = ",
            $member,
            "))"
        )
    };
}

const REVIEW_SELECT: &str = concat!(
    "SELECT review.id::text AS id,
            review.system_name,
            review.source,
            review.source_note,
            review.as_of,
            review.due_on, ",
    person_sql!("review.workspace_id", "review.reviewer_member_id"),
    " AS reviewer, ",
    person_sql!("review.workspace_id", "review.started_by_member_id"),
    " AS started_by,
            CASE WHEN review.signed_off_at IS NULL THEN 'in_review' ELSE 'completed' END AS status, ",
    person_sql!("review.workspace_id", "review.signed_off_by_member_id"),
    " AS signed_off_by,
            review.signed_off_at,
            review.signer_took_part,
            counts.accounts AS account_count,
            counts.decided AS decided_count,
            counts.revoked AS revoked_count,
            counts.open_removals AS open_removal_count,
            counts.open_changes AS open_change_count,
            (review.signed_off_at IS NULL
             AND review.due_on < (statement_timestamp() AT TIME ZONE 'UTC')::date) AS overdue,
            COALESCE((SELECT jsonb_agg(jsonb_build_object('provider', assigned.provider, 'reviewer', ",
    person_sql!("review.workspace_id", "assigned.reviewer_member_id"),
    ") ORDER BY assigned.provider)
                      FROM (SELECT DISTINCT account.provider, account.reviewer_member_id
                            FROM access_review_accounts account
                            WHERE (account.workspace_id, account.review_id) = (review.workspace_id, review.id)
                              AND account.reviewer_member_id IS NOT NULL) assigned),
                     '[]'::jsonb) AS system_reviewers,
            (SELECT jsonb_build_object('interval', schedule.repeat_interval, 'nextOn', schedule.next_on)
             FROM access_review_schedules schedule
             WHERE (schedule.workspace_id, schedule.id) = (review.workspace_id, review.schedule_id)
               AND schedule.ended_at IS NULL) AS repeat
     FROM access_reviews review
     CROSS JOIN LATERAL (
         SELECT count(*) AS accounts,
                count(*) FILTER (WHERE account.decision IS NOT NULL) AS decided,
                count(*) FILTER (WHERE account.decision = 'revoke') AS revoked,
                count(*) FILTER (WHERE account.decision = 'revoke'
                                   AND account.removed_on IS NULL) AS open_removals,
                count(*) FILTER (WHERE account.decision = 'change'
                                   AND account.changed_on IS NULL) AS open_changes
         FROM access_review_accounts account
         WHERE (account.workspace_id, account.review_id) = (review.workspace_id, review.id)
           AND ($2::text IS NULL
                OR COALESCE(account.reviewer_member_id, review.reviewer_member_id) = $2)
     ) counts
     WHERE review.workspace_id = $1
       AND ",
    reviewed_by!("$2")
);

const ACCOUNT_SELECT: &str = concat!(
    "SELECT account.id::text AS id,
            account.account,
            account.display_name,
            account.role, account.provider, account.fetched_at, account.email,
            account.groups, account.mfa, account.last_activity,
            account.member_id IS NOT NULL AS is_member,
            CASE WHEN account.decision IS NULL THEN 'to_decide'
                 WHEN account.decision = 'keep' THEN 'kept'
                 WHEN account.decision = 'change' THEN 'changed'
                 WHEN account.removed_on IS NULL THEN 'removal_open'
                 ELSE 'removed' END AS state,
            account.decision,
            account.reason, ",
    person_sql!("account.workspace_id", "account.decided_by_member_id"),
    " AS decided_by,
            account.decided_at,
            COALESCE((SELECT jsonb_agg(jsonb_build_object(
                'decision', earlier.decision,
                'reason', earlier.reason,
                'decidedBy', ",
    person_sql!("account.workspace_id", "earlier.decided_by_member_id"),
    ",
                'decidedAt', earlier.decided_at,
                'departure', earlier.departure) ORDER BY earlier.decided_at)
             FROM jsonb_to_recordset(account.earlier_decisions) AS earlier(
                 decision text, reason text, decided_by_member_id text, decided_at timestamptz,
                 departure jsonb
             )), '[]') AS earlier_decisions,
            account.removed_on,
            account.removal_reference, ",
    person_sql!(
        "account.workspace_id",
        "account.removal_recorded_by_member_id"
    ),
    " AS removal_recorded_by,
            account.removal_recorded_at,
            account.changed_on, account.change_reference, account.change_recorded_at, ",
    person_sql!(
        "account.workspace_id",
        "account.change_recorded_by_member_id"
    ),
    " AS change_recorded_by,
            (account.member_id IS NOT DISTINCT FROM $3 OR $3 = ANY(account.linked_members)) AS own,
            CASE WHEN account.service_account_id IS NOT NULL THEN jsonb_build_object(
                'id', account.service_account_id::text,
                'createdBy', ",
    person_sql!(
        "account.workspace_id",
        "account.service_created_by_member_id"
    ),
    ",
                'responsible', ",
    person_sql!(
        "account.workspace_id",
        "account.service_responsible_member_id"
    ),
    ",
                'responsibleActive', account.service_responsible_active,
                'createdAt', account.service_created_at,
                'lastRotatedAt', account.service_rotated_at,
                'scopes', to_jsonb(account.service_scopes),
                'grants', account.service_grants) END AS service_account
     FROM access_review_accounts account
     JOIN access_reviews review
       ON (review.workspace_id, review.id) = (account.workspace_id, account.review_id)
     WHERE account.workspace_id = $1 AND account.review_id = $2
       AND ($4::text IS NULL
            OR COALESCE(account.reviewer_member_id, review.reviewer_member_id) = $4)
     ORDER BY account.id"
);

/// Reads every review of the workspace.
fn manages_program(member: &Member) -> bool {
    member.reads_access_reviews()
}

/// The member's own ID when they read only the reviews and accounts assigned to them.
fn reviewer_scope(member: &Member) -> Option<&str> {
    (!manages_program(member)).then_some(member.member_id.as_str())
}

fn bound_to_session(workspace_id: &str, member_id: &str, member: &Member) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(errors::not_found());
    }
    if member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

/// How a member's role reads in the frozen list and in the Activity export.
pub fn role_label(role: Role, presets: &[Preset]) -> String {
    match role {
        Role::Operator => presets
            .iter()
            .map(|preset| match preset {
                Preset::Administrator => "Administrator",
                Preset::ComplianceManager => "Compliance manager",
                Preset::ControlOwner => "Control owner",
                Preset::Contributor => "Contributor",
                Preset::Approver => "Approver",
            })
            .collect::<Vec<_>>()
            .join(", "),
        Role::Reviewer => "Reviewer".to_owned(),
        Role::Tester => "Tester".to_owned(),
        Role::Participant => "Participant".to_owned(),
    }
}

struct ValidStart {
    providers: Vec<String>,
    request_id: String,
    system_name: String,
    source: AccessReviewSource,
    source_note: Option<String>,
    accounts: Vec<(String, Option<String>, Option<String>)>,
    reviewer_member_id: String,
    /// Without the systems that name the review's own reviewer.
    system_reviewers: BTreeMap<String, String>,
    repeat: Option<EvidenceInterval>,
    due_on: NaiveDate,
}

fn optional_line(value: Option<&str>, maximum: usize) -> Result<Option<String>, AppError> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(text) => validation::single_line_text(text, maximum)
            .map(Some)
            .ok_or_else(errors::invalid),
    }
}

impl ValidStart {
    /// Every member who reviews a part of it, once.
    fn reviewers(&self) -> Vec<String> {
        std::iter::once(&self.reviewer_member_id)
            .chain(self.system_reviewers.values())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .cloned()
            .collect()
    }
}

impl StartAccessReview {
    fn validate(self, member: &Member) -> Result<ValidStart, AppError> {
        bound_to_session(&self.workspace_id, &self.member_id, member)?;
        if !valid_id(&self.request_id) || !valid_id(&self.reviewer_member_id) {
            return Err(errors::invalid());
        }
        if self.repeat.is_some()
            && !matches!(
                self.source,
                AccessReviewSource::Connected | AccessReviewSource::WorkspaceMembers
            )
        {
            return Err(errors::invalid());
        }
        let mut system_reviewers = self.system_reviewers;
        let system_name = validation::single_line_text(&self.system_name, TITLE_MAX)
            .ok_or_else(errors::invalid)?;
        let mut providers = self.providers.unwrap_or_default();
        if (self.source == AccessReviewSource::Connected) == providers.is_empty()
            || (self.source == AccessReviewSource::Csv) != self.csv.is_some()
        {
            return Err(errors::invalid());
        }
        if system_reviewers
            .iter()
            .any(|(provider, reviewer)| !providers.contains(provider) || !valid_id(reviewer))
        {
            return Err(errors::invalid());
        }
        system_reviewers.retain(|_, reviewer| *reviewer != self.reviewer_member_id);
        let (source_note, accounts) = match self.source {
            AccessReviewSource::Connected => {
                providers.sort();
                if self.source_note.is_some()
                    || self.accounts.is_some()
                    || providers.len() > accounts::READERS.len()
                    || providers.windows(2).any(|w| w[0] == w[1])
                    || providers.iter().any(|p| accounts::provider(p).is_none())
                {
                    return Err(errors::invalid());
                }
                (Some(providers.join(", ")), Vec::new())
            }
            AccessReviewSource::WorkspaceMembers => {
                if self.source_note.is_some() || self.accounts.is_some() {
                    return Err(errors::invalid());
                }
                (None, Vec::new())
            }
            AccessReviewSource::PastedList | AccessReviewSource::Csv => {
                let note = optional_line(self.source_note.as_deref(), TEXT_MAX)?
                    .ok_or_else(errors::invalid)?;
                let pasted = if let Some(csv) = self.csv {
                    if self.accounts.is_some() {
                        return Err(errors::invalid());
                    }
                    list_file::read(&csv)?
                } else {
                    self.accounts.unwrap_or_default()
                };
                if pasted.is_empty() {
                    return Err(errors::invalid());
                }
                let mut seen = BTreeSet::new();
                let mut accounts = Vec::with_capacity(pasted.len());
                for row in pasted {
                    let account = validation::single_line_text(&row.account, TEXT_MAX)
                        .ok_or_else(errors::invalid)?;
                    if !seen.insert(account.to_lowercase()) {
                        return Err(errors::invalid());
                    }
                    // A member's contact email may stand in for their name, so a name fits one.
                    accounts.push((
                        account,
                        optional_line(row.display_name.as_deref(), EMAIL_MAX)?,
                        optional_line(row.role.as_deref(), TITLE_MAX)?,
                    ));
                }
                (Some(note), accounts)
            }
        };
        Ok(ValidStart {
            providers,
            request_id: self.request_id,
            system_name,
            source: self.source,
            source_note,
            accounts,
            reviewer_member_id: self.reviewer_member_id,
            system_reviewers,
            repeat: self.repeat,
            due_on: self.due_on,
        })
    }
}

/// The review and its accounts as `member` reads them, or the not-found answer when the review is
/// missing, in another workspace, or not theirs to read.
async fn read_detail(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<AccessReviewDetail, AppError> {
    let mut review = sqlx::query_as::<_, AccessReview>(sqlx::AssertSqlSafe(format!(
        "{REVIEW_SELECT} AND review.id = $3"
    )))
    .bind(&member.workspace_id)
    .bind(reviewer_scope(member))
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    let mut accounts = sqlx::query_as::<_, AccessReviewAccount>(ACCOUNT_SELECT)
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&member.member_id)
        .bind(reviewer_scope(member))
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    let all_accounts = manages_program(member)
        || sqlx::query_scalar(
            "SELECT count(*) = $3 FROM access_review_accounts WHERE workspace_id = $1 AND review_id = $2",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(accounts.len() as i64)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    let open = review.signed_off_at.is_none();
    let signing = if open {
        work::read_signing(
            &mut *connection,
            &member.workspace_id,
            id,
            &member.member_id,
        )
        .await
        .map_err(errors::database_unavailable)?
    } else {
        work::Signing {
            allowed: false,
            independent: false,
        }
    };
    let signers = if open {
        work::read_signers_left(&mut *connection, &member.workspace_id, id)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        work::SignersLeft::default()
    };
    let decide_again = if signers.nobody {
        work::read_decide_again(&mut *connection, &member.workspace_id, id)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        Vec::new()
    };
    for account in &mut accounts {
        account.decide_again = decide_again
            .iter()
            .any(|again| again.to_string() == account.id);
    }
    let departures = if open {
        departures::read(&mut *connection, member, id).await
    } else {
        departures::read_stored(&mut *connection, member, id).await
    }
    .map_err(errors::database_unavailable)?;
    for account in &mut accounts {
        account.departure = departures.of(&account.id);
        for earlier in &mut account.earlier_decisions {
            earlier.departure = earlier
                .departure
                .take()
                .filter(|_| !account.own)
                .and_then(|departure| departure.seen_by(member));
        }
    }
    let mut next_signers = if open && all_accounts {
        work::read_signers(&mut *connection, &member.workspace_id, id)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        Vec::new()
    };
    let mut former_managers =
        if all_accounts && (signers.participants_only || review.signer_took_part) {
            work::read_former_managers(&mut *connection, &member.workspace_id, id)
                .await
                .map_err(errors::database_unavailable)?
        } else {
            Vec::new()
        };
    let (added, suggested_control) = if open || !manages_program(member) {
        (None, None)
    } else {
        (
            evidence::read(&mut *connection, &member.workspace_id, id).await?,
            evidence::suggested(&mut *connection, &member.workspace_id, id).await?,
        )
    };
    people::as_seen_by(member.role, [&mut review]);
    people::as_seen_by(member.role, &mut accounts);
    people::as_seen_by(member.role, &mut former_managers);
    people::as_seen_by(member.role, &mut next_signers);
    let is_reviewer = review.reviewer.id == member.member_id
        || review
            .system_reviewers
            .iter()
            .any(|system| system.reviewer.id == member.member_id);
    Ok(AccessReviewDetail {
        can_decide: open && (manages_program(member) || is_reviewer),
        can_sign_off: signing.allowed,
        signs_as_participant: signing.allowed && !signing.independent,
        lacks_signer: signers.nobody,
        needs_other_decision: !decide_again.is_empty(),
        participant_signs: signers.participants_only,
        next_signers,
        leavers_unread: departures.unread,
        former_managers,
        evidence: added,
        suggested_control,
        access: member.clone(),
        review,
        latest_decision_at: accounts
            .iter()
            .filter_map(|account| account.decided_at)
            .max(),
        accounts,
        all_accounts,
    })
}

/// Holds the review row until the transaction ends, so decisions, removals and the sign-off run one
/// after another. Answers not found outside the member's scope and refuses a signed-off review.
/// Returns whether the member is one of its reviewers.
async fn lock_open_review(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<bool, AppError> {
    let (is_reviewer, signed_off) = sqlx::query_as::<_, (bool, bool)>(concat!(
        "SELECT ",
        reviewed_by!("$4"),
        ", review.signed_off_at IS NOT NULL
         FROM access_reviews review
         WHERE review.workspace_id = $1 AND review.id = $2 AND ",
        reviewed_by!("$3"),
        " FOR UPDATE OF review"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(reviewer_scope(member))
    .bind(&member.member_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    if signed_off {
        return Err(errors::conflict(ErrorCode::AccessReviewCompleted));
    }
    Ok(is_reviewer)
}

#[derive(FromRow)]
struct LockedAccount {
    own: bool,
    /// Whether it matches no member.
    unmatched: bool,
    changed_on: Option<NaiveDate>,
    change_reference: Option<String>,
    decision: Option<AccessDecision>,
    decided_by_member_id: Option<String>,
    decided_at: Option<DateTime<Utc>>,
    reason: Option<String>,
    removed_on: Option<NaiveDate>,
    removal_reference: Option<String>,
}

async fn lock_account(
    connection: &mut PgConnection,
    member: &Member,
    review: i64,
    account: i64,
) -> Result<LockedAccount, AppError> {
    sqlx::query_as::<_, LockedAccount>(
        "SELECT (account.member_id IS NOT DISTINCT FROM $4 OR $4 = ANY(account.linked_members)) AS own,
                (account.member_id IS NULL AND account.linked_members = '{}') AS unmatched,
                account.decision, account.decided_by_member_id, account.decided_at, account.reason,
                account.removed_on,
                account.removal_reference, account.changed_on, account.change_reference
         FROM access_review_accounts account
         JOIN access_reviews review
           ON (review.workspace_id, review.id) = (account.workspace_id, account.review_id)
         WHERE account.workspace_id = $1 AND account.review_id = $2 AND account.id = $3
           AND ($5::text IS NULL
                OR COALESCE(account.reviewer_member_id, review.reviewer_member_id) = $5)
         FOR UPDATE OF account",
    )
    .bind(&member.workspace_id)
    .bind(review)
    .bind(account)
    .bind(&member.member_id)
    .bind(reviewer_scope(member))
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)
}

#[utoipa::path(
    get,
    path = "/api/access-reviews",
    operation_id = "listAccessReviews",
    params(
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page"),
        ("status" = Option<AccessReviewStatus>, Query, description = "Only reviews in this status")
    ),
    responses(
        (status = 200, description = "Up to 30 access reviews, newest first: every review for program management, otherwise the reviews assigned to the viewer", body = AccessReviewPage),
        (status = 400, description = "Invalid page cursor or status", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Internal member required", body = ApiError),
        (status = 500, description = "Access reviews could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<AccessReviewQuery>, QueryRejection>,
) -> Result<Json<AccessReviewPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let before = query
        .before
        .as_deref()
        .map(validation::positive_id)
        .transpose()?;
    let mut reviews = sqlx::query_as::<_, AccessReview>(sqlx::AssertSqlSafe(format!(
        "{REVIEW_SELECT}
           AND ($3::bigint IS NULL OR review.id < $3)
           AND ($4::text IS NULL OR (review.signed_off_at IS NULL) = ($4 = 'in_review'))
         ORDER BY review.id DESC
         LIMIT $5"
    )))
    .bind(&member.workspace_id)
    .bind(reviewer_scope(&member))
    .bind(before)
    .bind(query.status)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if reviews.len() > PAGE_SIZE {
        reviews.truncate(PAGE_SIZE);
        reviews.last().map(|review| review.id.clone())
    } else {
        None
    };
    people::as_seen_by(member.role, &mut reviews);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(AccessReviewPage {
        access: member,
        reviews,
        next_before,
    }))
}

#[utoipa::path(
    get,
    path = "/api/access-reviews/{id}",
    operation_id = "readAccessReview",
    params(("id" = String, Path, description = "Access review ID")),
    responses(
        (status = 200, description = "The review with its frozen list of accounts", body = AccessReviewDetail),
        (status = 400, description = "Invalid access review ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Internal member required", body = ApiError),
        (status = 404, description = "Access review unavailable in this scope", body = ApiError),
        (status = 500, description = "Access review could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<AccessReviewDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let detail = read_detail(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

/// Only the systems available to this workspace, without connector settings or credentials.
#[derive(Serialize, ToSchema)]
pub struct AccessReviewSystems {
    pub access: Member,
    pub providers: Vec<String>,
    pub systems: Vec<accounts::AccountSource>,
}

#[utoipa::path(
    get,
    path = "/api/access-reviews/sources",
    operation_id = "accessReviewSystems",
    responses(
        (status = 200, description = "Available account sources", body = AccessReviewSystems),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "Sources could not be read", body = ApiError)
    )
)]
pub async fn sources(
    connections: live::Connections,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AccessReviewSystems>, AppError> {
    let (mut tx, access) = access::guard(&state, &headers).await?;
    let mut systems = Vec::new();
    for &provider in accounts::READERS {
        systems.extend(
            connections
                .listed(&mut tx, &state, &access.workspace_id, provider)
                .await
                .map_err(errors::database_unavailable)?,
        );
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    let providers = systems
        .iter()
        .map(|s| s.provider.as_str().to_owned())
        .collect();
    Ok(Json(AccessReviewSystems {
        access,
        providers,
        systems,
    }))
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessReviewCollectionFailure {
    pub error: String,
    pub failed_sources: Vec<String>,
}

async fn require_collection(db: &mut PgConnection) -> Result<(), AppError> {
    use open_compliance_core::installation_identity;
    if installation_identity::is_paused_held(db)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(installation_identity::collection_paused_failure());
    }
    Ok(())
}

async fn replay_start(
    db: &mut PgConnection,
    member: &Member,
    valid: &ValidStart,
) -> Result<Option<AccessReviewDetail>, AppError> {
    // Serialize only the database phase. The first lock is released before any provider read.
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
            jsonb_build_array('access-review-start'::text,$1::text,$2::text,$3::text)::text,0))",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&valid.request_id)
    .execute(&mut *db)
    .await
    .map_err(errors::database_unavailable)?;
    let earlier = sqlx::query_as::<
        _,
        (
            i64,
            String,
            AccessReviewSource,
            Option<String>,
            NaiveDate,
            String,
            sqlx::types::Json<BTreeMap<String, String>>,
            Option<String>,
        ),
    >(
        "SELECT review.id, review.system_name, review.source, review.source_note, review.due_on,
                review.reviewer_member_id,
                COALESCE((SELECT jsonb_object_agg(account.provider, account.reviewer_member_id)
                          FROM access_review_accounts account
                          WHERE (account.workspace_id, account.review_id) = (review.workspace_id, review.id)
                            AND account.reviewer_member_id IS NOT NULL), '{}'::jsonb),
                schedule.repeat_interval
         FROM access_reviews review
         LEFT JOIN access_review_schedules schedule
           ON (schedule.workspace_id, schedule.id) = (review.workspace_id, review.schedule_id)
         WHERE review.workspace_id = $1 AND review.started_by_member_id = $2 AND review.request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&valid.request_id)
    .fetch_optional(&mut *db)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((id, system_name, source, source_note, due_on, reviewer, systems, repeat)) = earlier
    {
        if (
            system_name,
            source,
            source_note,
            due_on,
            reviewer,
            systems.0,
            repeat.as_deref(),
        ) != (
            valid.system_name.clone(),
            valid.source,
            valid.source_note.clone(),
            valid.due_on,
            valid.reviewer_member_id.clone(),
            valid.system_reviewers.clone(),
            valid.repeat.map(EvidenceInterval::as_str),
        ) {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        // A workspace members review froze whoever was a member then; a pasted list is the body's.
        if matches!(
            source,
            AccessReviewSource::PastedList | AccessReviewSource::Csv
        ) {
            let frozen = sqlx::query_as::<_, (String, Option<String>, Option<String>)>(
                "SELECT account, display_name, role
                 FROM access_review_accounts
                 WHERE workspace_id = $1 AND review_id = $2
                 ORDER BY id",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .fetch_all(&mut *db)
            .await
            .map_err(errors::database_unavailable)?;
            if frozen != valid.accounts {
                return Err(errors::conflict(ErrorCode::RequestIdReused));
            }
        }
        return read_detail(db, member, id).await.map(Some);
    }
    Ok(None)
}

#[utoipa::path(
    post,
    path = "/api/access-reviews",
    operation_id = "startAccessReview",
    request_body = StartAccessReview,
    responses(
        (status = 200, description = "The review this requestId already started", body = AccessReviewDetail),
        (status = 424, description = "No review started. failedSources lists the systems to retry or omit, or, with the error access_review_no_accounts, the systems in which nobody holds a role.", body = AccessReviewCollectionFailure),
        (status = 201, description = "Review started with its list of accounts frozen now", body = AccessReviewDetail),
        (status = 400, description = "Invalid review, a pasted list with no accounts or a repeated account, a repeat of a list that cannot be read again, a CSV that cannot be read (invalid_csv, with what is wrong and in which row), or a reviewer who is not an internal member (access_review_reviewer_not_eligible)", body = list_file::AccessReviewStartRefused),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "requestId was already used for a different review or live collection is paused (collection_paused)", body = ApiError),
        (status = 500, description = "Access review could not be stored", body = ApiError)
    )
)]
pub async fn start(
    connections: live::Connections,
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<StartAccessReview>, JsonRejection>,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let valid = input.validate(&member)?;

    if let Some(detail) = replay_start(&mut tx, &member, &valid).await? {
        return Ok(Json(detail).into_response());
    }

    let mut snapshots = Vec::new();
    if !valid.providers.is_empty() {
        require_collection(&mut tx).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        let (reads, mut failed) = connections
            .fetch(&state, &member.workspace_id, &valid.providers)
            .await?;
        tx = state
            .pool
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        access::require_same_member(&mut tx, &state, &headers, &member).await?;
        require_collection(&mut tx).await?;
        if let Some(detail) = replay_start(&mut tx, &member, &valid).await? {
            return Ok(Json(detail).into_response());
        }
        for read in &reads {
            read.check(&mut tx, &member.workspace_id, &mut failed)
                .await?;
        }
        if !failed.is_empty() {
            return Ok((
                StatusCode::FAILED_DEPENDENCY,
                Json(AccessReviewCollectionFailure {
                    error: "access_review_collection_failed".into(),
                    failed_sources: failed,
                }),
            )
                .into_response());
        }
        if live::nobody_listed(&reads) {
            return Ok((
                StatusCode::FAILED_DEPENDENCY,
                Json(AccessReviewCollectionFailure {
                    error: "access_review_no_accounts".into(),
                    failed_sources: valid.providers,
                }),
            )
                .into_response());
        }
        snapshots = reads;
    }

    require_eligible_reviewers(&mut tx, &member.workspace_id, &valid).await?;
    let schedule = match valid.repeat {
        Some(interval) => Some(
            schedule::create(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                &valid,
                interval,
            )
            .await?,
        ),
        None => None,
    };
    let id = open_review(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        valid,
        snapshots,
        schedule,
        work::Started::ByMember,
    )
    .await?;
    let actor = member.member_id.as_str();
    record_activity(
        &mut tx,
        &member.workspace_id,
        actor,
        "access_review_started",
        id,
    )
    .await?;
    if schedule.is_some() {
        let kind = "access_review_repeat_started";
        record_activity(&mut tx, &member.workspace_id, actor, kind, id).await?;
    }

    let detail = read_detail(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, Json(detail)).into_response())
}

/// Records what happened to a review, naming it by its number only: the system it covers and the
/// accounts in it stay on the review, where access to it is checked.
async fn record_activity(
    connection: &mut PgConnection,
    workspace: &str,
    actor: &str,
    kind: &'static str,
    id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, access_review_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(workspace)
    .bind(actor)
    .bind(kind)
    .bind(id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Every reviewer the review names is an internal member of the workspace.
async fn require_eligible_reviewers(
    connection: &mut PgConnection,
    workspace: &str,
    valid: &ValidStart,
) -> Result<(), AppError> {
    let reviewers = valid.reviewers();
    let eligible: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) = cardinality($2::text[]) FROM workspace_members member
         WHERE member.workspace_id = $1 AND member.member_id = ANY($2) AND {}",
        ANY_INTERNAL_MEMBER.member_sql("member")
    )))
    .bind(workspace)
    .bind(&reviewers)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if eligible {
        Ok(())
    } else {
        Err(errors::invalid_code(
            ErrorCode::AccessReviewReviewerNotEligible,
        ))
    }
}

/// Stores a review with its accounts frozen now and tells its reviewers.
async fn open_review(
    tx: &mut PgConnection,
    workspace: &str,
    started_by: &str,
    valid: ValidStart,
    snapshots: Vec<live::Snapshot>,
    schedule: Option<i64>,
    started: work::Started,
) -> Result<i64, AppError> {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO access_reviews (
             workspace_id, request_id, system_name, source, source_note, due_on,
             reviewer_member_id, started_by_member_id, schedule_id
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id",
    )
    .bind(workspace)
    .bind(&valid.request_id)
    .bind(&valid.system_name)
    .bind(valid.source)
    .bind(&valid.source_note)
    .bind(valid.due_on)
    .bind(&valid.reviewer_member_id)
    .bind(started_by)
    .bind(schedule)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    let reviewers = valid.reviewers();
    match valid.source {
        AccessReviewSource::WorkspaceMembers => {
            freeze_workspace_members(&mut *tx, workspace, id).await?
        }
        AccessReviewSource::Connected => {
            for snapshot in snapshots {
                snapshot
                    .freeze(&mut *tx, workspace, id, &valid.system_reviewers)
                    .await?;
            }
        }
        AccessReviewSource::PastedList | AccessReviewSource::Csv => {
            freeze_pasted_list(&mut *tx, workspace, id, valid.accounts).await?
        }
    }

    work::announce(
        &mut *tx,
        workspace,
        id,
        &valid.system_name,
        reviewers,
        started_by,
        started,
    )
    .await
    .map_err(errors::database_unavailable)?;
    Ok(id)
}

/// Freezes every member of the workspace as the review's accounts, with the name and role each
/// has now.
async fn freeze_workspace_members(
    connection: &mut PgConnection,
    workspace: &str,
    review: i64,
) -> Result<(), AppError> {
    let members =
        sqlx::query_as::<_, (String, Option<String>, Role, Vec<Preset>, Option<String>)>(concat!(
            "SELECT member.member_id, ",
            people::profile_display_name_sql!("profile"),
            ", member.role, member.presets, member.custom_role_name
         FROM effective_workspace_members member
         LEFT JOIN workspace_member_profiles profile
           ON (profile.workspace_id, profile.member_id) = (member.workspace_id, member.member_id)
         WHERE member.workspace_id = $1
         ORDER BY member.member_id"
        ))
        .bind(workspace)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    let mut ids = Vec::with_capacity(members.len());
    let mut names = Vec::with_capacity(members.len());
    let mut roles = Vec::with_capacity(members.len());
    for (member_id, name, role, presets, custom) in members {
        ids.push(member_id);
        names.push(name.filter(|name| !name.trim().is_empty()));
        let mut label = role_label(role, &presets);
        if let Some(name) = custom {
            label.push_str(", custom: ");
            label.push_str(&name);
        }
        roles.push(Some(label).filter(|label| !label.is_empty()));
    }
    sqlx::query(
        "INSERT INTO access_review_accounts
             (workspace_id, review_id, account, display_name, role, member_id)
         SELECT $1, $2, pasted.account, pasted.display_name, pasted.role, pasted.account
         FROM unnest($3::text[], $4::text[], $5::text[]) WITH ORDINALITY
              AS pasted(account, display_name, role, position)
         ORDER BY pasted.position",
    )
    .bind(workspace)
    .bind(review)
    .bind(&ids)
    .bind(&names)
    .bind(&roles)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    freeze_service_accounts(connection, workspace, review).await
}

/// Freezes every service account whose current credential still works, after the members: its
/// name, who created it and who answers for it, whether that member still belongs to the
/// workspace, its scopes and object grants, when it was first issued and last rotated, and when
/// any of its credentials was last used. Its creator and its responsible member are linked to it,
/// so neither decides on it.
async fn freeze_service_accounts(
    connection: &mut PgConnection,
    workspace: &str,
    review: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_review_accounts
             (workspace_id, review_id, account, display_name, linked_members, last_activity,
              service_account_id, service_created_by_member_id, service_responsible_member_id,
              service_responsible_active, service_created_at, service_rotated_at, service_scopes,
              service_grants)
         SELECT service.workspace_id, $2, 'service:' || service.id, service.name,
                ARRAY(SELECT DISTINCT linked FROM unnest(ARRAY[service.created_by,
                                                               service.responsible]) AS linked
                      ORDER BY linked),
                (SELECT max(used.last_used_at) FROM api_tokens used
                 WHERE (used.workspace_id, used.service_account_id) = (service.workspace_id, service.id)),
                service.id, service.created_by, service.responsible,
                EXISTS (SELECT 1 FROM workspace_members belongs
                        WHERE (belongs.workspace_id, belongs.member_id)
                            = (service.workspace_id, service.responsible)),
                service.created_at,
                CASE WHEN credential.id <> service.id THEN credential.created_at END,
                credential.scopes,
                COALESCE((SELECT jsonb_agg(granted.item ORDER BY granted.item ->> 'kind', granted.item ->> 'id')
                          FROM (
                              SELECT jsonb_build_object('kind', 'control', 'id', control.id::text,
                                         'title', COALESCE((SELECT revision.definition ->> 'title'
                                                            FROM program_control_revisions revision
                                                            WHERE (revision.workspace_id, revision.control_id)
                                                                = (control.workspace_id, control.id)
                                                            ORDER BY revision.revision DESC LIMIT 1),
                                                           control.title)) AS item
                              FROM api_token_controls grant_row
                              JOIN program_controls control
                                ON (control.workspace_id, control.id) = (grant_row.workspace_id, grant_row.control_id)
                              WHERE (grant_row.workspace_id, grant_row.token_id) = (service.workspace_id, service.id)
                              UNION ALL
                              SELECT jsonb_build_object('kind', 'request', 'id', request.id::text,
                                                        'title', request.prompt)
                              FROM api_token_evidence_requests grant_row
                              JOIN control_evidence_requests request
                                ON (request.workspace_id, request.control_id, request.id)
                                 = (grant_row.workspace_id, grant_row.control_id, grant_row.evidence_request_id)
                              WHERE (grant_row.workspace_id, grant_row.token_id) = (service.workspace_id, service.id)
                              UNION ALL
                              SELECT jsonb_build_object('kind', 'rule', 'id', rule.id, 'title', rule.title)
                              FROM api_token_custom_rules grant_row
                              JOIN custom_rules rule
                                ON (rule.workspace_id, rule.id) = (grant_row.workspace_id, grant_row.rule_id)
                              WHERE (grant_row.workspace_id, grant_row.token_id) = (service.workspace_id, service.id)
                              UNION ALL
                              SELECT jsonb_build_object('kind', 'list', 'id', list.id::text, 'title', list.name)
                              FROM api_token_custom_lists grant_row
                              JOIN custom_lists list
                                ON (list.workspace_id, list.id) = (grant_row.workspace_id, grant_row.list_id)
                              WHERE (grant_row.workspace_id, grant_row.token_id) = (service.workspace_id, service.id)
                          ) granted), '[]'::jsonb)
         FROM (SELECT account.workspace_id, account.id, account.name, first.created_at,
                      first.created_by_member_id AS created_by,
                      COALESCE(account.responsible_member_id, first.created_by_member_id) AS responsible
               FROM service_accounts account
               JOIN api_tokens first ON (first.workspace_id, first.id) = (account.workspace_id, account.id)
               WHERE account.workspace_id = $1) service
         JOIN api_tokens credential
           ON (credential.workspace_id, credential.service_account_id) = (service.workspace_id, service.id)
          AND NOT credential.replaced
         WHERE credential.revoked_at IS NULL AND credential.expires_at > statement_timestamp()
         ORDER BY service.id",
    )
    .bind(workspace)
    .bind(review)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// Freezes a pasted list as the review's accounts. An account whose identifier is a member's
/// contact email belongs to that member, so the member cannot decide it.
async fn freeze_pasted_list(
    connection: &mut PgConnection,
    workspace: &str,
    review: i64,
    accounts: Vec<(String, Option<String>, Option<String>)>,
) -> Result<(), AppError> {
    let mut identifiers = Vec::with_capacity(accounts.len());
    let mut names = Vec::with_capacity(accounts.len());
    let mut roles = Vec::with_capacity(accounts.len());
    for (account, name, role) in accounts {
        identifiers.push(account);
        names.push(name);
        roles.push(role);
    }
    sqlx::query(
        "INSERT INTO access_review_accounts
             (workspace_id, review_id, account, display_name, role, member_id)
         SELECT $1, $2, pasted.account, pasted.display_name, pasted.role,
                (SELECT min(profile.member_id)
                 FROM workspace_member_profiles profile
                 JOIN workspace_members belongs
                   ON (belongs.workspace_id, belongs.member_id)
                      = (profile.workspace_id, profile.member_id)
                 WHERE profile.workspace_id = $1
                   AND lower(profile.contact_email) = lower(pasted.account))
         FROM unnest($3::text[], $4::text[], $5::text[]) WITH ORDINALITY
              AS pasted(account, display_name, role, position)
         ORDER BY pasted.position",
    )
    .bind(workspace)
    .bind(review)
    .bind(&identifiers)
    .bind(&names)
    .bind(&roles)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

#[utoipa::path(
    post,
    path = "/api/access-reviews/{id}/decisions",
    operation_id = "decideAccessReviewAccount",
    params(("id" = String, Path, description = "Access review ID")),
    request_body = RecordAccessDecision,
    responses(
        (status = 200, description = "Decision recorded; the review as it stands now", body = AccessReviewDetail),
        (status = 400, description = "Invalid decision, or a revoke without a reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "The viewer's own account (access_review_own_account), or the session does not match", body = ApiError),
        (status = 404, description = "Access review or account unavailable in this scope", body = ApiError),
        (status = 409, description = "The review is signed off (access_review_completed), the account's removal is already recorded (access_review_removal_recorded), or somebody decided the account since expectedDecidedAt or its departure is not expectedDeparture (revision_changed)", body = ApiError),
        (status = 500, description = "Decision could not be stored", body = ApiError)
    )
)]
pub async fn decide(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordAccessDecision>, JsonRejection>,
) -> Result<Json<AccessReviewDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let account_id = validation::positive_id(&input.account_id)?;
    let reason = validation::optional_text(input.reason.as_deref(), TEXT_MAX)?;
    if input.decision != AccessDecision::Keep && reason.is_none() {
        return Err(errors::invalid());
    }
    lock_open_review(&mut tx, &member, id).await?;
    let account = lock_account(&mut tx, &member, id, account_id).await?;
    if account.own {
        return Err(errors::forbidden(ErrorCode::AccessReviewOwnAccount));
    }
    if account.removed_on.is_some() || account.changed_on.is_some() {
        return Err(errors::conflict(ErrorCode::AccessReviewRemovalRecorded));
    }
    // A repeat of a save whose answer got lost finds its own decision, not a colleague's.
    let saved = account.decision == Some(input.decision)
        && account.reason == reason
        && account.decided_by_member_id.as_deref() == Some(member.member_id.as_str());
    if !saved
        && input
            .expected_decided_at
            .is_some_and(|read| read != account.decided_at)
    {
        return Err(errors::conflict(ErrorCode::RevisionChanged));
    }
    let departures = departures::read(&mut tx, &member, id)
        .await
        .map_err(errors::database_unavailable)?;
    let is_shown = departures.is_shown(&input.account_id, input.expected_departure.as_ref());
    if !saved && !is_shown {
        return Err(errors::conflict(ErrorCode::RevisionChanged));
    }
    let departure = departures.to_store(&input.account_id);
    sqlx::query(
        "UPDATE access_review_accounts
         SET decision = $4, reason = $5, decided_by_member_id = $6,
             decided_at = statement_timestamp(),
             departure_state = CASE WHEN $11 THEN $7 ELSE departure_state END,
             departure_last_day = CASE WHEN $11 THEN $8 ELSE departure_last_day END,
             departure_hr_only = CASE WHEN $11 THEN $9 ELSE departure_hr_only END,
             departure_hr_active = CASE WHEN $11 THEN $10 ELSE departure_hr_active END
         WHERE workspace_id = $1 AND review_id = $2 AND id = $3",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(account_id)
    .bind(input.decision)
    .bind(&reason)
    .bind(&member.member_id)
    .bind(departure.map(|departure| departure.state))
    .bind(departure.and_then(|departure| departure.last_day))
    .bind(departure.map(|departure| departure.hr_only))
    .bind(departure.map(|departure| departure.hr_active))
    .bind(is_shown)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let detail = read_detail(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    post,
    path = "/api/access-reviews/{id}/removals",
    operation_id = "recordAccessReviewRemoval",
    params(("id" = String, Path, description = "Access review ID")),
    request_body = RecordAccessRemoval,
    responses(
        (status = 200, description = "Removal recorded, or the same removal was already recorded; the review as it stands now", body = AccessReviewDetail),
        (status = 400, description = "Invalid removal, or a removal day before the review started or after today", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "The viewer's own account (access_review_own_account), somebody other than who decided this account has to decide it first, because nobody could sign the review off otherwise (second_person_required), or the session does not match", body = ApiError),
        (status = 404, description = "Access review or account unavailable in this scope", body = ApiError),
        (status = 409, description = "The review is signed off (access_review_completed), the account is not revoked (access_review_account_not_revoked), or another removal is recorded (access_review_removal_recorded)", body = ApiError),
        (status = 500, description = "Removal could not be stored", body = ApiError)
    )
)]
pub async fn record_removal(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordAccessRemoval>, JsonRejection>,
) -> Result<Json<AccessReviewDetail>, AppError> {
    let (tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    complete_action(
        tx,
        member,
        id,
        &input.account_id,
        input.removed_on,
        &input.reference,
        AccessDecision::Revoke,
    )
    .await
}

#[utoipa::path(
    post, path = "/api/access-reviews/{id}/changes", operation_id = "recordAccessChange",
    params(("id" = String, Path, description = "Access review ID")),
    request_body = RecordAccessChange,
    responses(
        (status = 200, description = "Change completed", body = AccessReviewDetail),
        (status = 400, description = "Invalid completion date or reference", body = ApiError),
        (status = 403, description = "Cannot confirm own account, or somebody other than who decided this account has to decide it first, because nobody could sign the review off otherwise (second_person_required)", body = ApiError),
        (status = 404, description = "Review or account unavailable", body = ApiError),
        (status = 409, description = "Review or decision changed", body = ApiError)
    )
)]
pub async fn record_change(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordAccessChange>, JsonRejection>,
) -> Result<Json<AccessReviewDetail>, AppError> {
    let (tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    complete_action(
        tx,
        member,
        id,
        &input.account_id,
        input.changed_on,
        &input.reference,
        AccessDecision::Change,
    )
    .await
}

async fn complete_action(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    member: Member,
    id: i64,
    account_id: &str,
    completed_on: NaiveDate,
    reference: &str,
    expected: AccessDecision,
) -> Result<Json<AccessReviewDetail>, AppError> {
    let account_id = validation::positive_id(account_id)?;
    let reference =
        validation::single_line_text(reference, TITLE_MAX).ok_or_else(errors::invalid)?;
    lock_open_review(&mut tx, &member, id).await?;
    let account = lock_account(&mut tx, &member, id, account_id).await?;
    if account.own {
        return Err(errors::forbidden(ErrorCode::AccessReviewOwnAccount));
    }
    if account.decision != Some(expected) {
        return Err(errors::conflict(ErrorCode::AccessReviewAccountNotRevoked));
    }
    let (date, recorded) = if expected == AccessDecision::Change {
        (account.changed_on, account.change_reference)
    } else {
        (account.removed_on, account.removal_reference)
    };
    if let Some(removed_on) = date {
        if removed_on == completed_on && recorded.as_deref() == Some(reference.as_str()) {
            let detail = read_detail(&mut tx, &member, id).await?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            return Ok(Json(detail));
        }
        return Err(errors::conflict(ErrorCode::AccessReviewRemovalRecorded));
    }
    let within: bool = sqlx::query_scalar(
        "SELECT $3::date BETWEEN (as_of AT TIME ZONE 'UTC')::date
                             AND (statement_timestamp() AT TIME ZONE 'UTC')::date
         FROM access_reviews WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(completed_on)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if !within {
        return Err(errors::invalid());
    }
    // Once recorded, nobody can decide the account again.
    let needs_other = work::read_decide_again(&mut tx, &member.workspace_id, id)
        .await
        .map_err(errors::database_unavailable)?
        .contains(&account_id);
    if needs_other
        && expected == AccessDecision::Change
        && account.unmatched
        && let Some(decided_by) = &account.decided_by_member_id
        && work::is_same_person(
            &mut tx,
            &member.workspace_id,
            id,
            &member.member_id,
            decided_by,
        )
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::forbidden(ErrorCode::SecondPersonRequired));
    }
    let update = if expected == AccessDecision::Change {
        "UPDATE access_review_accounts
         SET changed_on = $4, change_reference = $5, change_recorded_by_member_id = $6,
             change_recorded_at = statement_timestamp()
         WHERE workspace_id = $1 AND review_id = $2 AND id = $3"
    } else {
        "UPDATE access_review_accounts
         SET removed_on = $4, removal_reference = $5, removal_recorded_by_member_id = $6,
             removal_recorded_at = statement_timestamp()
         WHERE workspace_id = $1 AND review_id = $2 AND id = $3"
    };
    sqlx::query(update)
        .bind(&member.workspace_id)
        .bind(id)
        .bind(account_id)
        .bind(completed_on)
        .bind(&reference)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    let detail = read_detail(&mut tx, &member, id).await?;
    // It was the last account whose second decision would have let somebody sign.
    if needs_other && detail.lacks_signer && !detail.needs_other_decision {
        return Err(errors::forbidden(ErrorCode::SecondPersonRequired));
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    post,
    path = "/api/access-reviews/{id}/sign-off",
    operation_id = "signOffAccessReview",
    params(("id" = String, Path, description = "Access review ID")),
    request_body = SignOffAccessReview,
    responses(
        (status = 200, description = "Review signed off and locked", body = AccessReviewDetail),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required, the signer is a reviewer of it (access_review_signer_is_reviewer) or decided one of its accounts (access_review_signer_decided) and somebody else can sign or has to, or the session does not match", body = ApiError),
        (status = 404, description = "Access review unavailable in this scope", body = ApiError),
        (status = 409, description = "Already signed off (access_review_completed), or an account is undecided or a removal is not recorded (access_review_not_ready)", body = ApiError),
        (status = 500, description = "Sign-off could not be stored", body = ApiError)
    )
)]
pub async fn sign_off(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SignOffAccessReview>, JsonRejection>,
) -> Result<Json<AccessReviewDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let expected_latest_decision_at = input
        .expected_latest_decision_at
        .ok_or_else(|| errors::invalid_code(ErrorCode::ExpectedLatestDecisionAtRequired))?;
    let is_reviewer = lock_open_review(&mut tx, &member, id).await?;
    // Read again under the lock: somebody who took no part may have joined since the page loaded.
    let signing = work::read_signing(&mut tx, &member.workspace_id, id, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?;
    if !signing.allowed {
        return Err(errors::forbidden(if is_reviewer {
            ErrorCode::AccessReviewSignerIsReviewer
        } else {
            ErrorCode::AccessReviewSignerDecided
        }));
    }
    let outstanding: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_review_accounts
         WHERE workspace_id = $1 AND review_id = $2
           AND (decision IS NULL OR (decision = 'revoke' AND removed_on IS NULL)
                OR (decision = 'change' AND changed_on IS NULL))",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let unlinked = sqlx::query_scalar::<_, String>(
        "SELECT id::text FROM access_review_accounts
         WHERE workspace_id=$1 AND review_id=$2 AND provider IS NOT NULL
           AND member_id IS NULL AND decision='keep' ORDER BY id",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if outstanding > 0 {
        return Err(errors::conflict(ErrorCode::AccessReviewNotReady));
    }
    let latest_decision_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT max(decided_at) FROM access_review_accounts
         WHERE workspace_id = $1 AND review_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if latest_decision_at != Some(expected_latest_decision_at) {
        return Err(errors::conflict(ErrorCode::RevisionChanged));
    }
    if input.confirmed_keep_ids != unlinked {
        return Err(errors::conflict(ErrorCode::AccessReviewNotReady));
    }
    sqlx::query(
        "UPDATE access_reviews
         SET signed_off_by_member_id = $3, signed_off_at = statement_timestamp(),
             signer_took_part = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(!signing.independent)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let kind = if signing.independent {
        "access_review_signed_off"
    } else {
        "access_review_signed_off_by_participant"
    };
    record_activity(&mut tx, &member.workspace_id, &member.member_id, kind, id).await?;
    let detail = read_detail(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    post, path = "/api/access-reviews/{id}/export", operation_id = "exportAccessReview",
    params(("id" = String, Path, description = "Access review ID")),
    request_body = ExportAccessReview,
    responses(
        (status = 200, description = "Signed review and its decisions", body = AccessReviewDetail),
        (status = 403, description = "The viewer reviews only a part of it", body = ApiError),
        (status = 404, description = "Review unavailable", body = ApiError),
        (status = 409, description = "The review is not signed off", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ExportAccessReview>, JsonRejection>,
) -> Result<Json<AccessReviewDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let id = validation::positive_id(&id)?;
    let detail = read_detail(&mut tx, &member, id).await?;
    if !detail.all_accounts {
        return Err(errors::forbidden(ErrorCode::RoleNotAllowed));
    }
    if detail.review.signed_off_at.is_none() {
        return Err(errors::conflict(ErrorCode::AccessReviewNotReady));
    }
    sqlx::query(
        "INSERT INTO access_events(workspace_id,member_id,kind,access_review_id)
                 VALUES ($1,$2,'evidence_exported',$3)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}
