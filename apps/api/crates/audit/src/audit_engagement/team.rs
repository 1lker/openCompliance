//! The audit team of an engagement: invitations through member management, removal, release of
//! the selections to the team, the access window and its extension, completion and reopening.

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, json};
use sqlx::{PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use super::{
    AuditEngagement, AuditTarget, EngagementActor, engagement_in_scope, event, event_returning_id,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role, ended as access_ended},
    assignment_members,
    capabilities::UNCHANGED_INTERNAL_MEMBER,
    errors::{self, conflict, invalid, not_found},
    limits,
    members::{
        replay::{self, Request},
        store::{self, CodeLifetime},
        types::{AddMember, NewMember, OneTimeCode, SignInMethod, SignInSetup},
    },
    notification_events::{
        self, NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
    },
    people::profile_display_name_sql,
    valid_id,
};

pub(super) mod window;

pub use window::{MaxAccessWindow, configure};

/// Where an engagement stands for its audit team. Checked in this order: completed, access
/// ended (revoked or past its last access date), reviewer removed (no reviewer left after a
/// removal), draft (not released), access scheduled (released, but its first access date is
/// still ahead), in review (feedback recorded) and released.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EngagementState {
    Draft,
    AccessScheduled,
    Released,
    InReview,
    Completed,
    AccessEnded,
    ReviewerRemoved,
}

impl EngagementState {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::AccessScheduled => "access_scheduled",
            Self::Released => "released",
            Self::InReview => "in_review",
            Self::Completed => "completed",
            Self::AccessEnded => "access_ended",
            Self::ReviewerRemoved => "reviewer_removed",
        }
    }
}

impl TryFrom<String> for EngagementState {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "draft" => Ok(Self::Draft),
            "access_scheduled" => Ok(Self::AccessScheduled),
            "released" => Ok(Self::Released),
            "in_review" => Ok(Self::InReview),
            "completed" => Ok(Self::Completed),
            "access_ended" => Ok(Self::AccessEnded),
            "reviewer_removed" => Ok(Self::ReviewerRemoved),
            _ => Err("unknown engagement state"),
        }
    }
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementReviewer {
    member_id: String,
    #[schema(required = true)]
    display_name: Option<String>,
    /// The lead reviewer may complete the engagement.
    lead: bool,
    invited_at: DateTime<Utc>,
    #[schema(required = true)]
    invited_by_member_id: Option<String>,
    #[schema(required = true)]
    invited_by_display_name: Option<String>,
    #[schema(required = true)]
    removed_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    removed_by_display_name: Option<String>,
    /// Whether the reviewer has signed in at least once. In OIDC mode the invitation completes then.
    signed_in: bool,
    /// Whether the reviewer signs in through the identity provider, and so cannot get a sign-in link. Only in the
    /// engagement that an operator reads.
    #[sqlx(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    signs_in_with_provider: Option<bool>,
    /// Whether a sign-in link was issued since the reviewer last became a member, as the member list says it. False
    /// for a member a directory provisioned, whom nobody invited. Only in the engagement that an operator reads.
    #[sqlx(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    invitation_issued: Option<bool>,
}

/// Whether the domain of a validated address has an ending, as every public mailbox does:
/// `name@firm.example`, not `name@firm`.
fn has_domain_ending(email: &str) -> bool {
    email
        .rsplit_once('@')
        .and_then(|(_, domain)| domain.rsplit_once('.'))
        .is_some_and(|(name, ending)| !name.is_empty() && !ending.is_empty())
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum InvitedPerson {
    /// An existing reviewer member of the workspace.
    Member {
        #[serde(rename = "memberId")]
        member_id: String,
    },
    /// A new reviewer, added through member management. In access-code mode a one-time code is
    /// returned once; in OIDC mode the identity subject is required and the invitation completes
    /// at the reviewer's first sign-in.
    #[serde(rename_all = "camelCase")]
    New {
        new_member_id: String,
        display_name: String,
        contact_email: Option<String>,
        oidc_subject: Option<String>,
    },
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InviteReviewer {
    workspace_id: String,
    member_id: String,
    request_id: String,
    person: InvitedPerson,
    /// Make this reviewer the lead. The first reviewer of an engagement is always the lead.
    #[serde(default)]
    lead: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InvitedReviewer {
    access: Member,
    reviewer: EngagementReviewer,
    /// Shown once for a new reviewer in access-code mode. Never stored or logged.
    #[serde(skip_serializing_if = "Option::is_none")]
    access_code: Option<OneTimeCode>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtendAccess {
    workspace_id: String,
    member_id: String,
    /// New last UTC date of access, after the current one.
    access_ends_on: NaiveDate,
    reason: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReopenEngagement {
    workspace_id: String,
    member_id: String,
    reason: String,
}

/// Selections, dispositions and the team are read-only once the engagement is completed.
pub(crate) fn require_not_completed(engagement: &AuditEngagement) -> Result<(), AppError> {
    if engagement.completed_at.is_some() {
        return Err(conflict(ErrorCode::EngagementCompleted));
    }
    Ok(())
}

pub(crate) fn require_changeable(engagement: &AuditEngagement) -> Result<(), AppError> {
    if engagement.revoked_at.is_some() {
        return Err(conflict(ErrorCode::EngagementRevoked));
    }
    require_not_completed(engagement)
}

pub(crate) fn require_ordered_window(
    starts_on: NaiveDate,
    ends_on: NaiveDate,
) -> Result<(), AppError> {
    window::ordered(starts_on, ends_on)
}

pub(crate) async fn check_window(
    connection: &mut PgConnection,
    workspace: &str,
    starts_on: NaiveDate,
    ends_on: NaiveDate,
    maximum: Option<MaxAccessWindow>,
) -> Result<(), AppError> {
    window::check(connection, workspace, starts_on, ends_on, maximum).await
}

pub(crate) async fn require_reviewer_member(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<(), AppError> {
    access::require_workspace_role(connection, workspace, member, Role::Reviewer).await
}

/// Puts a reviewer on the team, or back on it after a removal. The first reviewer, and one
/// invited as lead, becomes the lead in place of the previous one. Returns whether anything changed.
pub(crate) async fn add_reviewer(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Member,
    engagement: &AuditEngagement,
    member: &str,
    lead: bool,
) -> Result<bool, AppError> {
    let was_active = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM audit_engagement_reviewers
         WHERE workspace_id = $1 AND engagement_id = $2 AND member_id = $3 AND removed_at IS NULL)",
    )
    .bind(&actor.workspace_id)
    .bind(&engagement.id)
    .bind(member)
    .fetch_one(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    // A window that passed on its date ended their access without a change that could end this.
    access_ended::end_sessions(&mut *tx, &actor.workspace_id, member)
        .await
        .map_err(errors::database_unavailable)?;
    let other_lead = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM audit_engagement_reviewers
         WHERE workspace_id = $1 AND engagement_id = $2 AND lead AND removed_at IS NULL AND member_id <> $3)",
    )
    .bind(&actor.workspace_id)
    .bind(&engagement.id)
    .bind(member)
    .fetch_one(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    let lead = lead || !other_lead;
    if lead && other_lead {
        sqlx::query(
            "UPDATE audit_engagement_reviewers SET lead = false
             WHERE workspace_id = $1 AND engagement_id = $2 AND lead AND removed_at IS NULL AND member_id <> $3",
        )
        .bind(&actor.workspace_id)
        .bind(&engagement.id)
        .bind(member)
        .execute(&mut **tx)
        .await
        .map_err(errors::database_input)?;
    }
    let changed = sqlx::query(
        "INSERT INTO audit_engagement_reviewers (workspace_id, engagement_id, member_id, lead, invited_by_member_id)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, engagement_id, member_id) DO UPDATE
         SET lead = EXCLUDED.lead, invited_by_member_id = EXCLUDED.invited_by_member_id,
             invited_at = statement_timestamp(), removed_at = NULL, removed_by_member_id = NULL
         WHERE audit_engagement_reviewers.removed_at IS NOT NULL
            OR audit_engagement_reviewers.lead <> EXCLUDED.lead",
    )
    .bind(&actor.workspace_id)
    .bind(&engagement.id)
    .bind(member)
    .bind(lead)
    .bind(&actor.member_id)
    .execute(&mut **tx)
    .await
    .map_err(errors::database_input)?
    .rows_affected()
        == 1;
    if changed {
        let audit_event_id = event_returning_id(
            tx,
            actor,
            "audit_reviewer_invited",
            AuditTarget::TeamRecord(&engagement.id, member),
        )
        .await?;
        if !was_active
            && engagement.released_at.is_some()
            && engagement.revoked_at.is_none()
            && engagement.completed_at.is_none()
            && engagement.state != EngagementState::AccessEnded
            && actor.workspace_id != access::DEMO_WORKSPACE
        {
            emit_reviewer_invited_notification(tx, actor, engagement, member, lead, audit_event_id)
                .await?;
        }
    }
    Ok(changed)
}

async fn emit_reviewer_invited_notification(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Member,
    engagement: &AuditEngagement,
    reviewer_member_id: &str,
    lead: bool,
    audit_event_id: i64,
) -> Result<(), AppError> {
    let mut payload = Map::new();
    // Until its access window opens the auditor cannot read the engagement: the notice then says
    // when it opens and links to the list, without naming the audit.
    let opens_on = engagement
        .access_starts_on
        .filter(|day| *day > Utc::now().date_naive());
    let link_path = if let Some(day) = opens_on {
        payload.insert("opensOn".to_owned(), json!(day));
        "/audits/engagements".to_owned()
    } else {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("engagement", &engagement.id)
            .finish();
        format!("/audits/engagements?{query}")
    };
    payload.insert("engagementId".to_owned(), json!(engagement.id));
    payload.insert("engagementTitle".to_owned(), json!(engagement.title));
    payload.insert("reviewerMemberId".to_owned(), json!(reviewer_member_id));
    payload.insert("lead".to_owned(), json!(lead));

    let event = NewNotificationEvent::new(
        &actor.workspace_id,
        NotificationEventKind::EngagementAccess,
        format!(
            "audit_reviewer_invited:{}:{reviewer_member_id}:{audit_event_id}",
            engagement.id
        ),
        NotificationTarget::new(
            "audit_engagement",
            &engagement.id,
            &engagement.title,
            link_path,
        ),
        RecipientScope::members([reviewer_member_id]),
    )
    .with_actor(&actor.member_id)
    .with_payload(payload);
    notification_events::emit(tx, event)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Whether the member behind the alias `$member` has ever signed in, as SQL.
macro_rules! has_signed_in_sql {
    ($member:literal) => {
        concat!(
            "(
        EXISTS (
            SELECT 1 FROM access_events a
            WHERE a.workspace_id = ",
            $member,
            ".workspace_id
              AND a.member_id = ",
            $member,
            ".member_id
              AND a.kind = 'signed_in'
        )
        OR EXISTS (
            SELECT 1 FROM access_events a
            WHERE a.workspace_id = ",
            $member,
            ".workspace_id
              AND a.member_id = ",
            $member,
            ".member_id
              AND a.kind = 'example_role_switched'
        )
        OR EXISTS (
            SELECT 1 FROM sessions s
            WHERE s.workspace_id = ",
            $member,
            ".workspace_id
              AND s.member_id = ",
            $member,
            ".member_id
              AND s.expires_at > statement_timestamp()
        )
    )"
        )
    };
}
pub(super) use has_signed_in_sql;

const REVIEWER_FIELDS: &str = concat!(
    "r.member_id, ",
    profile_display_name_sql!("person"),
    " AS display_name, r.lead, r.invited_at, r.invited_by_member_id,
    ",
    profile_display_name_sql!("inviter"),
    " AS invited_by_display_name, r.removed_at, ",
    profile_display_name_sql!("remover"),
    " AS removed_by_display_name,
    ",
    has_signed_in_sql!("r"),
    " AS signed_in
    FROM audit_engagement_reviewers r
    LEFT JOIN workspace_member_profiles person
      ON (person.workspace_id, person.member_id) = (r.workspace_id, r.member_id)
    LEFT JOIN workspace_member_profiles inviter
      ON (inviter.workspace_id, inviter.member_id) = (r.workspace_id, r.invited_by_member_id)
    LEFT JOIN workspace_member_profiles remover
      ON (remover.workspace_id, remover.member_id) = (r.workspace_id, r.removed_by_member_id)"
);

/// The audit team in reading order: current reviewers with the lead first, then removed ones.
/// Reviewers see only the current team.
pub(crate) async fn reviewers(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &str,
) -> Result<Vec<EngagementReviewer>, AppError> {
    let person_name = profile_display_name_sql!("person");
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {REVIEWER_FIELDS}
         WHERE r.workspace_id = $1 AND r.engagement_id = $2 AND ($3 OR r.removed_at IS NULL)
         ORDER BY r.removed_at IS NOT NULL, NOT r.lead, {person_name} NULLS LAST, r.member_id"
    )))
    .bind(&member.workspace_id)
    .bind(engagement)
    .bind(member.is_operator())
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Says of each reviewer whether they sign in through the identity provider and whether they were ever sent a link,
/// for the operator who may send links.
pub(super) async fn mark_sign_in_links(
    connection: &mut PgConnection,
    workspace: &str,
    provider_in_use: bool,
    reviewers: &mut [EngagementReviewer],
) -> Result<(), AppError> {
    let ids: Vec<String> = reviewers.iter().map(|row| row.member_id.clone()).collect();
    // The same rule as `invitation_issued` in the member list (`members::store`).
    let issued: Vec<String> = sqlx::query_scalar(
        "SELECT member_id FROM access_events
         WHERE workspace_id = $1 AND member_id = ANY($2) AND kind IN ('access_issued', 'member_added')
         GROUP BY member_id
         HAVING max(id) FILTER (WHERE kind = 'access_issued')
                > COALESCE(max(id) FILTER (WHERE kind = 'member_added'), 0)",
    )
    .bind(workspace)
    .bind(&ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let linked: Vec<String> = if provider_in_use {
        sqlx::query_scalar(
            "SELECT DISTINCT member_id FROM oidc_identities WHERE workspace_id = $1 AND member_id = ANY($2)",
        )
        .bind(workspace)
        .bind(&ids)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        Vec::new()
    };
    for reviewer in reviewers {
        reviewer.signs_in_with_provider = Some(linked.contains(&reviewer.member_id));
        reviewer.invitation_issued = Some(issued.contains(&reviewer.member_id));
    }
    Ok(())
}

async fn reviewer(
    connection: &mut PgConnection,
    workspace: &str,
    engagement: &str,
    member: &str,
) -> Result<EngagementReviewer, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {REVIEWER_FIELDS}
         WHERE r.workspace_id = $1 AND r.engagement_id = $2 AND r.member_id = $3"
    )))
    .bind(workspace)
    .bind(engagement)
    .bind(member)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

fn binding(workspace_id: String, member_id: String) -> EngagementActor {
    EngagementActor {
        workspace_id,
        member_id,
    }
}

/// Revokes `review_grants` for checks selected by a released engagement whose access has ended
/// (engagement revoked/completed or reviewer removed), unless another currently open, released
/// engagement still assigns that reviewer to the check.
pub(crate) async fn revoke_ended_engagement_review_grants(
    connection: &mut PgConnection,
    workspace: &str,
    engagement: &str,
    member_id: Option<&str>,
) -> Result<(), AppError> {
    sqlx::query(
        "DELETE FROM review_grants g
         WHERE g.workspace_id = $1
           AND EXISTS (
               SELECT 1 FROM audit_engagement_checks c
               JOIN audit_engagements e
                 ON (e.workspace_id, e.id) = (c.workspace_id, c.engagement_id)
               WHERE c.workspace_id = g.workspace_id
                 AND c.engagement_id = $2
                 AND c.check_id = g.check_id
                 AND e.released_at IS NOT NULL
           )
           AND (
               ($3::text IS NOT NULL AND g.member_id = $3)
               OR ($3::text IS NULL AND EXISTS (
                   SELECT 1 FROM audit_engagement_reviewers r
                   WHERE r.workspace_id = g.workspace_id
                     AND r.engagement_id = $2
                     AND r.member_id = g.member_id
               ))
           )
           AND NOT EXISTS (
               SELECT 1 FROM audit_engagement_checks c2
               JOIN audit_engagements e2
                 ON (e2.workspace_id, e2.id) = (c2.workspace_id, c2.engagement_id)
               JOIN audit_engagement_reviewers r2
                 ON (r2.workspace_id, r2.engagement_id) = (e2.workspace_id, e2.id)
               WHERE c2.workspace_id = g.workspace_id
                 AND c2.check_id = g.check_id
                 AND r2.member_id = g.member_id
                 AND r2.removed_at IS NULL
                 AND e2.completed_at IS NULL
                 AND e2.revoked_at IS NULL
                 AND e2.released_at IS NOT NULL
                 AND (
                     e2.access_ends_on IS NULL
                     OR e2.access_ends_on >= (now() AT TIME ZONE 'UTC')::date
                 )
           )",
    )
    .bind(workspace)
    .bind(engagement)
    .bind(member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Holds the engagement's reviewers before the engagement itself is locked, for a change that may
/// end their access: a reviewer's own write holds them first and the engagement after.
pub(super) async fn hold_team(
    connection: &mut PgConnection,
    workspace: &str,
    engagement: &str,
) -> Result<(), AppError> {
    access_ended::hold_team(connection, workspace, engagement)
        .await
        .map_err(errors::database_unavailable)
}

/// Revokes engagement-scoped `review_grants` and ends the sessions of the engagement's reviewers
/// whose access has ended with this change.
pub(crate) async fn end_closed_sessions(
    connection: &mut PgConnection,
    workspace: &str,
    engagement: &str,
) -> Result<(), AppError> {
    revoke_ended_engagement_review_grants(connection, workspace, engagement, None).await?;
    access_ended::end_team_sessions(connection, workspace, engagement)
        .await
        .map_err(errors::database_unavailable)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewerDirectoryQuery {
    after: Option<String>,
    search: Option<String>,
}

/// An active reviewer member available to invite to an audit engagement.
#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceReviewer {
    pub member_id: String,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub contact_email: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditReviewerDirectory {
    pub access: Member,
    pub sign_in_method: SignInMethod,
    pub reviewers: Vec<WorkspaceReviewer>,
    #[schema(required = true)]
    pub next_after: Option<String>,
}

#[utoipa::path(
    get, path = "/api/audit-engagements/reviewers", operation_id = "listAuditReviewers",
    params(
        ("after" = Option<String>, Query, description = "Copy nextAfter from the preceding page"),
        ("search" = Option<String>, Query, description = "Text the display name or contact email contains, ignoring case; at most 254 characters")
    ),
    responses(
        (status = 200, description = "Up to 30 active reviewers in the workspace in member ID order, with the workspace's sign-in method", body = AuditReviewerDirectory),
        (status = 400, description = "Invalid page cursor or search", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management capability required", body = ApiError),
        (status = 404, description = "Reviewers unavailable in this mode", body = ApiError),
        (status = 500, description = "Reviewers could not be read", body = ApiError)
    )
)]
pub async fn list_reviewers(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ReviewerDirectoryQuery>, QueryRejection>,
) -> Result<Json<AuditReviewerDirectory>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    if query.after.as_deref().is_some_and(|id| !valid_id(id)) {
        return Err(invalid());
    }
    let search = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if search.is_some_and(|value| value.contains('\0') || value.chars().count() > limits::EMAIL_MAX)
    {
        return Err(invalid());
    }
    let page_size = assignment_members::PAGE_SIZE;
    let display_name = profile_display_name_sql!("p");
    let mut reviewers = sqlx::query_as::<_, WorkspaceReviewer>(sqlx::AssertSqlSafe(format!(
        "SELECT m.member_id, {display_name} AS display_name, p.contact_email
         FROM workspace_members m
         LEFT JOIN workspace_member_profiles p
           ON (p.workspace_id, p.member_id) = (m.workspace_id, m.member_id)
         WHERE m.workspace_id = $1
           AND m.role = 'reviewer'
           AND ($2::text IS NULL OR m.member_id > $2)
           AND ($3::text IS NULL
                OR strpos(lower(COALESCE({display_name}, '')), lower($3)) > 0
                OR strpos(lower(COALESCE(p.contact_email, '')), lower($3)) > 0)
         ORDER BY m.member_id
         LIMIT $4"
    )))
    .bind(&member.workspace_id)
    .bind(query.after.as_deref())
    .bind(search)
    .bind((page_size + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_after = if reviewers.len() > page_size {
        reviewers.truncate(page_size);
        reviewers.last().map(|row| row.member_id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(AuditReviewerDirectory {
        access: member,
        sign_in_method: SignInMethod::for_policy(&state.access),
        reviewers,
        next_after,
    }))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/reviewers", operation_id = "inviteAuditReviewer",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = InviteReviewer,
    responses(
        (status = 200, description = "Reviewer on the audit team. A new reviewer in access-code mode receives a one-time code, included once. Repeating a request returns the reviewer; their unused code is replaced by a new one when the caller made it and they have never signed in.", body = InvitedReviewer),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Only operators invite; the engagement or the reviewer member is unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is completed or revoked, the member ID or identity is already in use, or the request ID was used for a different request", body = ApiError),
        (status = 500, description = "The reviewer could not be invited", body = ApiError)
    )
)]
pub async fn invite(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<InviteReviewer>, JsonRejection>,
) -> Result<Json<InvitedReviewer>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    binding(input.workspace_id.clone(), input.member_id.clone()).validate(&member)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    store::lock_workspace(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    hold_team(&mut tx, &member.workspace_id, &id).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    require_changeable(&engagement)?;
    let (reviewer_id, access_code) = match input.person {
        InvitedPerson::Member { member_id } => {
            if !valid_id(&member_id) {
                return Err(invalid());
            }
            require_reviewer_member(&mut tx, &member.workspace_id, &member_id).await?;
            (member_id, None)
        }
        InvitedPerson::New {
            new_member_id,
            display_name,
            contact_email,
            oidc_subject,
        } => {
            let valid = AddMember {
                workspace_id: input.workspace_id,
                member_id: input.member_id,
                new_member_id: Some(new_member_id),
                display_name,
                contact_email,
                role: Role::Reviewer,
                presets: Vec::new(),
                oidc_subject,
                request_id: input.request_id,
            }
            .validate(&member)?;
            let person = NewMember {
                workspace_id: valid.workspace_id,
                member_id: valid.new_member_id.expect("explicit member ID validated"),
                display_name: valid.display_name,
                contact_email: valid.contact_email,
                role: valid.role,
                presets: valid.presets,
            };
            // The invitation goes to a mailbox outside the organization, so its domain has an ending.
            if person
                .contact_email
                .as_deref()
                .is_some_and(|email| !has_domain_ending(email))
            {
                return Err(invalid());
            }
            let oidc_subject = valid.oidc_subject;
            let request_id = valid.request_id;
            let sign_in = match (&state.access.oidc, oidc_subject.as_deref()) {
                (None, None) => SignInSetup::AccessCode,
                (Some(policy), Some(subject)) => SignInSetup::Identity {
                    issuer: &policy.issuer,
                    subject,
                },
                (Some(_), None) => SignInSetup::IdentityInvitation,
                (None, Some(_)) => return Err(invalid()),
            };
            let request = Request::Add {
                member_id: &person.member_id,
                generated_member_id: false,
                display_name: &person.display_name,
                contact_email: person.contact_email.as_deref(),
                role: person.role,
                presets: &person.presets,
                oidc_subject: oidc_subject.as_deref(),
            };
            let code = if replay::is_replay(&mut tx, &member, &request_id, &request).await? {
                // The first invitation of a reviewer, as long as it is the latest link they have.
                require_reviewer_member(&mut tx, &member.workspace_id, &person.member_id).await?;
                let lifetime =
                    CodeLifetime::for_member(&mut tx, &member.workspace_id, &person.member_id)
                        .await
                        .map_err(errors::database_unavailable)?;
                let made_by = store::link_made_by(&mut tx, &member.workspace_id, &person.member_id)
                    .await
                    .map_err(errors::database_unavailable)?;
                if lifetime == CodeLifetime::Invitation
                    && made_by == Some(Some(member.member_id.clone()))
                {
                    store::replace_unused_code(
                        &mut tx,
                        &member.workspace_id,
                        &person.member_id,
                        &member.member_id,
                    )
                    .await?
                } else {
                    None
                }
            } else {
                let code = store::add(&mut tx, &person, &member.member_id, sign_in).await?;
                replay::record(&mut tx, &member, &request_id, &request).await?;
                code
            };
            (
                person.member_id,
                code.map(|issued| OneTimeCode {
                    code: issued.code,
                    expires_at: issued.expires_at,
                }),
            )
        }
    };
    add_reviewer(&mut tx, &member, &engagement, &reviewer_id, input.lead).await?;
    let reviewer = reviewer(&mut tx, &member.workspace_id, &id, &reviewer_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(InvitedReviewer {
        access: member,
        reviewer,
        access_code,
    }))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/reviewers/{memberId}/remove", operation_id = "removeAuditReviewer",
    params(("id" = String, Path, description = "Audit engagement ID"), ("memberId" = String, Path, description = "Reviewer to remove")),
    request_body = EngagementActor,
    responses(
        (status = 200, description = "Reviewer removed, or already removed. Their recorded feedback stays attributed; a reviewer left with no current engagement is signed out.", body = EngagementReviewer),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Only operators remove reviewers; the engagement or reviewer is unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is completed (the team is locked until it is reopened) or revoked", body = ApiError)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    Path((id, reviewer_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<EngagementActor>, JsonRejection>,
) -> Result<Json<EngagementReviewer>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.validate(&member)?;
    if !valid_id(&reviewer_id) {
        return Err(not_found());
    }
    hold_team(&mut tx, &member.workspace_id, &id).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    require_changeable(&engagement)?;
    let removed = sqlx::query(
        "UPDATE audit_engagement_reviewers SET removed_at = statement_timestamp(), removed_by_member_id = $4
         WHERE workspace_id = $1 AND engagement_id = $2 AND member_id = $3 AND removed_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&reviewer_id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?
    .rows_affected()
        == 1;
    if removed {
        event(
            &mut tx,
            &member,
            "audit_reviewer_removed",
            AuditTarget::TeamRecord(&id, &reviewer_id),
        )
        .await?;
        revoke_ended_engagement_review_grants(
            &mut tx,
            &member.workspace_id,
            &id,
            Some(&reviewer_id),
        )
        .await?;
        access_ended::end_sessions(&mut tx, &member.workspace_id, &reviewer_id)
            .await
            .map_err(errors::database_unavailable)?;
    }
    let reviewer = reviewer(&mut tx, &member.workspace_id, &id, &reviewer_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(reviewer))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/release", operation_id = "releaseAuditEngagement",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = EngagementActor,
    responses(
        (status = 200, description = "Selections released to the audit team, or already released", body = AuditEngagement),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Only operators release; the engagement is unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is completed or revoked", body = ApiError)
    )
)]
pub async fn release(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EngagementActor>, JsonRejection>,
) -> Result<Json<AuditEngagement>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.validate(&member)?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    if engagement.released_at.is_some() {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(engagement));
    }
    require_changeable(&engagement)?;
    sqlx::query(
        "UPDATE audit_engagements SET released_at = statement_timestamp(), released_by_member_id = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let release_event_id = event_returning_id(
        &mut tx,
        &member,
        "audit_engagement_released",
        AuditTarget::Engagement(&id),
    )
    .await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    if member.workspace_id != access::DEMO_WORKSPACE
        && engagement.state != EngagementState::AccessEnded
    {
        emit_release_invites(&mut tx, &member, &engagement, release_event_id).await?;
    }
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(engagement))
}

async fn emit_release_invites(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Member,
    engagement: &AuditEngagement,
    release_event_id: i64,
) -> Result<(), AppError> {
    let active: Vec<(String, bool)> = sqlx::query_as(
        "SELECT r.member_id, r.lead
         FROM audit_engagement_reviewers r
         JOIN workspace_members m
           ON (m.workspace_id, m.member_id) = (r.workspace_id, r.member_id)
         WHERE r.workspace_id = $1
           AND r.engagement_id = $2
           AND r.removed_at IS NULL
           AND m.role = 'reviewer'
         ORDER BY r.member_id ASC",
    )
    .bind(&actor.workspace_id)
    .bind(&engagement.id)
    .fetch_all(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;

    for (reviewer_member_id, lead) in active {
        emit_reviewer_invited_notification(
            tx,
            actor,
            engagement,
            &reviewer_member_id,
            lead,
            release_event_id,
        )
        .await?;
    }
    Ok(())
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/access", operation_id = "extendAuditAccess",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = ExtendAccess,
    responses(
        (status = 200, description = "Access extended; the change and its reason are recorded", body = AuditEngagement),
        (status = 400, description = "Invalid input, a missing reason, or an end date that is not after the current one or already past", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Only operators extend access; the engagement is unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is completed or revoked, or has no access window", body = ApiError),
        (status = 422, description = "The window would exceed the longest access the workspace or the server allows", body = ApiError)
    )
)]
pub async fn extend(
    State(state): State<AppState>,
    maximum: Option<Extension<MaxAccessWindow>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ExtendAccess>, JsonRejection>,
) -> Result<Json<AuditEngagement>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    binding(input.workspace_id, input.member_id).validate(&member)?;
    let reason = window::reason(&input.reason)?;
    hold_team(&mut tx, &member.workspace_id, &id).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    require_changeable(&engagement)?;
    let (Some(starts_on), Some(ends_on)) = (engagement.access_starts_on, engagement.access_ends_on)
    else {
        return Err(conflict(ErrorCode::NoAccessWindow));
    };
    if input.access_ends_on <= ends_on {
        return Err(errors::invalid_code(ErrorCode::InvalidAccessWindow));
    }
    check_window(
        &mut tx,
        &member.workspace_id,
        starts_on,
        input.access_ends_on,
        maximum.map(|Extension(window)| window),
    )
    .await?;
    // Whoever's access ended with the old date signs in and connects again.
    access_ended::end_team_sessions(&mut tx, &member.workspace_id, &id)
        .await
        .map_err(errors::database_unavailable)?;
    let change = sqlx::query_scalar::<_, i64>(
        "INSERT INTO audit_engagement_access_changes
             (workspace_id, engagement_id, kind, reason, previous_ends_on, ends_on, member_id)
         VALUES ($1, $2, 'extended', $3, $4, $5, $6) RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&reason)
    .bind(ends_on)
    .bind(input.access_ends_on)
    .bind(&member.member_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    sqlx::query(
        "UPDATE audit_engagements SET access_ends_on = $3 WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(input.access_ends_on)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    event(
        &mut tx,
        &member,
        "audit_access_extended",
        AuditTarget::TeamRecord(&id, &change.to_string()),
    )
    .await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(engagement))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/complete", operation_id = "completeAuditEngagement",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = EngagementActor,
    responses(
        (status = 200, description = "Engagement completed, or already completed. Selections and dispositions are read-only and the audit team's access has ended.", body = AuditEngagement),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused, or the reviewer is not the lead", body = ApiError),
        (status = 404, description = "The engagement is unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is revoked", body = ApiError)
    )
)]
pub async fn complete(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EngagementActor>, JsonRejection>,
) -> Result<Json<AuditEngagement>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.validate(&member)?;
    hold_team(&mut tx, &member.workspace_id, &id).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    if !member.is_operator() {
        let lead = sqlx::query_scalar::<_, bool>(
            "SELECT lead FROM audit_engagement_reviewers
             WHERE workspace_id = $1 AND engagement_id = $2 AND member_id = $3 AND removed_at IS NULL",
        )
        .bind(&member.workspace_id)
        .bind(&id)
        .bind(&member.member_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if lead != Some(true) {
            return Err(errors::forbidden(ErrorCode::LeadReviewerRequired));
        }
    }
    if engagement.completed_at.is_some() {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(engagement));
    }
    if engagement.revoked_at.is_some() {
        return Err(conflict(ErrorCode::EngagementRevoked));
    }
    crate::evidence_retention::engine::lock_before_closing(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    sqlx::query(
        "UPDATE audit_engagements SET completed_at = statement_timestamp(), completed_by_member_id = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    super::policies::freeze(&mut tx, &engagement).await?;
    super::assurance::freeze_scope(&mut tx, &engagement).await?;
    event(
        &mut tx,
        &member,
        "audit_engagement_completed",
        AuditTarget::Engagement(&id),
    )
    .await?;
    super::requests::notices::completed(&mut tx, &member, &engagement).await?;
    end_closed_sessions(&mut tx, &member.workspace_id, &id).await?;
    let operator_view = Member::new(
        &member.workspace_id,
        &member.member_id,
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    );
    let engagement = engagement_in_scope(&mut tx, &operator_view, &id, false).await?;
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(engagement))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/reopen", operation_id = "reopenAuditEngagement",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = ReopenEngagement,
    responses(
        (status = 200, description = "Engagement reopened; the reopening and its reason are recorded", body = AuditEngagement),
        (status = 400, description = "Invalid input or a missing reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Only operators reopen; the engagement is unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is not completed, or is revoked", body = ApiError)
    )
)]
pub async fn reopen(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReopenEngagement>, JsonRejection>,
) -> Result<Json<AuditEngagement>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    binding(input.workspace_id, input.member_id).validate(&member)?;
    let reason = window::reason(&input.reason)?;
    hold_team(&mut tx, &member.workspace_id, &id).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    if engagement.revoked_at.is_some() {
        return Err(conflict(ErrorCode::EngagementRevoked));
    }
    if engagement.completed_at.is_none() {
        return Err(conflict(ErrorCode::EngagementNotCompleted));
    }
    let change = sqlx::query_scalar::<_, i64>(
        "INSERT INTO audit_engagement_access_changes
             (workspace_id, engagement_id, kind, reason, previous_ends_on, ends_on, member_id)
         VALUES ($1, $2, 'reopened', $3, $4, $4, $5) RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&reason)
    .bind(engagement.access_ends_on)
    .bind(&member.member_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    // An audit completed before the server ended these with it.
    access_ended::end_team_sessions(&mut tx, &member.workspace_id, &id)
        .await
        .map_err(errors::database_unavailable)?;
    sqlx::query(
        "UPDATE audit_engagements SET completed_at = NULL, completed_by_member_id = NULL
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    event(
        &mut tx,
        &member,
        "audit_engagement_reopened",
        AuditTarget::TeamRecord(&id, &change.to_string()),
    )
    .await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(engagement))
}
