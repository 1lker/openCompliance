//! Policies on the public Trust Center.
//!
//! A member chooses each policy, and says for each whether later revisions become public on their
//! own. The page reads the revision in force when it is asked for ([`PUBLIC_POLICY`]), so a new
//! revision, a scheduled one that takes effect and a retirement need nobody to upload a file, and a
//! draft is never there. Visitors get the text as a PDF without the names of owner and approvers.

use std::time::Duration;

use axum::{
    Json,
    body::Bytes,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue},
    response::Response,
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::{signin_throttle::FormShare, workspace_logo};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as SqlJson};
use tokio::sync::Semaphore;
use utoipa::ToSchema;

use super::{
    PUBLICATION_ID_LEN, Visitor, bind_actor, is_public_sql,
    policy_files::{self, Shown},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::policies::{
        pdf::{
            MissingCharacters, Report, attachment, isolated, public_report_bytes, require_printable,
        },
        pictures,
        second_text::{SecondText, second_text_sql, whole},
    },
    errors::{self, conflict, invalid, not_found},
    limits::TEXT_MAX,
    people::{PersonRef, person_json},
    route_guard, valid_id,
    validation::{optional_text, positive_id},
};

const EVENT_POLICY_PUBLISHED: &str = "trust_center_policy_published";
const EVENT_POLICY_UPDATED: &str = "trust_center_policy_updated";
const EVENT_POLICY_WITHDRAWN: &str = "trust_center_policy_withdrawn";

/// Policy files written for visitors at a time, so that anonymous downloads never take the
/// processor from members.
const PUBLIC_PDFS: usize = 2;
static PDF_TURNS: Semaphore = Semaphore::const_new(PUBLIC_PDFS);
/// How long a visitor's download waits for its turn before it is told to try again.
const PDF_TURN_WAIT: Duration = Duration::from_secs(10);
/// Downloads that may wait for a turn at the same time. One that waits holds no text, picture or
/// database connection; any further one is told to try again at once.
const PDF_LINE_MAX: usize = 100;
static PDF_LINE: Semaphore = Semaphore::const_new(PDF_LINE_MAX);
/// One state of the database for everything a file shows, so that it is kept under exactly what it
/// was made from.
const ONE_STATE: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";
/// The name the files written for a visitor are counted under.
const WRITTEN_FILE: &str = "policy_file";
/// The turns serve the whole server, so a visitor's files count together across workspaces. No
/// workspace can have this ID.
const EVERY_WORKSPACE: &str = "";
/// Policy files written for one address. A file that is kept is sent without counting, so this is
/// far more than visitors need, also when a proxy makes all of them one address.
const WRITTEN_SHARE: FormShare = FormShare {
    per_hour: 300,
    per_day: 1_000,
};

/// SQL: the policy publications `p` that visitors see now, each with its revision in force as
/// `schedule`. Every public read selects from this, so none can show what another hides.
pub(crate) const PUBLIC_POLICY: &str = "trust_center_policies p
     JOIN program_policy_review_schedule schedule
       ON (schedule.workspace_id, schedule.policy_id) = (p.workspace_id, p.policy_id)
      AND p.withdrawn_at IS NULL
      AND (p.automatic_updates OR p.revision = schedule.in_force_revision)";

/// The SQL value for when the policies of a workspace's public page last changed: one published,
/// edited, withdrawn or retired, or a later revision that took effect. That revision either became
/// public or, where revisions wait for a member, took the policy off the page; the ones after it
/// then change nothing there. `workspace` is an SQL expression, as in [`super::last_changed_sql`].
pub(super) fn last_changed_sql(workspace: &'static str) -> String {
    format!(
        "(SELECT max(GREATEST(p.updated_at, later.changed_at))
          FROM trust_center_policies p
          LEFT JOIN LATERAL (
              SELECT GREATEST(
                  policy.retired_at,
                  CASE WHEN p.automatic_updates THEN max(taken.effect_at) ELSE min(taken.effect_at) END
              ) AS changed_at
              FROM program_policies policy
              LEFT JOIN LATERAL (
                  SELECT GREATEST(
                      publication.published_at,
                      publication.effective_from::timestamp AT TIME ZONE 'UTC',
                      (SELECT max(moved.rescheduled_at)
                       FROM program_policy_publication_reschedules moved
                       WHERE (moved.workspace_id, moved.policy_id, moved.revision)
                           = (publication.workspace_id, publication.policy_id, publication.revision))
                  ) AS effect_at
                  FROM program_policy_publications publication
                  WHERE (publication.workspace_id, publication.policy_id) = (p.workspace_id, p.policy_id)
                    AND publication.revision > p.revision
              ) taken ON taken.effect_at > p.updated_at AND taken.effect_at <= statement_timestamp()
              WHERE (policy.workspace_id, policy.id) = (p.workspace_id, p.policy_id)
              GROUP BY policy.retired_at
          ) later ON p.withdrawn_at IS NULL
          WHERE p.workspace_id = {workspace})"
    )
}

/// What visitors see of a policy.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub(crate) enum TrustCenterPolicyStatus {
    /// Nobody chose it, or it was withdrawn.
    NotPublic,
    /// Its revision in force is listed.
    Public,
    /// A newer revision is in force than the one published, and new revisions wait for a member.
    WaitingForRevision,
    /// It was published and has no revision in force any more, because it was retired.
    NotInForce,
}

/// A policy as the members who run the Trust Center see it.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TrustCenterPolicy {
    policy_id: String,
    /// The title of the revision in force, or of the one last published here.
    title: String,
    status: TrustCenterPolicyStatus,
    #[schema(required = true)]
    in_force_revision: Option<i32>,
    #[schema(required = true)]
    effective_from: Option<NaiveDate>,
    /// The approved revision that takes effect next; null when none is scheduled.
    #[schema(required = true)]
    scheduled_revision: Option<i32>,
    /// The day it takes effect (UTC).
    #[schema(required = true)]
    scheduled_on: Option<NaiveDate>,
    /// The revision a member last published; null for a policy nobody published.
    #[schema(required = true)]
    published_revision: Option<i32>,
    /// Whether later revisions become public when they take effect; null for a policy nobody
    /// published.
    #[schema(required = true)]
    automatic_updates: Option<bool>,
    #[schema(required = true)]
    public_summary: Option<String>,
    /// Send it back with a change; null for a policy nobody published.
    #[schema(required = true)]
    updated_at: Option<DateTime<Utc>>,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    updated_by: Option<PersonRef>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrustCenterPolicies {
    access: Member,
    policies: Vec<TrustCenterPolicy>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrustCenterPolicyResponse {
    access: Member,
    policy: TrustCenterPolicy,
}

/// Publish a policy, or change how it is published.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublishTrustCenterPolicy {
    workspace_id: String,
    member_id: String,
    /// The revision in force that the member read; refused when another one is in force by now.
    revision: i32,
    /// True: each later revision becomes public when it takes effect. False: the policy leaves the
    /// page when a later revision takes effect, until a member publishes that one.
    automatic_updates: bool,
    /// Shown under the title, up to 2,000 characters.
    #[serde(default)]
    public_summary: Option<String>,
    /// `updatedAt` as last read; null for a policy nobody published yet.
    #[serde(default)]
    expected_updated_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WithdrawTrustCenterPolicy {
    workspace_id: String,
    member_id: String,
}

/// One policy as anonymous visitors see it.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PublicTrustCenterPolicy {
    pub(super) id: String,
    pub(super) title: String,
    #[schema(required = true)]
    pub(super) summary: Option<String>,
    pub(super) revision: i32,
    pub(super) effective_from: NaiveDate,
    /// Anonymous download path of the text as a PDF.
    pub(super) download_path: String,
}

fn download_path(slug: &str, id: &str) -> String {
    format!("/api/public/trust-center/{slug}/policies/{id}/download")
}

/// The policies of a workspace that can be published or are, or the one named by `policy_id`.
async fn load(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: Option<i64>,
) -> Result<Vec<TrustCenterPolicy>, AppError> {
    let statement = format!(
        "SELECT policy.id::text AS policy_id, named.title,
                CASE WHEN p.policy_id IS NULL OR p.withdrawn_at IS NOT NULL THEN 'not_public'
                     WHEN schedule.in_force_revision IS NULL THEN 'not_in_force'
                     WHEN p.automatic_updates OR p.revision = schedule.in_force_revision THEN 'public'
                     ELSE 'waiting_for_revision' END AS status,
                schedule.in_force_revision, schedule.effective_from,
                next.revision AS scheduled_revision, next.effective_from AS scheduled_on,
                p.revision AS published_revision, p.automatic_updates, p.public_summary, p.updated_at,
                {updated_by} AS updated_by
         FROM program_policies policy
         LEFT JOIN program_policy_review_schedule schedule
           ON (schedule.workspace_id, schedule.policy_id) = (policy.workspace_id, policy.id)
         LEFT JOIN trust_center_policies p
           ON (p.workspace_id, p.policy_id) = (policy.workspace_id, policy.id)
         LEFT JOIN LATERAL (
             SELECT publication.revision, publication.effective_from
             FROM program_policy_publications publication
             WHERE (publication.workspace_id, publication.policy_id) = (policy.workspace_id, policy.id)
               AND publication.effective_from > (statement_timestamp() AT TIME ZONE 'UTC')::date
               AND publication.revision > schedule.in_force_revision
               AND policy.retired_at IS NULL
             ORDER BY publication.effective_from, publication.revision LIMIT 1
         ) next ON TRUE
         JOIN program_policy_revisions named
           ON (named.workspace_id, named.policy_id, named.revision)
            = (policy.workspace_id, policy.id, COALESCE(schedule.in_force_revision, p.revision))
         WHERE policy.workspace_id = $1
           AND CASE WHEN $2::bigint IS NULL
                    THEN schedule.in_force_revision IS NOT NULL OR p.withdrawn_at IS NULL
                    ELSE policy.id = $2 END
         ORDER BY lower(named.title), policy.id",
        updated_by = person_json("p.workspace_id", "p.updated_by_member_id"),
    );
    sqlx::query_as(sqlx::AssertSqlSafe(statement))
        .bind(workspace_id)
        .bind(policy_id)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)
}

async fn load_one(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
) -> Result<TrustCenterPolicy, AppError> {
    load(connection, workspace_id, Some(policy_id))
        .await?
        .pop()
        .ok_or_else(not_found)
}

/// Holds the policy still: a revision is approved, published and retired under the same lock.
async fn lock_policy(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
) -> Result<(), AppError> {
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM program_policies WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .map(|_| ())
    .ok_or_else(not_found)
}

async fn record(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    policy_id: i64,
    revision: i32,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, policy_id, policy_revision)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(policy_id)
    .bind(revision)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// The text of one revision, in both languages when it has two.
#[derive(FromRow)]
struct StoredText {
    title: String,
    content: String,
    second_text: Option<SqlJson<SecondText>>,
}

impl StoredText {
    /// The title and text visitors get.
    fn whole(&self) -> (String, String) {
        whole(
            &self.title,
            &self.content,
            self.second_text.as_ref().map(|SqlJson(second)| second),
        )
    }
}

#[utoipa::path(
    get, path = "/api/trust-center/policies", operation_id = "listTrustCenterPolicies",
    responses(
        (status = 200, description = "Every policy with a revision in force, and published policies that have none any more, with what visitors see of each", body = TrustCenterPolicies),
        (status = 500, description = "Policies could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<TrustCenterPolicies>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let policies = load(&mut tx, &member.workspace_id, None).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(TrustCenterPolicies {
        access: member,
        policies,
    }))
}

#[utoipa::path(
    put, path = "/api/trust-center/policies/{policyId}", operation_id = "publishTrustCenterPolicy",
    params(("policyId" = String, Path, description = "Policy ID")),
    request_body = PublishTrustCenterPolicy,
    responses(
        (status = 200, description = "The policy is published with these settings, recorded in Activity", body = TrustCenterPolicyResponse),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 404, description = "Policy not found in this workspace", body = ApiError),
        (status = 409, description = "The revision is not the one in force (policy_revision_not_in_force), or the publication changed since it was read (revision_changed)", body = ApiError),
        (status = 422, description = "The PDF cannot show some characters of the text", body = MissingCharacters),
        (status = 500, description = "Policy could not be published", body = ApiError)
    )
)]
pub async fn publish(
    State(state): State<AppState>,
    Path(policy_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PublishTrustCenterPolicy>, JsonRejection>,
) -> Result<Json<TrustCenterPolicyResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    let policy_id = positive_id(&policy_id)?;
    let public_summary = optional_text(input.public_summary.as_deref(), TEXT_MAX)?;
    lock_policy(&mut tx, &member.workspace_id, policy_id).await?;

    let text: Option<StoredText> = sqlx::query_as(concat!(
        "SELECT r.title, r.content, ",
        second_text_sql!("r"),
        " AS second_text
         FROM program_policy_review_schedule schedule
         JOIN program_policy_revisions r
           ON (r.workspace_id, r.policy_id, r.revision)
            = (schedule.workspace_id, schedule.policy_id, schedule.in_force_revision)
         WHERE schedule.workspace_id = $1 AND schedule.policy_id = $2
           AND schedule.in_force_revision = $3",
    ))
    .bind(&member.workspace_id)
    .bind(policy_id)
    .bind(input.revision)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let (title, content) = text
        .ok_or_else(|| conflict(ErrorCode::PolicyRevisionNotInForce))?
        .whole();
    require_printable(&title)?;
    require_printable(&content)?;

    // The policy's lock also covers a publication that does not exist yet.
    let stored: Option<(DateTime<Utc>, bool)> = sqlx::query_as(
        "SELECT updated_at, withdrawn_at IS NULL FROM trust_center_policies
         WHERE workspace_id = $1 AND policy_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(policy_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if stored.map(|(updated_at, _)| updated_at) != input.expected_updated_at {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let kind = if stored.is_some_and(|(_, published)| published) {
        EVENT_POLICY_UPDATED
    } else {
        EVENT_POLICY_PUBLISHED
    };

    let id: String = access::random_token()
        .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?
        .chars()
        .take(PUBLICATION_ID_LEN)
        .collect();
    // A policy published again keeps its public address.
    sqlx::query(
        "INSERT INTO trust_center_policies AS p
             (workspace_id, policy_id, id, revision, automatic_updates, public_summary,
              published_by_member_id, updated_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
         ON CONFLICT (workspace_id, policy_id) DO UPDATE
         SET revision = EXCLUDED.revision,
             automatic_updates = EXCLUDED.automatic_updates,
             public_summary = EXCLUDED.public_summary,
             published_by_member_id = CASE WHEN p.withdrawn_at IS NULL
                 THEN p.published_by_member_id ELSE EXCLUDED.published_by_member_id END,
             published_at = CASE WHEN p.withdrawn_at IS NULL
                 THEN p.published_at ELSE statement_timestamp() END,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp(),
             withdrawn_by_member_id = NULL,
             withdrawn_at = NULL",
    )
    .bind(&member.workspace_id)
    .bind(policy_id)
    .bind(&id)
    .bind(input.revision)
    .bind(input.automatic_updates)
    .bind(&public_summary)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    record(&mut tx, &member, kind, policy_id, input.revision).await?;
    let policy = load_one(&mut tx, &member.workspace_id, policy_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(TrustCenterPolicyResponse {
        access: member,
        policy,
    }))
}

#[utoipa::path(
    post, path = "/api/trust-center/policies/{policyId}/withdraw", operation_id = "withdrawTrustCenterPolicy",
    params(("policyId" = String, Path, description = "Policy ID")),
    request_body = WithdrawTrustCenterPolicy,
    responses(
        (status = 200, description = "The policy is no longer public, recorded in Activity", body = TrustCenterPolicyResponse),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 404, description = "Policy not found in this workspace, or never published", body = ApiError),
        (status = 500, description = "Policy could not be withdrawn", body = ApiError)
    )
)]
pub async fn withdraw(
    State(state): State<AppState>,
    Path(policy_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<WithdrawTrustCenterPolicy>, JsonRejection>,
) -> Result<Json<TrustCenterPolicyResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    let policy_id = positive_id(&policy_id)?;
    lock_policy(&mut tx, &member.workspace_id, policy_id).await?;
    let withdrawn: Option<i32> = sqlx::query_scalar(
        "UPDATE trust_center_policies
         SET withdrawn_at = statement_timestamp(), withdrawn_by_member_id = $3,
             updated_at = statement_timestamp(), updated_by_member_id = $3
         WHERE workspace_id = $1 AND policy_id = $2 AND withdrawn_at IS NULL
         RETURNING revision",
    )
    .bind(&member.workspace_id)
    .bind(policy_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let policy = load_one(&mut tx, &member.workspace_id, policy_id).await?;
    if policy.published_revision.is_none() {
        return Err(not_found());
    }
    if let Some(revision) = withdrawn {
        // Activity names what visitors could read until now: the revision in force, where later
        // ones became public on their own.
        let shown = policy
            .in_force_revision
            .filter(|_| policy.automatic_updates == Some(true))
            .unwrap_or(revision);
        record(&mut tx, &member, EVENT_POLICY_WITHDRAWN, policy_id, shown).await?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(TrustCenterPolicyResponse {
        access: member,
        policy,
    }))
}

/// The policies visitors of `slug` see now, by title. The caller has established that the page is
/// public.
pub(super) async fn load_public(
    connection: &mut PgConnection,
    slug: &str,
) -> Result<Vec<PublicTrustCenterPolicy>, AppError> {
    let rows: Vec<(String, String, Option<String>, i32, NaiveDate)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT p.id, named.title, p.public_summary, schedule.in_force_revision,
                    schedule.effective_from
             FROM {PUBLIC_POLICY}
             JOIN program_policy_revisions r
               ON (r.workspace_id, r.policy_id, r.revision)
                = (p.workspace_id, p.policy_id, schedule.in_force_revision)
             CROSS JOIN LATERAL (
                 SELECT CASE WHEN r.prevailing_language = r.second_language
                             THEN r.second_title ELSE r.title END AS title
             ) named
             WHERE p.workspace_id = $1
             ORDER BY lower(named.title), p.id"
        )))
        .bind(slug)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(rows
        .into_iter()
        .map(
            |(id, title, summary, revision, effective_from)| PublicTrustCenterPolicy {
                download_path: download_path(slug, &id),
                id,
                title,
                summary,
                revision,
                effective_from,
            },
        )
        .collect())
}

#[derive(FromRow)]
struct StoredPublicText {
    revision: i32,
    effective_from: NaiveDate,
    workspace_name: Option<String>,
    logo_updated_at: Option<DateTime<Utc>>,
    #[sqlx(flatten)]
    text: StoredText,
}

/// The text of a public policy as its file shows it.
struct PublicText {
    revision: i32,
    effective_from: NaiveDate,
    workspace_name: Option<String>,
    logo_updated_at: Option<DateTime<Utc>>,
    title: String,
    content: String,
}

impl PublicText {
    /// The revision in force, or not found when visitors can't see the policy now.
    async fn load(
        connection: &mut PgConnection,
        workspace: &str,
        id: &str,
    ) -> Result<Self, AppError> {
        let stored: StoredPublicText = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT schedule.in_force_revision AS revision, schedule.effective_from,
                    workspace.display_name AS workspace_name, workspace.logo_updated_at,
                    r.title, r.content, {second_text} AS second_text
             FROM {PUBLIC_POLICY}
             JOIN workspaces workspace ON workspace.id = p.workspace_id
             JOIN program_policy_revisions r
               ON (r.workspace_id, r.policy_id, r.revision)
                = (p.workspace_id, p.policy_id, schedule.in_force_revision)
             WHERE p.workspace_id = $1 AND p.id = $2 AND {public}",
            second_text = second_text_sql!("r"),
            public = is_public_sql("p.workspace_id"),
        )))
        .bind(workspace)
        .bind(id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
        let (title, content) = stored.text.whole();
        Ok(Self {
            revision: stored.revision,
            effective_from: stored.effective_from,
            workspace_name: stored.workspace_name,
            logo_updated_at: stored.logo_updated_at,
            title,
            content,
        })
    }

    fn file_name(&self) -> String {
        format!("{}.pdf", self.title)
    }

    fn key(&self, workspace: &str) -> Result<policy_files::Key, AppError> {
        Shown {
            workspace,
            workspace_name: self.workspace_name.as_deref(),
            logo_updated_at: self.logo_updated_at,
            title: &self.title,
            content: &self.content,
            revision: self.revision,
            effective_from: self.effective_from,
        }
        .key()
    }

    fn report(self) -> Report {
        Report {
            footer: format!("{}, revision {}", isolated(&self.title), self.revision),
            title: self.title,
            facts: vec![
                ("Revision", self.revision.to_string()),
                (
                    "Effective from",
                    self.effective_from.format("%-d %B %Y").to_string(),
                ),
            ],
            content: self.content,
        }
    }
}

#[utoipa::path(
    get, path = "/api/public/trust-center/{slug}/policies/{id}/download",
    operation_id = "downloadPublicTrustCenterPolicy",
    params(
        ("slug" = String, Path, description = "Trust Center workspace slug"),
        ("id" = String, Path, description = "Published policy ID")
    ),
    responses(
        (status = 200, description = "The policy text in force as a PDF attachment, without the names of its owner and approvers", content_type = "application/pdf", body = Vec<u8>),
        (status = 404, description = "Published policy not found", body = ApiError),
        (status = 429, description = "This address asked for too many policy files, or too many are being written; try again later", body = ApiError),
        (status = 500, description = "Policy could not be read or written as PDF", body = ApiError)
    )
)]
pub async fn public_download(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    visitor: Visitor,
) -> Result<Response, AppError> {
    state.access.require_private_mode()?;
    if !valid_id(&slug) || slug == access::DEMO_WORKSPACE || !valid_id(&id) {
        return Err(not_found());
    }
    {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        let public = PublicText::load(&mut connection, &slug, &id).await?;
        if let Some(file) = policy_files::kept(public.key(&slug)?) {
            return Ok(public_file(&public.file_name(), file));
        }
    }

    // Asked before the wait and counted after it, when the file is really written.
    let counted = visitor.throttle.as_ref().zip(visitor.source);
    if let Some((throttle, source)) = counted {
        throttle.check_public_form(source, EVERY_WORKSPACE, WRITTEN_FILE, WRITTEN_SHARE)?;
    }
    // The text and the connection are given back before the wait.
    let turn = {
        let _place = PDF_LINE
            .try_acquire()
            .map_err(|_| AppError::too_many_requests(ErrorCode::RateLimited))?;
        tokio::time::timeout(PDF_TURN_WAIT, PDF_TURNS.acquire())
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or_else(|| AppError::too_many_requests(ErrorCode::RateLimited))?
    };
    // Read again: during the wait the policy may have changed or left the page, or another
    // visitor's request may have written its file.
    let mut tx = state
        .pool
        .begin_with(ONE_STATE)
        .await
        .map_err(errors::database_unavailable)?;
    let public = PublicText::load(&mut tx, &slug, &id).await?;
    let file_name = public.file_name();
    let shown = public.key(&slug)?;
    if let Some(file) = policy_files::kept(shown) {
        return Ok(public_file(&file_name, file));
    }
    // Counted before the logo and the pictures are read, which may take several MB.
    if let Some((throttle, source)) = counted {
        throttle.admit_public_form(source, EVERY_WORKSPACE, WRITTEN_FILE, WRITTEN_SHARE)?;
    }
    let logo = workspace_logo::load(&mut tx, &slug)
        .await
        .map_err(errors::database_unavailable)?;
    let pictures = pictures::load(&mut tx, &slug, [public.content.as_str()]).await?;
    // Writing the file holds no database connection.
    tx.commit().await.map_err(errors::database_unavailable)?;

    // A revision that became public on its own may hold a character no font carries. It prints as
    // a mark, which serves a visitor better than no file.
    let file = Bytes::from(public_report_bytes(public.report(), pictures, logo, turn).await?);
    policy_files::keep(shown, file.clone());
    Ok(public_file(&file_name, file))
}

/// A policy file as visitors get it, which search engines leave out.
fn public_file(file_name: &str, file: Bytes) -> Response {
    let mut response = attachment(file_name, file);
    response.headers_mut().insert(
        route_guard::X_ROBOTS_TAG,
        HeaderValue::from_static(route_guard::NOINDEX),
    );
    response
}
