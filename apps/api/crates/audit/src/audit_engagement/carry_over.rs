//! Starts a new engagement from an earlier one. The earlier engagement offers what it was set up
//! with: its type, framework, firm and scope, its audit team and the requests its audit team made.
//! Nothing dated goes along: evidence, answers, messages, dispositions, approvals and sign-offs
//! belong to the period they were made for. Controls and policies are offered by ID, so the new
//! engagement pins them as they stand then.
//!
//! The offer changes nothing. The operator edits it in the create form, and `create` records what
//! they kept, judging every person and request again.

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    AuditEngagement, AuditTarget, assurance, engagement_in_scope, event,
    requests::{MAX_REQUESTS, may_answer},
    selection_unavailable,
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    errors::{self, invalid},
    framework_packs::editions::edition_in_use,
    people::{PersonRef, person_sql},
    valid_id,
    validation::positive_id,
};

/// A record the new engagement can select.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CarriedRecord {
    id: String,
    title: String,
}

/// A control the new engagement can select.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CarriedControl {
    id: String,
    title: String,
    /// The current revision, which the new engagement would pin.
    revision: i32,
}

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LeftOutKind {
    ScopeEntry,
    Control,
    Policy,
    Vendor,
}

impl TryFrom<String> for LeftOutKind {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "scope_entry" => Ok(Self::ScopeEntry),
            "control" => Ok(Self::Control),
            "policy" => Ok(Self::Policy),
            "vendor" => Ok(Self::Vendor),
            _ => Err(value),
        }
    }
}

/// A record of the earlier engagement that ended by the end of its period.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LeftOutRecord {
    #[sqlx(try_from = "String")]
    kind: LeftOutKind,
    title: String,
}

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReviewerAvailability {
    /// Still a reviewer of the workspace.
    Available,
    /// Taken off the audit team of the earlier engagement.
    Removed,
    /// No longer a reviewer of the workspace.
    NoAccess,
}

impl TryFrom<String> for ReviewerAvailability {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "available" => Ok(Self::Available),
            "removed" => Ok(Self::Removed),
            "no_access" => Ok(Self::NoAccess),
            _ => Err(value),
        }
    }
}

/// A reviewer of the earlier engagement.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CarriedReviewer {
    #[sqlx(json)]
    person: PersonRef,
    lead: bool,
    #[sqlx(try_from = "String")]
    availability: ReviewerAvailability,
}

/// A request of the earlier engagement, without its answers, messages and dates.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CarriedRequest {
    id: String,
    number: i32,
    title: String,
    /// Its text, which the new audit team reads as it stands; empty without one.
    detail: String,
    /// Who prepared the answer.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    owner: Option<PersonRef>,
    /// Whether the owner may still answer requests. Without it the new request starts with no
    /// owner.
    owner_answers: bool,
}

/// What a new engagement can take over from an earlier one.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementCarryOver {
    access: Member,
    engagement: AuditEngagement,
    /// The edition in use in place of the engagement's framework edition, which the new
    /// engagement starts with. Absent while nothing took that edition's place.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    framework_edition_in_use: Option<String>,
    /// Scope entries in scope on a day after the earlier period.
    scope_entries: Vec<assurance::ScopeEntryRef>,
    /// Controls not retired by the end of the earlier period.
    controls: Vec<CarriedControl>,
    /// Policies published and not retired by the end of the earlier period.
    policies: Vec<CarriedRecord>,
    /// Vendors not ended by the end of the earlier period.
    vendors: Vec<CarriedRecord>,
    /// Records that ended by the end of the earlier period, which are not offered.
    left_out: Vec<LeftOutRecord>,
    /// The audit team, the lead first, with those who cannot be taken over.
    reviewers: Vec<CarriedReviewer>,
    /// The requests in number order, without withdrawn ones and those about a sampled record.
    requests: Vec<CarriedRequest>,
}

/// Requests of an earlier engagement to ask again in a new one.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CarriedRequests {
    /// The earlier engagement.
    engagement_id: String,
    #[schema(min_items = 1, max_items = 2_000)]
    request_ids: Vec<String>,
}

impl CarriedRequests {
    /// Puts the request IDs in order, so a repeat of the create compares equal.
    pub(super) fn normalize(&mut self) -> Result<(), AppError> {
        if !valid_id(&self.engagement_id) {
            return Err(invalid());
        }
        let mut ids = self.ids()?;
        ids.sort_unstable();
        ids.dedup();
        if ids.is_empty() || ids.len() != self.request_ids.len() || ids.len() as i64 > MAX_REQUESTS
        {
            return Err(invalid());
        }
        self.request_ids = ids.iter().map(i64::to_string).collect();
        Ok(())
    }

    fn ids(&self) -> Result<Vec<i64>, AppError> {
        self.request_ids.iter().map(|id| positive_id(id)).collect()
    }
}

/// The requests that can be asked again: not withdrawn, and not about a record sampled from a
/// population of the earlier period.
const ASKED_AGAIN: &str = "request.state <> 'withdrawn' AND request.population_id IS NULL";

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/carry-over", operation_id = "readAuditEngagementCarryOver",
    params(("id" = String, Path, description = "Audit engagement ID")),
    responses(
        (status = 200, description = "What a new engagement can take over from this one, and what it cannot", body = EngagementCarryOver),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "The caller's role cannot create engagements", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError),
        (status = 500, description = "The engagement could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<EngagementCarryOver>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let framework_edition_in_use = match &engagement.framework_pack {
        Some(pack) => {
            edition_in_use(
                &mut tx,
                &member.workspace_id,
                pack.origin,
                &pack.framework,
                &pack.edition,
            )
            .await?
        }
        None => None,
    };
    let scope_entries = assurance::scope_after(&mut tx, &engagement).await?;
    let controls = controls(&mut tx, &engagement).await?;
    let policies = policies(&mut tx, &engagement).await?;
    let vendors = vendors(&mut tx, &engagement).await?;
    let left_out = left_out(&mut tx, &engagement).await?;
    let reviewers = reviewers(&mut tx, &engagement).await?;
    let requests = requests(&mut tx, &engagement).await?;
    event(
        &mut tx,
        &member,
        "audit_engagement_read",
        AuditTarget::Engagement(&id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(EngagementCarryOver {
        access: member,
        engagement,
        framework_edition_in_use,
        scope_entries,
        controls,
        policies,
        vendors,
        left_out,
        reviewers,
        requests,
    }))
}

async fn controls(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<CarriedControl>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT c.id::text AS id, COALESCE(latest.definition->>'title', c.title) AS title,
                COALESCE(latest.revision, 1) AS revision
         FROM audit_engagement_controls selected
         JOIN program_controls c ON (c.workspace_id, c.id) = (selected.workspace_id, selected.control_id)
         LEFT JOIN LATERAL (
             SELECT r.revision, r.definition FROM program_control_revisions r
             WHERE (r.workspace_id, r.control_id) = (c.workspace_id, c.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest ON TRUE
         WHERE selected.workspace_id = $1 AND selected.engagement_id = $2 AND NOT {CONTROL_ENDED}
         ORDER BY c.id"
    )))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(engagement.period_until)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// SQL: whether control `c` was retired by the end of the earlier period, `$3`.
const CONTROL_ENDED: &str = "COALESCE((c.retired_at AT TIME ZONE 'UTC')::date <= $3, FALSE)";

/// SQL: the policies engagement `$2` selected, whichever way, with their current title and whether
/// they were retired by the end of its period, `$3`.
const SELECTED_POLICIES: &str = "SELECT policy.id, head.title,
            COALESCE((policy.retired_at AT TIME ZONE 'UTC')::date <= $3, FALSE) AS ended
     FROM program_policies policy
     JOIN LATERAL (
         SELECT title FROM program_policy_revisions
         WHERE (workspace_id, policy_id) = (policy.workspace_id, policy.id)
         ORDER BY revision DESC LIMIT 1
     ) head ON TRUE
     WHERE policy.workspace_id = $1 AND policy.id IN (
         SELECT policy_id FROM audit_engagement_policies
         WHERE workspace_id = $1 AND engagement_id = $2
         UNION
         SELECT policy_id FROM audit_engagement_policy_versions
         WHERE workspace_id = $1 AND engagement_id = $2)";

/// SQL: the vendors engagement `$2` selected, with their current name and whether they ended by
/// the end of its period, `$3`.
const SELECTED_VENDORS: &str = "SELECT selected.vendor_id AS id, latest.name AS title,
            latest.status = 'ended' AND latest.ended_on <= $3 AS ended
     FROM audit_engagement_vendors selected
     JOIN LATERAL (
         SELECT name, status, ended_on FROM vendor_revisions
         WHERE (workspace_id, vendor_id) = (selected.workspace_id, selected.vendor_id)
         ORDER BY revision DESC LIMIT 1
     ) latest ON TRUE
     WHERE selected.workspace_id = $1 AND selected.engagement_id = $2";

async fn still_in_use(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    selected: &str,
) -> Result<Vec<CarriedRecord>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT id::text AS id, title FROM ({selected}) selected
         WHERE NOT COALESCE(ended, FALSE) ORDER BY title, id"
    )))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(engagement.period_until)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn policies(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<CarriedRecord>, AppError> {
    still_in_use(connection, engagement, SELECTED_POLICIES).await
}

async fn vendors(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<CarriedRecord>, AppError> {
    still_in_use(connection, engagement, SELECTED_VENDORS).await
}

async fn left_out(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<LeftOutRecord>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT kind, title FROM (
             SELECT 'scope_entry' AS kind, entry.name AS title
             FROM audit_engagement_scope_entries selected
             JOIN program_scope_current_entries entry
               ON (entry.workspace_id, entry.id) = (selected.workspace_id, selected.scope_entry_id)
             WHERE selected.workspace_id = $1 AND selected.engagement_id = $2 AND NOT {}
             UNION ALL
             SELECT 'control', c.title
             FROM audit_engagement_controls selected
             JOIN program_controls c ON (c.workspace_id, c.id) = (selected.workspace_id, selected.control_id)
             WHERE selected.workspace_id = $1 AND selected.engagement_id = $2 AND {CONTROL_ENDED}
             UNION ALL
             SELECT 'policy', title FROM ({SELECTED_POLICIES}) policies WHERE ended
             UNION ALL
             SELECT 'vendor', title FROM ({SELECTED_VENDORS}) vendors WHERE ended
         ) records ORDER BY kind, title",
        assurance::in_scope_after("selected", "$3")
    )))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(engagement.period_until)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The audit team. Ending someone's access also takes them off every team, so the invitations on
/// record name those who are gone.
async fn reviewers(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<CarriedReviewer>, AppError> {
    sqlx::query_as(concat!(
        "SELECT ",
        person_sql!("team.workspace_id", "team.member_id"),
        " AS person, team.lead,
                CASE WHEN NOT EXISTS (
                         SELECT 1 FROM workspace_members member
                         WHERE (member.workspace_id, member.member_id)
                               = (team.workspace_id, team.member_id)
                           AND member.role = 'reviewer') THEN 'no_access'
                     WHEN team.removed THEN 'removed'
                     ELSE 'available' END AS availability
         FROM (
             SELECT workspace_id, member_id, lead AND removed_at IS NULL AS lead,
                    removed_at IS NOT NULL AS removed
             FROM audit_engagement_reviewers
             WHERE workspace_id = $1 AND engagement_id = $2
             UNION ALL
             SELECT DISTINCT invited.workspace_id, invited.audit_item_id, FALSE, TRUE
             FROM access_events invited
             WHERE invited.workspace_id = $1 AND invited.audit_engagement_id = $2
               AND invited.kind = 'audit_reviewer_invited' AND invited.audit_item_id IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM audit_engagement_reviewers reviewer
                   WHERE (reviewer.workspace_id, reviewer.engagement_id, reviewer.member_id)
                         = (invited.workspace_id, invited.audit_engagement_id, invited.audit_item_id))
         ) team
         ORDER BY team.removed, NOT team.lead, team.member_id"
    ))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn requests(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<CarriedRequest>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT request.id::text AS id, request.number, request.title, request.detail, {} AS owner,
                {} AS owner_answers
         FROM audit_engagement_requests request
         WHERE request.workspace_id = $1 AND request.engagement_id = $2 AND {ASKED_AGAIN}
         ORDER BY request.number",
        person_sql!("request.workspace_id", "request.owner_member_id"),
        may_answer("request.owner_member_id"),
    )))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Asks the chosen requests of the earlier engagement again in `engagement`, which was just
/// created: open, without answers, messages or dates, on the same control when the new engagement
/// selects it, and with the same owner while they may answer. The operator is recorded as having
/// made them, as with an imported list. Refused whole when one cannot be asked again.
pub(super) async fn ask_again(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    carried: &CarriedRequests,
) -> Result<(), AppError> {
    let earlier =
        engagement_in_scope(&mut *connection, member, &carried.engagement_id, false).await?;
    let ids = carried.ids()?;
    let asked = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO audit_engagement_requests
             (workspace_id, engagement_id, number, title, detail, control_id, import_key,
              owner_member_id, requested_by_member_id, requested_by_role)
         SELECT request.workspace_id, $2, row_number() OVER (ORDER BY request.number)::integer,
                request.title, request.detail,
                (SELECT selected.control_id FROM audit_engagement_controls selected
                 WHERE (selected.workspace_id, selected.engagement_id, selected.control_id)
                       = (request.workspace_id, $2, request.control_id)),
                request.import_key,
                CASE WHEN {} THEN request.owner_member_id END, $5, $6
         FROM audit_engagement_requests request
         WHERE request.workspace_id = $1 AND request.engagement_id = $3 AND request.id = ANY($4)
           AND {ASKED_AGAIN}",
        may_answer("request.owner_member_id"),
    )))
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(&earlier.id)
    .bind(&ids)
    .bind(&member.member_id)
    .bind(member.role)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?
    .rows_affected();
    if asked != ids.len() as u64 {
        return Err(selection_unavailable());
    }
    event(
        connection,
        member,
        "audit_requests_imported",
        AuditTarget::Engagement(&engagement.id),
    )
    .await
}
