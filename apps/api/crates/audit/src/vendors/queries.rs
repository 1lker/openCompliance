use axum::http::HeaderMap;
use chrono::NaiveDate;
use sqlx::{PgConnection, Postgres, Transaction};

use super::{Vendor, attention};
use crate::{
    AppError, AppState,
    access::{self, Member},
    audit_engagement::team_open,
    control_register::{PAGE_SIZE, TODAY_UTC},
    errors::{self, not_found},
    people::{owner_json, person_json},
    route_guard::{OPENS_VENDORS, wrong_role_error},
};

/// SQL selecting a `Vendor` from revision rows aliased `v`; `due` is the placeholder of the
/// due-soon window in days (NULL when the deployment sets none).
pub(super) fn vendor_fields(due: &str, member: &Member) -> String {
    let contacts = if member.is_operator() && !access::assistant::withhold_contacts() {
        "COALESCE((SELECT jsonb_agg(c.details || jsonb_build_object('recordId', 'vendor_contact:' || c.id) ORDER BY link.pos)
          FROM unnest(v.contact_ids) WITH ORDINALITY link(id,pos)
          JOIN vendor_contacts c ON (c.workspace_id,c.vendor_id,c.id)=(v.workspace_id,v.vendor_id,link.id)), '[]'::jsonb)"
    } else {
        "'[]'::jsonb"
    };
    format!(
        "v.vendor_id::text AS id,v.revision,v.change,v.name,v.service,v.owner_member_id,
         {owner} AS owner,v.data_shared,v.processing_role,v.country,v.contract_reference,
         v.contract_signed_on,v.dpa_reference,v.dpa_signed_on,v.status,v.tier,v.tier_answers,
         v.tier_assessed_on,v.last_reviewed_on,v.next_review_on,
         {review_state} AS review_state,
         v.approved_by_member_id,{approver} AS approved_by,v.approved_on,
         v.approval_conditions,v.dpa_exemption_reason,v.ended_on,v.data_disposition,
         v.disposition_confirmation,v.reopen_reason,v.legal_entity,v.website,v.trust_page_url,
         v.security_page_url,v.dpa_url,v.subprocessors_url,created.catalog_vendor_id,
         {contacts} AS contacts,
         jsonb_build_object('inherent',v.inherent_risk,'residual',v.residual_risk,
             'inherentScores',CASE WHEN v.inherent_likelihood IS NULL THEN NULL ELSE
                 jsonb_build_object('likelihood',v.inherent_likelihood,'impact',v.inherent_impact) END,
             'residualScores',CASE WHEN v.residual_likelihood IS NULL THEN NULL ELSE
                 jsonb_build_object('likelihood',v.residual_likelihood,'impact',v.residual_impact) END,
             'treatment',v.risk_treatment) AS risk,
         certificate.certificate_name,certificate.certificate_expires_on,
         {certificate_state} AS certificate_state,
         COALESCE(certificate.certificate_documented,false) AS certificate_documented,
         v.revised_by_member_id,{reviser} AS revised_by,v.revised_at,
         created.created_by_member_id,created.created_at,
         {public_signals} AS public_signals",
        owner = owner_json("v.workspace_id", "v.owner_member_id", &OPENS_VENDORS.holder_sql("v.workspace_id", "v.owner_member_id")),
        approver = person_json("v.workspace_id", "v.approved_by_member_id"),
        reviser = person_json("v.workspace_id", "v.revised_by_member_id"),
        review_state = attention::review_state("v", due),
        certificate_state = attention::certificate_state("v", "certificate", due),
        public_signals = super::public_signals::summary_sql("v"),
    )
}

/// SQL joins every `vendor_fields` query needs after `FROM <revisions> v`.
pub(super) fn vendor_joins() -> String {
    format!(
        "JOIN vendors created ON (created.workspace_id,created.id)=(v.workspace_id,v.vendor_id) {}",
        attention::LATEST_CERTIFICATE
    )
}

/// How the signed-in member may use the vendor register.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Reader {
    Operator,
    /// Reads only vendors selected in one of their open audit engagements.
    Reviewer,
}

/// The signed-in member using the vendor register, as the route admitted them: operators and
/// approvers read every vendor of the workspace (writes are restricted by the route guard);
/// reviewers read the vendors their open audit engagements select. Any other role is refused, even
/// where a route admits it.
pub(super) async fn vendor_member(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Member, Reader), AppError> {
    let (tx, member) = access::guard(state, headers).await?;
    let reader = if member.reads_workspace_vendors() {
        Reader::Operator
    } else if member.is_reviewer() {
        Reader::Reviewer
    } else {
        return Err(wrong_role_error());
    };
    Ok((tx, member, reader))
}

/// SQL predicate: the engagement of row `source` (its `workspace_id` and `engagement_id`) is open
/// to its audit team, as `team_open!` defines it, and the member at `reviewer` is still on that
/// team. Each engagement is judged on its own.
pub(super) fn reviewed_by(source: &str, reviewer: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM audit_engagements engagement
            JOIN audit_engagement_reviewers reviewer
              ON (reviewer.workspace_id,reviewer.engagement_id)=(engagement.workspace_id,engagement.id)
            WHERE (engagement.workspace_id,engagement.id)=({source}.workspace_id,{source}.engagement_id)
              AND {open} AND reviewer.member_id={reviewer} AND reviewer.removed_at IS NULL
        )",
        open = team_open!(engagement),
    )
}

/// SQL predicate: vendor `v` is selected in an open engagement the member at `reviewer` reviews.
pub fn selected_for(reviewer: &str) -> String {
    format!(
        "EXISTS (
            SELECT 1 FROM audit_engagement_vendors selected
            WHERE (selected.workspace_id,selected.vendor_id)=(v.workspace_id,v.vendor_id)
              AND {open}
        )",
        open = reviewed_by("selected", reviewer),
    )
}

/// The vendor in the member's workspace, readable by this reader. Another workspace's vendor, and
/// for a reviewer a vendor no open engagement of theirs selects, is reported exactly like a
/// missing one.
pub(super) async fn readable_vendor(
    connection: &mut PgConnection,
    member: &Member,
    reader: Reader,
    id: i64,
) -> Result<(), AppError> {
    let selected = sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM vendor_current v WHERE (v.workspace_id,v.vendor_id)=($1,$2)",
        selected_for("$3")
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if reader == Reader::Reviewer && !selected {
        return Err(not_found());
    }
    Ok(())
}

/// Up to one page of the vendor's revisions older than `before`, newest first, and the cursor
/// of the next page.
pub(super) async fn revision_page(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    before: Option<i32>,
    due: Option<i32>,
) -> Result<(Vec<Vendor>, Option<String>), AppError> {
    let mut revisions = sqlx::query_as::<_, Vendor>(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM vendor_revisions v {joins}
         WHERE (v.workspace_id,v.vendor_id)=($1,$2) AND ($3::integer IS NULL OR v.revision<$3)
         ORDER BY v.revision DESC LIMIT $4",
        vendor_fields("$5", member),
        joins = vendor_joins()
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(due)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if revisions.len() > PAGE_SIZE {
        revisions.truncate(PAGE_SIZE);
        revisions.last().map(|vendor| vendor.revision.to_string())
    } else {
        None
    };
    Ok((revisions, next_before))
}

pub(super) async fn current(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    due: Option<i32>,
) -> Result<Vendor, AppError> {
    at_revision(connection, member, id, None, due).await
}

pub(super) async fn at_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: Option<i32>,
    due: Option<i32>,
) -> Result<Vendor, AppError> {
    sqlx::query_as::<_, Vendor>(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM vendor_revisions v {joins}
         WHERE (v.workspace_id,v.vendor_id)=($1,$2) AND ($3::integer IS NULL OR v.revision=$3)
         ORDER BY v.revision DESC LIMIT 1",
        vendor_fields("$4", member),
        joins = vendor_joins()
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .bind(due)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

/// The operator allowed to change vendors, refused before the request body is examined.
pub(super) async fn writer(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Member), AppError> {
    let (tx, member, _) = vendor_member(state, headers).await?;
    Ok((tx, member))
}

/// Today's date in UTC on the database clock.
pub(crate) async fn today(connection: &mut PgConnection) -> Result<NaiveDate, AppError> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}
