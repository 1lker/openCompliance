use axum::{Extension, Json, http::StatusCode};
use chrono::NaiveDate;
use sqlx::{PgConnection, Postgres, Transaction};

use super::{
    DRAFT_COLUMNS, Draft, VendorChange, VendorResponse, VendorRevisionBinding, at_revision,
    due_soon_days, signal_schedule::follow_website, today,
};
use crate::{
    AppError, ErrorCode,
    access::{self, Member, Role},
    config::DueSoonWindow,
    errors::{self, conflict, invalid, not_found},
    notices,
    route_guard::READ_VENDORS,
    validation::positive_id,
};

/// The vendor row is locked before taking the people-record lifecycle and rule
/// locks. Only list replacement, offboarding and reopening can change liveness.
async fn revision_contacts(
    connection: &mut PgConnection,
    workspace_id: &str,
    id: i64,
    change: VendorChange,
    draft: &Draft,
) -> Result<Vec<i64>, AppError> {
    use crate::evidence_retention::{EvidenceRetentionClass::PeopleRecords, engine};

    if draft.contacts.is_none() && !matches!(change, VendorChange::Ended | VendorChange::Reopened) {
        return Ok(draft.contact_ids.clone());
    }
    engine::lock_lifecycle_shared(connection, workspace_id, PeopleRecords)
        .await
        .map_err(errors::database_unavailable)?;
    engine::lock_rule_shared(connection, workspace_id, &[PeopleRecords])
        .await
        .map_err(errors::database_unavailable)?;

    let contact_ids = if let Some(contacts) = &draft.contacts {
        sqlx::query_scalar::<_, i64>(
            "WITH requested AS (
                 SELECT value AS details, ordinality FROM jsonb_array_elements($3) WITH ORDINALITY
             ), existing AS (
                 SELECT id, details FROM vendor_contacts
                 WHERE workspace_id = $1 AND vendor_id = $2
             ), added AS (
                 INSERT INTO vendor_contacts (workspace_id,vendor_id,details)
                 SELECT $1,$2,r.details
                 FROM (SELECT details FROM requested EXCEPT SELECT details FROM existing) r
                 RETURNING id,details
             )
             SELECT c.id FROM requested r
             JOIN (SELECT * FROM existing UNION ALL SELECT * FROM added) c USING (details)
             ORDER BY r.ordinality",
        )
        .bind(workspace_id)
        .bind(id)
        .bind(sqlx::types::Json(contacts))
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_input)?
    } else {
        draft.contact_ids.clone()
    };

    // Keep the IDs on the ended revision for history. Only transitions change
    // the anchor, so an already removed contact never gets extra time.
    let live: &[i64] = if change == VendorChange::Ended {
        &[]
    } else {
        &contact_ids
    };
    sqlx::query(
        "UPDATE vendor_contacts
         SET inactive_at = CASE WHEN id = ANY($3) THEN NULL ELSE statement_timestamp() END,
             retention_due_at = CASE WHEN id = ANY($3) THEN NULL ELSE
                 statement_timestamp() + make_interval(days => (
                     SELECT retention_days FROM evidence_retention_rules
                     WHERE workspace_id = $1 AND evidence_class = 'people_records'
                 )) END
         WHERE workspace_id = $1 AND vendor_id = $2
           AND (id = ANY($3) OR id = ANY($4))
           AND (inactive_at IS NULL) IS DISTINCT FROM (id = ANY($3))",
    )
    .bind(workspace_id)
    .bind(id)
    .bind(live)
    .bind(&draft.contact_ids)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(contact_ids)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn insert_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
    change: VendorChange,
    draft: &Draft,
    reopen_reason: Option<&str>,
    request_id: &str,
    digest: &[u8; 32],
) -> Result<(), AppError> {
    let contact_ids =
        revision_contacts(connection, &member.workspace_id, id, change, draft).await?;
    follow_website(
        connection,
        &member.workspace_id,
        id,
        draft.website.as_deref(),
    )
    .await?;
    let previous_owner: Option<String> = sqlx::query_scalar(
        "SELECT owner_member_id FROM vendor_current WHERE workspace_id = $1 AND vendor_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO vendor_revisions (workspace_id,vendor_id,revision,change,{DRAFT_COLUMNS},
             reopen_reason,revised_by_member_id,request_id,request_digest)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,
                 $23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,$37,$38,$39,$40,
                 $41,$42,$43,$44,$45)"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .bind(change)
    .bind(&draft.name)
    .bind(&draft.service)
    .bind(&draft.owner_member_id)
    .bind(draft.data_shared)
    .bind(draft.processing_role)
    .bind(&draft.country)
    .bind(&draft.contract_reference)
    .bind(draft.contract_signed_on)
    .bind(&draft.dpa_reference)
    .bind(draft.dpa_signed_on)
    .bind(draft.status)
    .bind(draft.tier)
    .bind(draft.tier_answers.as_ref().map(sqlx::types::Json))
    .bind(draft.tier_assessed_on)
    .bind(draft.last_reviewed_on)
    .bind(draft.next_review_on)
    .bind(&draft.approved_by_member_id)
    .bind(draft.approved_on)
    .bind(&draft.approval_conditions)
    .bind(&draft.dpa_exemption_reason)
    .bind(draft.ended_on)
    .bind(draft.data_disposition)
    .bind(&draft.disposition_confirmation)
    .bind(&draft.legal_entity)
    .bind(&draft.website)
    .bind(&draft.trust_page_url)
    .bind(&draft.security_page_url)
    .bind(&draft.dpa_url)
    .bind(&draft.subprocessors_url)
    .bind(contact_ids)
    .bind(draft.inherent_risk)
    .bind(draft.residual_risk)
    .bind(draft.inherent_likelihood)
    .bind(draft.inherent_impact)
    .bind(draft.residual_likelihood)
    .bind(draft.residual_impact)
    .bind(draft.risk_treatment)
    .bind(reopen_reason)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(digest.as_slice())
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    if previous_owner.as_deref() != Some(draft.owner_member_id.as_str()) {
        tell_owner(connection, member, id, &draft.name, &draft.owner_member_id).await?;
    }
    Ok(())
}

/// Tells the member who became the owner of the vendor.
pub async fn tell_owner(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    name: &str,
    owner: &str,
) -> Result<(), AppError> {
    notices::became_owner(
        connection,
        notices::Change {
            workspace: &member.workspace_id,
            actor: Some(&member.member_id),
            kind: "vendor",
            id: &id.to_string(),
            title: name,
            link: &format!("/vendors?vendor={id}"),
        },
        owner,
        READ_VENDORS,
    )
    .await
    .map_err(errors::database_unavailable)
}

/// A revision write after authorization: either the replay of an identical earlier request, or
/// the locked current revision to change.
pub(super) enum Revise {
    Replayed(i32),
    Current(Box<Draft>, i32),
}

/// Locks the vendor, replays an identical request, and refuses a stale expected revision.
pub(super) async fn begin_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    binding: &VendorRevisionBinding,
    digest: &[u8; 32],
) -> Result<Revise, AppError> {
    binding.binding.bind(member)?;
    if binding.expected_revision < 1 {
        return Err(invalid());
    }
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM vendors WHERE (workspace_id,id)=($1,$2) FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let saved = sqlx::query_as::<_, (i32, Vec<u8>)>(
        "SELECT revision,request_digest FROM vendor_revisions
         WHERE (workspace_id,vendor_id,revised_by_member_id,request_id)=($1,$2,$3,$4)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&binding.binding.request_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((revision, saved)) = saved {
        if saved != digest || revision - 1 != binding.expected_revision {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        return Ok(Revise::Replayed(revision));
    }
    let revision = sqlx::query_scalar::<_, i32>(
        "SELECT revision FROM vendor_current WHERE (workspace_id,vendor_id)=($1,$2)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if revision != binding.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let draft = sqlx::query_as::<_, Draft>(sqlx::AssertSqlSafe(format!(
        "SELECT {DRAFT_COLUMNS} FROM vendor_revisions WHERE (workspace_id,vendor_id,revision)=($1,$2,$3)"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(Revise::Current(Box::new(draft), revision))
}

/// One vendor change as requested: the revision it was made against and its replay digest.
pub(super) struct Change<'a> {
    pub(super) binding: &'a VendorRevisionBinding,
    pub(super) digest: [u8; 32],
    pub(super) kind: VendorChange,
    pub(super) reopen_reason: Option<&'a str>,
    pub(super) require_active_owner: bool,
    /// The starter catalog vendor this change links the vendor to, when it links one.
    pub(super) catalog_vendor_id: Option<&'a str>,
}

/// Whether another vendor still on the register is linked to the catalog vendor.
pub(super) async fn catalog_vendor_taken(
    tx: &mut Transaction<'static, Postgres>,
    member: &Member,
    id: i64,
    catalog_vendor_id: &str,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM vendors other
             WHERE other.workspace_id = $1 AND other.id <> $2 AND other.catalog_vendor_id = $3
               AND (SELECT r.status FROM vendor_revisions r
                    WHERE (r.workspace_id, r.vendor_id) = (other.workspace_id, other.id)
                    ORDER BY r.revision DESC LIMIT 1) <> 'ended')",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(catalog_vendor_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(errors::database_unavailable)
}

/// Links a vendor added by hand to a starter catalog vendor. A vendor already linked keeps its
/// link, and a catalog vendor another vendor still on the register is linked to is refused.
async fn link_catalog_vendor(
    tx: &mut Transaction<'static, Postgres>,
    member: &Member,
    id: i64,
    catalog_vendor_id: &str,
) -> Result<(), AppError> {
    if catalog_vendor_taken(tx, member, id, catalog_vendor_id).await? {
        return Err(conflict(ErrorCode::Conflict));
    }
    sqlx::query(
        "UPDATE vendors SET catalog_vendor_id = $3
         WHERE workspace_id = $1 AND id = $2 AND catalog_vendor_id IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(catalog_vendor_id)
    .execute(&mut **tx)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// Runs one vendor change for an authorized operator: replay, stale check, the change itself,
/// the rules, and the new revision, in one transaction.
pub(super) async fn revise(
    (mut tx, member): (Transaction<'static, Postgres>, Member),
    window: Option<Extension<DueSoonWindow>>,
    id: &str,
    change: Change<'_>,
    apply: impl FnOnce(Draft, NaiveDate, &Member) -> Result<Draft, AppError>,
) -> Result<(StatusCode, Json<VendorResponse>), AppError> {
    let id = positive_id(id)?;
    let due = due_soon_days(window);
    let (status, revision) =
        match begin_revision(&mut tx, &member, id, change.binding, &change.digest).await? {
            Revise::Replayed(revision) => (StatusCode::OK, revision),
            Revise::Current(draft, current) => {
                let today = today(&mut tx).await?;
                let before = (*draft).clone();
                let next = apply(*draft, today, &member)?.settle(Some(&before), today)?;
                // Verify the owner is an active workspace operator whenever the change sets or
                // changes the owner; transitions that preserve the existing owner (such as
                // reopening an ended vendor whose prior owner left) keep the historical owner
                // so operators can reopen and reassign ownership.
                if change.require_active_owner || next.owner_member_id != before.owner_member_id {
                    access::require_workspace_role(
                        &mut tx,
                        &member.workspace_id,
                        &next.owner_member_id,
                        Role::Operator,
                    )
                    .await?;
                }
                let revision = current
                    .checked_add(1)
                    .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
                insert_revision(
                    &mut tx,
                    &member,
                    id,
                    revision,
                    change.kind,
                    &next,
                    change.reopen_reason,
                    &change.binding.binding.request_id,
                    &change.digest,
                )
                .await?;
                if let Some(catalog_vendor_id) = change.catalog_vendor_id {
                    link_catalog_vendor(&mut tx, &member, id, catalog_vendor_id).await?;
                }
                if let (Some(tier), Some(data_shared)) = (next.tier, next.data_shared)
                    && (next.data_shared != before.data_shared
                        || next.tier != before.tier
                        || next.tier_answers != before.tier_answers)
                {
                    super::questionnaire_draft::prune_stored_drafts_for_vendor(
                        &mut tx,
                        &member.workspace_id,
                        id,
                        tier,
                        data_shared,
                        next.tier_answers.as_ref(),
                    )
                    .await?;
                }
                (StatusCode::CREATED, revision)
            }
        };
    let vendor = at_revision(&mut tx, &member, id, Some(revision), due).await?;
    open_compliance_core::route_guard::record_writes::finish(&mut tx, &vendor.id, vendor.revision)
        .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(VendorResponse {
            access: member,
            vendor,
        }),
    ))
}
