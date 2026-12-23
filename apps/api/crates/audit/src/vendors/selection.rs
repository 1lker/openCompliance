//! Vendors selected for an audit engagement. The engagement's reviewer reads only these.

use sqlx::PgConnection;

use super::{Vendor, current, reviews, revision_page};
use crate::{
    AppError, ErrorCode,
    access::{Member, Role},
    errors, people,
    validation::positive_id,
};

/// A vendor with every review and revision, as an audit handoff package carries it: no contacts,
/// no linked risks, and people named without their membership status.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VendorForHandoff {
    vendor: Vendor,
    /// Newest first.
    reviews: Vec<reviews::VendorReview>,
    /// Newest first.
    revisions: Vec<Vendor>,
}

impl VendorForHandoff {
    pub(crate) fn name(&self) -> &str {
        self.vendor.name()
    }
}

/// Reads vendor `id` for a handoff package. The caller has checked that the engagement selects
/// it. `packaged` gives the file name of a document version the package carries.
pub(crate) async fn for_handoff(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    packaged: impl Fn(&str, i32) -> Option<String>,
) -> Result<VendorForHandoff, AppError> {
    let mut vendor = current(connection, member, id, None)
        .await?
        .without_contacts();
    let mut revisions = Vec::new();
    let mut before = None;
    loop {
        let (page, next) = revision_page(connection, member, id, before, None).await?;
        revisions.extend(page.into_iter().map(Vendor::without_contacts));
        match next {
            Some(next) => before = Some(next.parse().map_err(|_| errors::invalid())?),
            None => break,
        }
    }
    let mut reviews = reviews::for_handoff(connection, &member.workspace_id, id).await?;
    for review in &mut reviews {
        review.keep_documents(&packaged);
    }
    people::as_seen_by(Role::Reviewer, [&mut vendor]);
    people::as_seen_by(Role::Reviewer, &mut revisions);
    people::as_seen_by(Role::Reviewer, &mut reviews);
    Ok(VendorForHandoff {
        vendor,
        reviews,
        revisions,
    })
}

/// Whether every ID is a vendor ID in canonical form.
pub(crate) fn valid(vendor_ids: &[String]) -> bool {
    vendor_ids.iter().all(|id| positive_id(id).is_ok())
}

/// Selects the vendors for the engagement. Returns false, selecting nothing, when any vendor is
/// not in the workspace.
pub(crate) async fn attach(
    connection: &mut PgConnection,
    workspace_id: &str,
    engagement_id: &str,
    vendor_ids: &[String],
) -> Result<bool, AppError> {
    if vendor_ids.is_empty() {
        return Ok(true);
    }
    let ids = vendor_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    let tombstoned_docs: Vec<bool> = sqlx::query_scalar(
        "SELECT v.tombstoned_at IS NOT NULL
         FROM evidence_document_versions v
         WHERE v.workspace_id = $1
           AND (v.document_id, v.version) IN (
               SELECT vr.report_document_id, vr.report_version
               FROM vendor_reviews vr
               WHERE vr.workspace_id = $1 AND vr.vendor_id = ANY($2)
                 AND vr.report_document_id IS NOT NULL AND vr.report_version IS NOT NULL
               UNION
               SELECT vr.questionnaire_document_id, vr.questionnaire_version
               FROM vendor_reviews vr
               WHERE vr.workspace_id = $1 AND vr.vendor_id = ANY($2)
                 AND vr.questionnaire_document_id IS NOT NULL AND vr.questionnaire_version IS NOT NULL
               UNION
               SELECT vr.certificate_document_id, vr.certificate_version
               FROM vendor_reviews vr
               WHERE vr.workspace_id = $1 AND vr.vendor_id = ANY($2)
                 AND vr.certificate_document_id IS NOT NULL AND vr.certificate_version IS NOT NULL
           )
         ORDER BY v.document_id ASC, v.version ASC
         FOR SHARE OF v",
    )
    .bind(workspace_id)
    .bind(&ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if tombstoned_docs.into_iter().any(|tombstoned| tombstoned) {
        return Err(errors::conflict(ErrorCode::EvidenceTombstoned));
    }
    let inserted = sqlx::query(
        "INSERT INTO audit_engagement_vendors (workspace_id,engagement_id,vendor_id)
         SELECT $1,$2,vendor.id FROM vendors vendor WHERE vendor.workspace_id=$1 AND vendor.id=ANY($3)",
    )
    .bind(workspace_id)
    .bind(engagement_id)
    .bind(&ids)
    .execute(connection)
    .await
    .map_err(errors::database_input)?
    .rows_affected();
    Ok(inserted == ids.len() as u64)
}

/// The vendor IDs selected for the engagement, at most `limit`.
pub(crate) async fn selected(
    connection: &mut PgConnection,
    workspace_id: &str,
    engagement_id: &str,
    limit: i64,
) -> Result<Vec<String>, AppError> {
    sqlx::query_scalar(
        "SELECT vendor_id::text FROM audit_engagement_vendors
         WHERE workspace_id=$1 AND engagement_id=$2 ORDER BY vendor_id LIMIT $3",
    )
    .bind(workspace_id)
    .bind(engagement_id)
    .bind(limit)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}
