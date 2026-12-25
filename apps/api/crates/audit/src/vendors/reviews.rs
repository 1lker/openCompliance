//! Vendor reviews: what was examined (received document versions from the library and a
//! certificate with its expiry), the decision, and findings linked to risks.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use open_compliance_core::installation_identity;
use open_compliance_email_domain::public_signals::PublicSignalReader;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    Change, ExaminedKind, Revise, Vendor, VendorChange, VendorRevisionBinding, at_revision,
    begin_revision, due_soon_days, insert_revision,
    public_signals::{self, ReviewSignals},
    request_digest, tiering, today, writer,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, RiskReadScope},
    audit_engagement::team_open,
    config::DueSoonWindow,
    control_register::PAGE_SIZE,
    errors::{self, conflict, invalid, not_found},
    evidence_documents::{NamesDocuments, names_as_seen_by, require_nameable},
    limits::{TEXT_MAX, TITLE_MAX},
    people::{NamesPeople, PersonRef, person_json},
    remediation_tasks::store::{FindingRemediation, finding_remediation_json},
    validation::{optional_text, positive_id, text},
};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "vendor_review_decision", rename_all = "snake_case")]
pub(crate) enum VendorReviewDecision {
    Continue,
    ContinueWithConditions,
    EndRelationship,
}

/// One version of a document in the document library.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DocumentVersionRef {
    document_id: String,
    version: i32,
}

impl DocumentVersionRef {
    pub(super) fn ids(&self) -> Result<(i64, i32), AppError> {
        if self.version < 1 {
            return Err(invalid());
        }
        Ok((positive_id(&self.document_id)?, self.version))
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CertificateInput {
    /// Certificate name, such as the standard and certifying body, up to 160 characters.
    name: String,
    expires_on: NaiveDate,
    /// The certificate's document version; without it the certificate does not count towards
    /// what the tier requires a review to examine.
    #[serde(default)]
    document: Option<DocumentVersionRef>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FindingInput {
    /// Up to 160 characters.
    title: String,
    #[serde(default)]
    description: Option<String>,
    /// Risk in the risk register this finding feeds.
    #[serde(default)]
    risk_id: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordVendorReview {
    #[serde(flatten)]
    revision: VendorRevisionBinding,
    reviewed_on: NaiveDate,
    /// Received report version, such as an assurance report.
    #[serde(default)]
    report: Option<DocumentVersionRef>,
    /// Completed questionnaire version.
    #[serde(default)]
    questionnaire: Option<DocumentVersionRef>,
    /// When true, records the submitting member's saved in-app review questionnaire draft answers
    /// on this review and counts them as examined questionnaire evidence when non-empty.
    #[serde(default)]
    use_questionnaire_draft: bool,
    #[serde(default)]
    certificate: Option<CertificateInput>,
    decision: VendorReviewDecision,
    /// Up to 2,000 characters.
    #[serde(default)]
    notes: Option<String>,
    /// Findings of the review; the request body limit bounds how many fit.
    #[serde(default)]
    findings: Vec<FindingInput>,
}

impl RecordVendorReview {
    fn normalize(&mut self) -> Result<(), AppError> {
        self.notes = optional_text(self.notes.as_deref(), TEXT_MAX)?;
        if let Some(certificate) = &mut self.certificate {
            certificate.name = text(&certificate.name, TITLE_MAX)?;
            if !(1..=9999).contains(&certificate.expires_on.year()) {
                return Err(invalid());
            }
        }
        if !(1..=9999).contains(&self.reviewed_on.year()) {
            return Err(invalid());
        }
        for finding in &mut self.findings {
            finding.title = text(&finding.title, TITLE_MAX)?;
            finding.description = optional_text(finding.description.as_deref(), TEXT_MAX)?;
            if let Some(risk) = &finding.risk_id {
                positive_id(risk)?;
            }
        }
        for document in self.documents() {
            document.ids()?;
        }
        Ok(())
    }

    fn documents(&self) -> impl Iterator<Item = &DocumentVersionRef> {
        self.report.iter().chain(self.questionnaire.iter()).chain(
            self.certificate
                .iter()
                .filter_map(|certificate| certificate.document.as_ref()),
        )
    }

    /// What the review examined towards its tier's required contents. A certificate counts only
    /// with its document version; a typed name alone is a note.
    fn examined(&self) -> Vec<ExaminedKind> {
        [
            self.report.as_ref().map(|_| ExaminedKind::Report),
            self.questionnaire
                .as_ref()
                .map(|_| ExaminedKind::Questionnaire),
            self.certificate
                .as_ref()
                .and_then(|certificate| certificate.document.as_ref())
                .map(|_| ExaminedKind::Certificate),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ExaminedDocument {
    document_id: String,
    version: i32,
    /// Absent when the member may not open the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    title: Option<String>,
    /// Absent when the member may not open the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    file_name: Option<String>,
    /// The name of the API token the examined version was uploaded through; absent when a member
    /// uploaded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    uploaded_through: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VendorCertificate {
    name: String,
    expires_on: NaiveDate,
    #[schema(required = true)]
    document: Option<ExaminedDocument>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VendorFinding {
    id: String,
    title: String,
    #[schema(required = true)]
    description: Option<String>,
    /// Linked risk; null when none, or when the reader cannot open the risk register.
    #[schema(required = true)]
    risk_id: Option<String>,
    #[schema(required = true)]
    risk_title: Option<String>,
    /// The remediation task opened from the finding; null while none is.
    #[schema(required = true)]
    remediation: Option<FindingRemediation>,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VendorReview {
    id: String,
    vendor_id: String,
    /// The vendor revision the review recorded.
    vendor_revision: i32,
    reviewed_on: NaiveDate,
    reviewer_member_id: String,
    /// The reviewer by display name.
    #[sqlx(json)]
    reviewer: PersonRef,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    report: Option<ExaminedDocument>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    questionnaire: Option<ExaminedDocument>,
    /// Number of in-app review questionnaire answers recorded with this review; 0 when none.
    #[schema(required = false)]
    questionnaire_answer_count: i32,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    certificate: Option<VendorCertificate>,
    /// Examined document versions left out above because they are not shared with an open
    /// engagement of the reviewer reading; always 0 for operators.
    documents_not_shared: i32,
    decision: VendorReviewDecision,
    #[schema(required = true)]
    decision_notes: Option<String>,
    /// What the vendor's public signals showed when the review was recorded, after its listed
    /// domains were read again; null when it listed none, or for a review recorded before
    /// reviews kept them.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    public_signals: Option<ReviewSignals>,
    #[sqlx(json)]
    findings: Vec<VendorFinding>,
    recorded_at: DateTime<Utc>,
}

impl ExaminedDocument {
    pub(super) fn names(&mut self) -> [&mut Option<String>; 2] {
        [&mut self.title, &mut self.file_name]
    }
}

impl NamesDocuments for VendorReview {
    const APPROVAL_OPENS: bool = true;

    fn document_names(&mut self) -> Vec<&mut Option<String>> {
        let certificate = self
            .certificate
            .as_mut()
            .and_then(|held| held.document.as_mut());
        [
            self.report.as_mut(),
            self.questionnaire.as_mut(),
            certificate,
        ]
        .into_iter()
        .flatten()
        .flat_map(ExaminedDocument::names)
        .collect()
    }
}

impl NamesPeople for VendorReview {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let owners = self
            .findings
            .iter_mut()
            .filter_map(|finding| finding.remediation.as_mut())
            .flat_map(NamesPeople::people);
        std::iter::once(&mut self.reviewer).chain(owners).collect()
    }
}

#[derive(Serialize, ToSchema)]
pub struct VendorReviewResponse {
    access: Member,
    vendor: Vendor,
    review: VendorReview,
}

/// The document versions a review can examine, by the prefix of their columns.
const EXAMINED: [&str; 3] = ["report", "questionnaire", "certificate"];

/// SQL predicate: the examined document version `prefix` of review `r` is shown to the reader.
/// An operator (`operator` true) sees every one; a reviewer (member at `reader`) sees one only
/// while it is pinned, not withdrawn, and (when restricted) backed by an active redacted
/// derivative in an open engagement they review.
fn shown(prefix: &str, operator: &str, reader: &str) -> String {
    format!(
        "({operator} OR EXISTS (
            SELECT 1 FROM audit_engagement_document_versions pinned
            JOIN audit_engagements engagement
              ON (engagement.workspace_id,engagement.id)=(pinned.workspace_id,pinned.engagement_id)
            JOIN audit_engagement_reviewers reviewer
              ON (reviewer.workspace_id,reviewer.engagement_id)=(engagement.workspace_id,engagement.id)
            WHERE (pinned.workspace_id,pinned.document_id,pinned.document_version)
                  =(r.workspace_id,r.{prefix}_document_id,r.{prefix}_version)
              AND pinned.withdrawn_at IS NULL
              AND {open}
              AND reviewer.member_id={reader}
              AND reviewer.removed_at IS NULL
              AND (
                  NOT ('document_versions' = ANY(engagement.restricted_export_classes)
                       OR pinned.redaction_id IS NOT NULL)
                  OR EXISTS (
                      SELECT 1 FROM evidence_redactions red
                      WHERE red.workspace_id = pinned.workspace_id
                        AND red.target_kind = 'document_version'
                        AND red.document_id = pinned.document_id
                        AND red.document_version = pinned.document_version
                        AND red.tombstoned_at IS NULL
                        AND (pinned.redaction_id IS NULL OR red.id = pinned.redaction_id)
                  )
              )
        ))",
        open = team_open!(engagement),
    )
}

/// SQL: the examined document version whose columns start with `prefix`, as JSON, or NULL when
/// there is none or it is not shown to the reader. On restricted engagements, substitutes the
/// redacted derivative file name for reviewers.
fn examined(prefix: &str, operator: &str, reader: &str) -> String {
    format!(
        "(SELECT jsonb_strip_nulls(jsonb_build_object(
              'documentId',d.id::text,'version',dv.version,'title',d.title,
              'fileName',CASE WHEN {operator} THEN dv.file_name
                              ELSE COALESCE(red_meta.redacted_file_name, dv.file_name) END,
              'uploadedThrough',(SELECT token.name FROM api_tokens token
                                 WHERE (token.workspace_id,token.id)=(dv.workspace_id,dv.api_token_id))
          ))
          FROM evidence_documents d
          JOIN evidence_document_versions dv ON (dv.workspace_id,dv.document_id)=(d.workspace_id,d.id)
          LEFT JOIN LATERAL (
              SELECT red.redacted_file_name
              FROM audit_engagement_document_versions pinned
              JOIN audit_engagements engagement
                ON (engagement.workspace_id,engagement.id)=(pinned.workspace_id,pinned.engagement_id)
              JOIN audit_engagement_reviewers reviewer
                ON (reviewer.workspace_id,reviewer.engagement_id)=(engagement.workspace_id,engagement.id)
              JOIN evidence_redactions red
                ON red.workspace_id = pinned.workspace_id
               AND red.target_kind = 'document_version'
               AND red.document_id = pinned.document_id
               AND red.document_version = pinned.document_version
               AND red.tombstoned_at IS NULL
               AND (pinned.redaction_id IS NULL OR red.id = pinned.redaction_id)
              WHERE (pinned.workspace_id,pinned.document_id,pinned.document_version)
                    =(dv.workspace_id,dv.document_id,dv.version)
                AND pinned.withdrawn_at IS NULL
                AND {open}
                AND reviewer.member_id={reader}
                AND reviewer.removed_at IS NULL
                AND ('document_versions' = ANY(engagement.restricted_export_classes)
                     OR pinned.redaction_id IS NOT NULL)
              ORDER BY red.id DESC
              LIMIT 1
          ) red_meta ON NOT ({operator})
          WHERE (d.workspace_id,d.id,dv.version)=(r.workspace_id,r.{prefix}_document_id,r.{prefix}_version)
            AND {shown})",
        open = team_open!(engagement),
        shown = shown(prefix, operator, reader),
    )
}

/// SQL binds scoping finding risk links to the reader's `RiskReadScope`:
/// `(reads_all_workspace_risks, risk_owner_member_id, include_acceptance_bearing_risks)`.
fn risk_read_binds(member: &Member) -> (bool, Option<&str>, bool) {
    match member.risk_read_scope() {
        Ok(RiskReadScope::Workspace) => (true, None, false),
        Ok(RiskReadScope::OwnedOrAcceptance(owner)) => (false, Some(owner), true),
        Ok(RiskReadScope::Owned(owner)) => (false, Some(owner), false),
        Err(_) => (false, None, false),
    }
}

/// SQL selecting reviews `r` for a reader. `operator` (a placeholder) is true for a member who
/// reads workspace vendor documents; `reader` is the placeholder of the reading member;
/// `all_risks`, `risk_owner`, and `risk_acceptances` scope finding risk links to the reader's
/// `RiskReadScope`.
fn review_fields(
    operator: &str,
    reader: &str,
    all_risks: &str,
    risk_owner: &str,
    risk_acceptances: &str,
) -> String {
    let not_shared = EXAMINED
        .map(|prefix| {
            format!(
                "(r.{prefix}_document_id IS NOT NULL AND NOT {})::int",
                shown(prefix, operator, reader)
            )
        })
        .join("+");
    let risk_visible = format!(
        "(f.risk_id IS NOT NULL AND (
            {all_risks}
            OR ({risk_owner}::text IS NOT NULL AND risk_head.owner_member_id = {risk_owner})
            OR ({risk_acceptances} AND EXISTS (
                SELECT 1 FROM program_risk_acceptances acceptance
                WHERE (acceptance.workspace_id, acceptance.risk_id) = (f.workspace_id, f.risk_id)
            ))
        ))"
    );
    format!(
        "r.id::text AS id,r.vendor_id::text AS vendor_id,r.vendor_revision,r.reviewed_on,r.reviewer_member_id,
         {reviewer} AS reviewer,
         {report} AS report,{questionnaire} AS questionnaire,
         CASE WHEN r.questionnaire_answers IS NULL THEN 0
              ELSE (SELECT count(*)::int FROM jsonb_object_keys(r.questionnaire_answers))
         END AS questionnaire_answer_count,
         CASE WHEN r.certificate_name IS NULL THEN NULL ELSE jsonb_build_object(
             'name',r.certificate_name,'expiresOn',r.certificate_expires_on,'document',{certificate}
         ) END AS certificate,
         {not_shared} AS documents_not_shared,
         r.decision,r.decision_notes,r.public_signals,
         COALESCE((
             SELECT jsonb_agg(jsonb_build_object(
                 'id',f.id::text,'title',f.title,'description',f.description,
                 'riskId',CASE WHEN {risk_visible} THEN f.risk_id::text END,
                 'riskTitle',CASE WHEN {risk_visible} THEN risk_head.title END,
                 'remediation',{remediation}
             ) ORDER BY f.id)
             FROM vendor_findings f
             LEFT JOIN LATERAL (
                 SELECT snapshot.title, snapshot.owner_member_id
                 FROM program_risk_snapshots snapshot
                 WHERE (snapshot.workspace_id, snapshot.risk_id) = (f.workspace_id, f.risk_id)
                 ORDER BY snapshot.revision DESC LIMIT 1
             ) risk_head ON f.risk_id IS NOT NULL
             WHERE (f.workspace_id, f.review_id) = (r.workspace_id, r.id)
         ),'[]'::jsonb) AS findings,
         revision.revised_at AS recorded_at",
        reviewer = person_json("r.workspace_id", "r.reviewer_member_id"),
        report = examined("report", operator, reader),
        questionnaire = examined("questionnaire", operator, reader),
        certificate = examined("certificate", operator, reader),
        remediation = finding_remediation_json("f"),
    )
}

const REVIEW_JOIN: &str = "JOIN vendor_revisions revision
    ON (revision.workspace_id,revision.vendor_id,revision.revision)=(r.workspace_id,r.vendor_id,r.vendor_revision)";

/// The latest reviews of a vendor, newest first.
pub(super) async fn latest(
    connection: &mut PgConnection,
    member: &Member,
    vendor_id: i64,
) -> Result<Vec<VendorReview>, AppError> {
    let (all_risks, risk_owner, risk_acceptances) = risk_read_binds(member);
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM vendor_reviews r {REVIEW_JOIN}
         WHERE (r.workspace_id,r.vendor_id)=($1,$2) ORDER BY r.reviewed_on DESC,r.id DESC LIMIT $3",
        review_fields("$4", "$5", "$6", "$7", "$8")
    )))
    .bind(&member.workspace_id)
    .bind(vendor_id)
    .bind(PAGE_SIZE as i64)
    .bind(member.reads_workspace_vendors())
    .bind(&member.member_id)
    .bind(all_risks)
    .bind(risk_owner)
    .bind(risk_acceptances)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Every review of a vendor for a handoff package, newest first. The caller leaves out the
/// documents the package does not carry; linked risks stay out, as reviewers never see them.
pub(super) async fn for_handoff(
    connection: &mut PgConnection,
    workspace_id: &str,
    vendor_id: i64,
) -> Result<Vec<VendorReview>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM vendor_reviews r {REVIEW_JOIN}
         WHERE (r.workspace_id,r.vendor_id)=($1,$2) ORDER BY r.reviewed_on DESC,r.id DESC",
        review_fields("true", "NULL::text", "false", "NULL", "false")
    )))
    .bind(workspace_id)
    .bind(vendor_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

impl VendorReview {
    /// Keeps only the examined documents `packaged` names, under the file name it gives, and
    /// counts the others as not shared.
    pub(super) fn keep_documents(&mut self, packaged: impl Fn(&str, i32) -> Option<String>) {
        let certificate = self.certificate.as_mut().map(|held| &mut held.document);
        for examined in [
            Some(&mut self.report),
            Some(&mut self.questionnaire),
            certificate,
        ]
        .into_iter()
        .flatten()
        {
            let Some(document) = examined else { continue };
            match packaged(&document.document_id, document.version) {
                Some(file_name) => document.file_name = Some(file_name),
                None => {
                    *examined = None;
                    self.documents_not_shared += 1;
                }
            }
        }
    }
}

async fn by_revision(
    connection: &mut PgConnection,
    member: &Member,
    vendor_id: i64,
    revision: i32,
) -> Result<VendorReview, AppError> {
    let (all_risks, risk_owner, risk_acceptances) = risk_read_binds(member);
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM vendor_reviews r {REVIEW_JOIN}
         WHERE (r.workspace_id,r.vendor_id,r.vendor_revision)=($1,$2,$3)",
        review_fields("$4", "$5", "$6", "$7", "$8")
    )))
    .bind(&member.workspace_id)
    .bind(vendor_id)
    .bind(revision)
    .bind(member.reads_workspace_vendors())
    .bind(&member.member_id)
    .bind(all_risks)
    .bind(risk_owner)
    .bind(risk_acceptances)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(|| conflict(ErrorCode::RequestIdReused))
}

/// Checks and holds the documents a member links. Those in `linked` are on the record already, so
/// the member need not be able to open them.
pub(super) async fn lock_versions_ordered(
    connection: &mut PgConnection,
    member: &Member,
    documents: &[Option<&DocumentVersionRef>],
    linked: &[i64],
) -> Result<Vec<Option<(i64, i32)>>, AppError> {
    let parsed: Vec<Option<(i64, i32)>> = documents
        .iter()
        .map(|doc| doc.map(DocumentVersionRef::ids).transpose())
        .collect::<Result<_, _>>()?;
    let mut unique: Vec<(i64, i32)> = parsed.iter().flatten().copied().collect();
    if unique.is_empty() {
        return Ok(parsed);
    }
    unique.sort_unstable();
    unique.dedup();
    crate::evidence_retention::engine::lock_lifecycle_shared(
        &mut *connection,
        &member.workspace_id,
        crate::evidence_retention::EvidenceRetentionClass::UploadedDocuments,
    )
    .await
    .map_err(errors::database_unavailable)?;
    for (id, version) in unique {
        if !linked.contains(&id) {
            require_nameable(&mut *connection, member, id).await?;
        }
        let tombstoned = sqlx::query_scalar::<_, bool>(
            "SELECT tombstoned_at IS NOT NULL FROM evidence_document_versions
             WHERE (workspace_id,document_id,version)=($1,$2,$3) FOR SHARE",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(version)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
        if tombstoned {
            return Err(conflict(ErrorCode::EvidenceTombstoned));
        }
    }
    Ok(parsed)
}

/// Before the vendor's domains are read for a review: the refusals that need no network (a
/// stale revision, an ended vendor, no tier, a future date, missing evidence), so a refused
/// review reads nothing. Returns the domains to read; none for a replayed request.
async fn before_reading(
    state: &AppState,
    headers: &HeaderMap,
    member: &Member,
    id: i64,
    change: &Change<'_>,
    input: &RecordVendorReview,
) -> Result<Vec<public_signals::VendorSignalDomain>, AppError> {
    let mut check = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut check, state, headers, member).await?;
    let listed = match begin_revision(&mut check, member, id, change.binding, &change.digest)
        .await?
    {
        Revise::Replayed(_) => Vec::new(),
        Revise::Current(draft, _) => {
            draft.require_open()?;
            let tier = draft
                .tier
                .ok_or_else(|| conflict(ErrorCode::TierRequired))?;
            if input.reviewed_on > today(&mut check).await? {
                return Err(errors::invalid_code(ErrorCode::ReviewDateInFuture));
            }
            // A saved questionnaire draft may add the questionnaire; the write checks it.
            let mut examined = input.examined();
            if input.use_questionnaire_draft && !examined.contains(&ExaminedKind::Questionnaire) {
                examined.push(ExaminedKind::Questionnaire);
            }
            if !tiering::rule()?.review_complete(tier, &examined) {
                return Err(errors::invalid_code(ErrorCode::ReviewEvidenceRequired));
            }
            public_signals::listed(&mut check, &member.workspace_id, id).await?
        }
    };
    check
        .rollback()
        .await
        .map_err(errors::database_unavailable)?;
    Ok(listed)
}

#[utoipa::path(
    post, path = "/api/vendors/{id}/reviews", operation_id = "recordVendorReview",
    params(("id" = String, Path, description = "Vendor ID")), request_body = RecordVendorReview,
    responses(
        (status = 200, description = "Original review for the exact request", body = VendorReviewResponse),
        (status = 201, description = "VendorReview recorded; the vendor's next review date moves by its tier's interval. The vendor's listed domains not read in the last minute are read again first, except on a restored or drill copy whose collection is paused, and the review keeps what their signals showed", body = VendorReviewResponse),
        (status = 400, description = "Invalid fields, a review date after today (review_date_in_future), or a review that does not examine what the vendor's tier requires (review_evidence_required)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vendor, document version or risk unavailable in this workspace", body = ApiError),
        (status = 409, description = "Expected revision is stale, the vendor has no tier or has ended, or the request ID belongs to a different change", body = ApiError),
        (status = 500, description = "The review could not be stored", body = ApiError)
    )
)]
pub async fn record(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    Path(id): Path<String>,
    reader: Option<Extension<Arc<dyn PublicSignalReader>>>,
    headers: HeaderMap,
    payload: Result<Json<RecordVendorReview>, JsonRejection>,
) -> Result<(StatusCode, Json<VendorReviewResponse>), AppError> {
    // Reading the vendor's domains reaches the network, so it happens before the transaction
    // that writes opens, and that transaction checks it still serves the same member.
    let reading = access::current_member(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.normalize()?;
    let id = positive_id(&id)?;
    let change = Change {
        binding: &input.revision,
        digest: request_digest("review", &input)?,
        kind: VendorChange::Reviewed,
        reopen_reason: None,
        require_active_owner: false,
        catalog_vendor_id: None,
    };
    // A restored or drill copy contacts nobody: its reviews keep the stored reads.
    let is_paused = installation_identity::is_paused(&state.pool)
        .await
        .map_err(errors::database_unavailable)?;
    let fresh = match reader {
        Some(Extension(reader)) if !is_paused => {
            let listed = before_reading(&state, &headers, &reading, id, &change, &input).await?;
            public_signals::read_for_review(&reader, listed).await
        }
        _ => HashMap::new(),
    };
    let (mut tx, member) = writer(&state, &headers).await?;
    access::require_same_member(&mut tx, &state, &headers, &reading).await?;
    let (status, revision) = match begin_revision(
        &mut tx,
        &member,
        id,
        change.binding,
        &change.digest,
    )
    .await?
    {
        Revise::Replayed(revision) => (StatusCode::OK, revision),
        Revise::Current(draft, current) => {
            let before = (*draft).clone();
            let mut draft = *draft;
            draft.require_open()?;
            let tier = draft
                .tier
                .ok_or_else(|| conflict(ErrorCode::TierRequired))?;
            let data_shared = draft
                .data_shared
                .ok_or_else(|| conflict(ErrorCode::VendorDetailsRequired))?;
            let today = today(&mut tx).await?;
            if input.reviewed_on > today {
                return Err(errors::invalid_code(ErrorCode::ReviewDateInFuture));
            }
            let questionnaire_answers = if input.use_questionnaire_draft {
                let saved_draft = sqlx::query_scalar::<
                    _,
                    sqlx::types::Json<
                        BTreeMap<String, super::questionnaire_draft::QuestionnaireDraftAnswer>,
                    >,
                >(
                    "SELECT answers FROM vendor_review_questionnaire_drafts
                     WHERE (workspace_id, vendor_id, member_id) = ($1, $2, $3) FOR UPDATE",
                )
                .bind(&member.workspace_id)
                .bind(id)
                .bind(&member.member_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?
                .map(|sqlx::types::Json(answers)| answers);
                match saved_draft {
                    Some(raw) if !raw.is_empty() => {
                        let normalized =
                            super::questionnaire_draft::normalize_stored_answers_for_vendor(
                                super::questions::shipped()?,
                                tier,
                                data_shared,
                                draft.tier_answers.as_ref(),
                                raw,
                            )?;
                        (!normalized.is_empty()).then_some(normalized)
                    }
                    _ => None,
                }
            } else {
                None
            };
            let mut examined = input.examined();
            if questionnaire_answers.is_some() && !examined.contains(&ExaminedKind::Questionnaire) {
                examined.push(ExaminedKind::Questionnaire);
            }
            if !tiering::rule()?.review_complete(tier, &examined) {
                return Err(errors::invalid_code(ErrorCode::ReviewEvidenceRequired));
            }
            let locked_docs = lock_versions_ordered(
                &mut tx,
                &member,
                &[
                    input.report.as_ref(),
                    input.questionnaire.as_ref(),
                    input
                        .certificate
                        .as_ref()
                        .and_then(|certificate| certificate.document.as_ref()),
                ],
                &[],
            )
            .await?;
            let report = locked_docs[0].map_or((None, None), |(id, ver)| (Some(id), Some(ver)));
            let questionnaire =
                locked_docs[1].map_or((None, None), |(id, ver)| (Some(id), Some(ver)));
            let certificate_document =
                locked_docs[2].map_or((None, None), |(id, ver)| (Some(id), Some(ver)));
            let mut risks = Vec::with_capacity(input.findings.len());
            for finding in &input.findings {
                risks.push(match &finding.risk_id {
                    Some(risk) => Some(require_risk(&mut tx, &member, risk).await?),
                    None => None,
                });
            }
            draft.last_reviewed_on = Some(
                draft
                    .last_reviewed_on
                    .map_or(input.reviewed_on, |last| last.max(input.reviewed_on)),
            );
            let draft = draft.settle(Some(&before), today)?;
            let revision = current
                .checked_add(1)
                .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
            insert_revision(
                &mut tx,
                &member,
                id,
                revision,
                change.kind,
                &draft,
                None,
                &change.binding.binding.request_id,
                &change.digest,
            )
            .await?;
            public_signals::store_for_review(&mut tx, &member.workspace_id, id, &fresh).await?;
            let review_id = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO vendor_reviews (workspace_id,vendor_id,vendor_revision,reviewed_on,
                         reviewer_member_id,report_document_id,report_version,questionnaire_document_id,
                         questionnaire_version,questionnaire_answers,certificate_name,certificate_expires_on,
                         certificate_document_id,certificate_version,decision,decision_notes,public_signals)
                     SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,{signals}
                     FROM vendor_current v WHERE (v.workspace_id,v.vendor_id)=($1,$2)
                     RETURNING id",
                    signals = public_signals::summary_sql("v"),
                )))
                .bind(&member.workspace_id)
                .bind(id)
                .bind(revision)
                .bind(input.reviewed_on)
                .bind(&member.member_id)
                .bind(report.0)
                .bind(report.1)
                .bind(questionnaire.0)
                .bind(questionnaire.1)
                .bind(questionnaire_answers.as_ref().map(sqlx::types::Json))
                .bind(input.certificate.as_ref().map(|certificate| certificate.name.as_str()))
                .bind(input.certificate.as_ref().map(|certificate| certificate.expires_on))
                .bind(certificate_document.0)
                .bind(certificate_document.1)
                .bind(input.decision)
                .bind(&input.notes)
                .fetch_one(&mut *tx)
                .await
                .map_err(errors::database_input)?;
            for (finding, risk) in input.findings.iter().zip(risks) {
                sqlx::query(
                    "INSERT INTO vendor_findings (workspace_id,review_id,title,description,risk_id)
                         VALUES ($1,$2,$3,$4,$5)",
                )
                .bind(&member.workspace_id)
                .bind(review_id)
                .bind(&finding.title)
                .bind(&finding.description)
                .bind(risk)
                .execute(&mut *tx)
                .await
                .map_err(errors::database_input)?;
            }
            // Recording a review completes the current review cycle and clears the submitting
            // operator's in-progress questionnaire draft atomically (whether or not its answers
            // were snapshotted onto the review; the Review drawer surfaces any saved draft first).
            sqlx::query(
                "DELETE FROM vendor_review_questionnaire_drafts
                 WHERE (workspace_id, vendor_id, member_id) = ($1, $2, $3)",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            (StatusCode::CREATED, revision)
        }
    };
    let vendor = at_revision(&mut tx, &member, id, Some(revision), due_soon_days(window)).await?;
    let mut review = by_revision(&mut tx, &member, id, revision).await?;
    names_as_seen_by(&member, [&mut review]);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(VendorReviewResponse {
            access: member,
            vendor,
            review,
        }),
    ))
}

async fn require_risk(
    connection: &mut PgConnection,
    member: &Member,
    risk: &str,
) -> Result<i64, AppError> {
    let risk = positive_id(risk)?;
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM program_risks WHERE (workspace_id,id)=($1,$2) FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(risk)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(risk)
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RiskVendorFinding {
    id: String,
    title: String,
    vendor_id: String,
    vendor_name: String,
    review_id: String,
    reviewed_on: NaiveDate,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskVendorFindings {
    access: Member,
    /// Up to 30 vendor review findings linked to the risk, newest first.
    findings: Vec<RiskVendorFinding>,
}

#[utoipa::path(
    get, path = "/api/program/risks/{id}/vendor-findings", operation_id = "listRiskVendorFindings",
    params(("id" = String, Path, description = "Risk ID")),
    responses(
        (status = 200, description = "Vendor review findings linked to the risk", body = RiskVendorFindings),
        (status = 400, description = "Invalid risk ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Risk unavailable in this scope", body = ApiError),
        (status = 500, description = "Findings could not be read", body = ApiError)
    )
)]
pub async fn for_risk(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RiskVendorFindings>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let risk = require_risk(&mut tx, &member, &id).await?;
    let findings = sqlx::query_as::<_, RiskVendorFinding>(
        "SELECT f.id::text AS id,f.title,r.vendor_id::text AS vendor_id,v.name AS vendor_name,
                r.id::text AS review_id,r.reviewed_on
         FROM vendor_findings f
         JOIN vendor_reviews r ON (r.workspace_id,r.id)=(f.workspace_id,f.review_id)
         JOIN vendor_current v ON (v.workspace_id,v.vendor_id)=(r.workspace_id,r.vendor_id)
         WHERE (f.workspace_id,f.risk_id)=($1,$2) ORDER BY f.id DESC LIMIT $3",
    )
    .bind(&member.workspace_id)
    .bind(risk)
    .bind(PAGE_SIZE as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RiskVendorFindings {
        access: member,
        findings,
    }))
}
