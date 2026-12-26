//! Trust Center access requests (IAN-76).
//!
//! A visitor asks for documents published "on request". An operator with program management
//! approves the request for a limited time or declines it. Approval issues a link whose token is
//! returned once and stored only as a SHA-256 digest; the link opens exactly the document versions
//! pinned at approval. When the workspace has confidentiality terms (an NDA), the visitor accepts
//! the version in force at approval before any download. Every download is recorded per request,
//! and the operator can revoke a grant or issue a fresh link at any time.

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use open_compliance_core::file_pieces::held_body;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use super::{
    DEFAULT_TITLE, IntakeForm, MAX_ACCESS_DAYS, Visitor, bind_actor, branding, extras, is_blocked,
    limit_intake, mail, mailbox_key, nda_pdf, open_downloads, record_download,
    subscriptions::SubscriptionLanguage,
};
use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Member},
    account_mail,
    control_register::policies::pdf::require_printable,
    email_page::{Drawing, Email, Link, Page},
    errors::{self, conflict, invalid, not_found},
    evidence_documents,
    evidence_retention::{
        EvidenceRetentionClass,
        engine::{class_on_hold, lock_lifecycle_exclusive},
    },
    limits::{BODY_LIMIT_2K, BODY_LIMIT_8K, TEXT_MAX, TITLE_MAX},
    notices::{self, Approvers, Change},
    notification_events::{ACCESS_REQUEST_TARGET, NotificationEventKind},
    outbound_mail::{Mailer, OUTSIDE_RETRY_WAITS_MINUTES, UNTRANSLATED},
    people::{PersonRef, person_json},
    route_guard::MANAGE_PROGRAM,
    valid_id,
    validation::{mailbox_spellings, optional_text, seen_label, single_line_text, valid_mailbox},
    workspace_logo::{self, PrintLogo, StoredLogo},
};

pub mod watermark;

/// Maximum JSON body of a public access request.
pub const REQUEST_BODY_LIMIT: usize = BODY_LIMIT_8K;
/// Maximum JSON body of an operator decision or a confidentiality acceptance.
pub const DECISION_BODY_LIMIT: usize = BODY_LIMIT_2K;

/// Most documents one request may name.
const MAX_REQUESTED_DOCUMENTS: usize = 50;
/// Most requests a workspace accepts in one hour, so a script cannot flood the queue.
pub(super) const MAX_REQUESTS_PER_HOUR: i32 = 30;
/// Most requests that may wait for a decision at once.
pub(super) const MAX_PENDING_REQUESTS: i64 = 200;
/// Most requests the operator list returns, newest first after every waiting one.
const LIST_LIMIT: i64 = 200;
/// Largest PDF a grant download reads to stamp, what reading it may inflate to, and the largest
/// stamped copy it serves. It is the evidence store's object limit, so every PDF the store holds
/// is read.
const MAX_WATERMARK_BYTES: usize = crate::evidence_store::MAX_OBJECT_BYTES;
const REQUEST_ID_LEN: usize = 32;
/// Unconfirmed requests kept for a workspace whose list has no place for them; beyond that the
/// oldest go, so that new visitors are never refused. The web app says so (`KEPT_REQUESTS_MAX` in
/// `shared/limits.ts`).
const MAX_KEPT_REQUESTS: i64 = 1000;
/// Days a request is kept at most while it finds no place on the list.
pub(super) const KEPT_DAYS: i32 = 30;
/// Days after which a request goes in any case, also one that could never be handed over.
pub(super) const KEPT_DAYS_AT_MOST: i32 = 90;
/// Most emails one public form sends in a day to an address nobody confirmed, so that it cannot be
/// used to fill a stranger's mailbox.
pub(super) const MAX_UNCONFIRMED_MAILS: usize = 3;
/// How often the email that asks to confirm a request is tried: once more than there are waits.
pub(super) const CONFIRMATION_ATTEMPTS: i32 = OUTSIDE_RETRY_WAITS_MINUTES.len() as i32 + 1;
/// How long further requests wait after a notice about one, to go out together.
const ACCESS_NOTICE_HOURS: i32 = 1;

const EVENT_APPROVED: &str = "trust_center_access_approved";
const EVENT_DECLINED: &str = "trust_center_access_declined";
const EVENT_REVOKED: &str = "trust_center_access_revoked";
const EVENT_LINK_REISSUED: &str = "trust_center_access_link_reissued";
const EVENT_REQUESTER_ERASED: &str = "trust_center_requester_erased";
/// What stands in the record of an acceptance where the erased details of the requester were.
const ERASED: &str = "—";

/// Where an access request stands. `expired` is an approved request whose end has passed.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessRequestStatus {
    Pending,
    Approved,
    Expired,
    Declined,
    Revoked,
}

/// One document named by an access request, as operators see it.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessRequestDocument {
    /// Trust Center publication ID.
    id: String,
    title: String,
    /// Evidence document version the grant opens; null until approval or when the document was
    /// withdrawn before approval.
    #[schema(required = true)]
    document_version: Option<i32>,
    /// Whether the publication is still on the Trust Center.
    published: bool,
    /// Whether the grant's downloads do not name the requester, because the PDF is encrypted and is
    /// sent as stored; before a decision, whether they would not.
    unstamped: bool,
    download_count: i64,
    #[schema(required = true)]
    last_downloaded_at: Option<DateTime<Utc>>,
}

/// An access request as operators see it.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrustCenterAccessRequest {
    id: String,
    /// Null once the requester's details were erased.
    #[schema(required = true)]
    requester_name: Option<String>,
    /// Null once the requester's details were erased.
    #[schema(required = true)]
    requester_email: Option<String>,
    /// When a member erased the requester's details; null while they are here.
    #[schema(required = true)]
    requester_erased_at: Option<DateTime<Utc>>,
    organisation: String,
    #[schema(required = true)]
    purpose: Option<String>,
    status: AccessRequestStatus,
    requested_at: DateTime<Utc>,
    /// When the requester confirmed that the address is theirs; null when they did not, because
    /// the server could not send them the email that asks.
    #[schema(required = true)]
    email_confirmed_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    decided_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    decided_by: Option<PersonRef>,
    /// The work domain that approved the request on arrival; null when a member decided it.
    #[schema(required = true)]
    auto_approved_domain: Option<String>,
    #[schema(required = true)]
    decline_reason: Option<String>,
    #[schema(required = true)]
    expires_at: Option<DateTime<Utc>>,
    /// When the current link was issued.
    #[schema(required = true)]
    link_issued_at: Option<DateTime<Utc>>,
    /// Version of the confidentiality terms the requester must accept; null when none applied.
    #[schema(required = true)]
    nda_version: Option<i32>,
    #[schema(required = true)]
    nda_accepted_at: Option<DateTime<Utc>>,
    /// Name the requester typed when accepting the terms; null also once their details were erased.
    #[schema(required = true)]
    nda_accepted_name: Option<String>,
    /// The address or work domain that let the grant open without the terms; null otherwise.
    #[schema(required = true)]
    nda_exempt_match: Option<String>,
    /// Whether the PDF record of the acceptance can be downloaded.
    nda_record_available: bool,
    #[schema(required = true)]
    revoked_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    revoked_by: Option<PersonRef>,
    documents: Vec<AccessRequestDocument>,
    download_count: i64,
    #[schema(required = true)]
    last_downloaded_at: Option<DateTime<Utc>>,
}

/// Access requests of the workspace: every waiting one, then the most recent others.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrustCenterAccessRequestList {
    access: Member,
    requests: Vec<TrustCenterAccessRequest>,
    pending_count: i64,
    /// Unconfirmed requests that join the list once the team has decided on others.
    kept_count: i64,
}

/// Request body to approve a waiting access request.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApproveAccessRequest {
    workspace_id: String,
    member_id: String,
    /// Days the link stays open, 1 to 365; defaults to the Trust Center setting.
    #[serde(default)]
    days: Option<i32>,
    /// `requestedAt` of the request as it was read. When sent, a request that changed since is
    /// not approved.
    #[serde(default)]
    expected_requested_at: Option<DateTime<Utc>>,
}

/// Request body to decline a waiting access request.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeclineAccessRequest {
    workspace_id: String,
    member_id: String,
    /// Note kept with the decision, up to 2,000 characters. It is not sent to the requester.
    #[serde(default)]
    reason: Option<String>,
}

/// Request body to decline many waiting access requests at once.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeclineWaitingRequests {
    workspace_id: String,
    member_id: String,
    /// The requests the member saw, 1 to 200. One that was decided since stays as it is.
    request_ids: Vec<String>,
}

/// Response after declining many waiting requests.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeclinedWaitingRequests {
    access: Member,
    /// How many requests this call declined.
    declined: i64,
}

/// Request body to revoke an approved request, to issue it a new link or to erase its requester.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessRequestAction {
    workspace_id: String,
    member_id: String,
}

/// What became of the email that carries a new access link to the requester.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LinkEmail {
    /// The mail server took the message.
    Sent,
    /// The message was not sent; the member passes the link on.
    Failed,
    /// This server has no outgoing email.
    NotSetUp,
    /// This server is a restored copy that nobody confirmed yet, so it mails no visitor.
    Paused,
}

/// Response after an operator decision. `accessUrl` is present once, after an approval or a new
/// link: only its digest is stored, so it cannot be read again.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessRequestDecision {
    access: Member,
    request: TrustCenterAccessRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    access_url: Option<String>,
    /// Whether the link was also emailed to the requester; present with `accessUrl`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    link_email: Option<LinkEmail>,
}

/// Request body a visitor sends to ask for documents shared on request.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateAccessRequest {
    /// Requester's name, up to 160 characters.
    name: String,
    /// Work email the link is sent to.
    email: String,
    /// Requester's organisation, up to 160 characters.
    organisation: String,
    /// Why the documents are needed, up to 2,000 characters.
    #[serde(default)]
    purpose: Option<String>,
    /// Trust Center publication IDs, 1 to 50, each published on request.
    document_ids: Vec<String>,
    /// Language the visitor reads the page in; the email with their link is written in it, and in
    /// English without one.
    #[serde(default)]
    language: Option<SubscriptionLanguage>,
}

/// Response to a visitor's request. The same answer is given whether the address already had a
/// waiting request, was blocked or neither.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessRequestReceived {
    received: bool,
    /// Whether the visitor must confirm their address, from the email they get, before the team
    /// sees the request. False on a server that sends no email.
    confirm_by_email: bool,
}

/// The token from the email that asks a visitor to confirm their request.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfirmAccessRequest {
    token: String,
}

/// What a visitor is about to confirm.
#[derive(FromRow, Serialize, ToSchema)]
pub struct UnconfirmedRequest {
    /// The address that receives the access link.
    email: String,
    /// What was typed with the request, which the team reads once it is confirmed.
    name: String,
    organisation: String,
    #[schema(required = true)]
    purpose: Option<String>,
    /// Public titles of the requested documents that are still shared on request.
    documents: Vec<String>,
}

/// A visitor's request with every field checked.
struct CheckedRequest {
    name: String,
    organisation: String,
    email: String,
    purpose: Option<String>,
    language: Option<SubscriptionLanguage>,
    document_ids: Vec<String>,
}

/// A name typed into a public form, without the characters that hide or reorder the text around
/// them. One that shapes the letters beside it, as in some Persian names, stays.
fn typed_name(value: &str) -> Option<String> {
    single_line_text(&seen_label(value), TITLE_MAX)
}

impl CreateAccessRequest {
    fn check(self) -> Result<CheckedRequest, AppError> {
        let mut document_ids = self.document_ids;
        document_ids.sort();
        document_ids.dedup();
        if document_ids.is_empty()
            || document_ids.len() > MAX_REQUESTED_DOCUMENTS
            || !document_ids.iter().all(|id| valid_id(id))
        {
            return Err(invalid());
        }
        Ok(CheckedRequest {
            name: typed_name(&self.name).ok_or_else(invalid)?,
            organisation: typed_name(&self.organisation).ok_or_else(invalid)?,
            email: valid_mailbox(&self.email).ok_or_else(invalid)?,
            purpose: optional_text(self.purpose.as_deref(), TEXT_MAX)?,
            language: self.language,
            document_ids,
        })
    }
}

/// One document a grant opens, as the requester sees it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GrantedDocument {
    id: String,
    title: String,
    #[schema(required = true)]
    summary: Option<String>,
    file_name: String,
    content_type: String,
    size_bytes: i64,
    /// Download path; null until the confidentiality terms are accepted.
    #[schema(required = true)]
    download_path: Option<String>,
}

/// What an access link opens.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PublicAccessGrant {
    slug: String,
    /// Trust Center heading.
    title: String,
    requester_name: String,
    organisation: String,
    expires_at: DateTime<Utc>,
    /// Confidentiality terms to accept before downloading; null when none apply.
    #[schema(required = true)]
    nda_text: Option<String>,
    #[schema(required = true)]
    nda_version: Option<i32>,
    #[schema(required = true)]
    nda_accepted_at: Option<DateTime<Utc>>,
    /// Where the requester downloads their PDF record of the acceptance; null until accepted.
    #[schema(required = true)]
    nda_record_path: Option<String>,
    documents: Vec<GrantedDocument>,
}

/// Request body to accept the confidentiality terms behind an access link.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcceptAccessTerms {
    /// Full name typed as acceptance, up to 160 characters.
    name: String,
    /// Version of the terms shown; refused when it is not the version of this grant.
    nda_version: i32,
}

#[derive(FromRow)]
struct StoredRequest {
    id: String,
    requester_name: Option<String>,
    requester_email: Option<String>,
    requester_erased_at: Option<DateTime<Utc>>,
    organisation: String,
    purpose: Option<String>,
    status: String,
    expired: bool,
    requested_at: DateTime<Utc>,
    email_confirmed_at: Option<DateTime<Utc>>,
    decided_at: Option<DateTime<Utc>>,
    #[sqlx(json(nullable))]
    decided_by: Option<PersonRef>,
    auto_approved_domain: Option<String>,
    decline_reason: Option<String>,
    expires_at: Option<DateTime<Utc>>,
    link_issued_at: Option<DateTime<Utc>>,
    nda_version: Option<i32>,
    nda_accepted_at: Option<DateTime<Utc>>,
    nda_accepted_name: Option<String>,
    nda_exempt_match: Option<String>,
    revoked_at: Option<DateTime<Utc>>,
    #[sqlx(json(nullable))]
    revoked_by: Option<PersonRef>,
    #[sqlx(json)]
    documents: Vec<AccessRequestDocument>,
}

impl From<StoredRequest> for TrustCenterAccessRequest {
    fn from(row: StoredRequest) -> Self {
        let status = match row.status.as_str() {
            "pending" => AccessRequestStatus::Pending,
            "declined" => AccessRequestStatus::Declined,
            "revoked" => AccessRequestStatus::Revoked,
            _ if row.expired => AccessRequestStatus::Expired,
            _ => AccessRequestStatus::Approved,
        };
        let download_count = row.documents.iter().map(|d| d.download_count).sum();
        let last_downloaded_at = row
            .documents
            .iter()
            .filter_map(|d| d.last_downloaded_at)
            .max();
        Self {
            id: row.id,
            requester_name: row.requester_name,
            requester_email: row.requester_email,
            requester_erased_at: row.requester_erased_at,
            organisation: row.organisation,
            purpose: row.purpose,
            status,
            requested_at: row.requested_at,
            email_confirmed_at: row.email_confirmed_at,
            decided_at: row.decided_at,
            decided_by: row.decided_by,
            auto_approved_domain: row.auto_approved_domain,
            decline_reason: row.decline_reason,
            expires_at: row.expires_at,
            link_issued_at: row.link_issued_at,
            nda_version: row.nda_version,
            nda_accepted_at: row.nda_accepted_at,
            nda_record_available: row.nda_accepted_at.is_some(),
            nda_accepted_name: row.nda_accepted_name,
            nda_exempt_match: row.nda_exempt_match,
            revoked_at: row.revoked_at,
            revoked_by: row.revoked_by,
            documents: row.documents,
            download_count,
            last_downloaded_at,
        }
    }
}

fn request_select_sql() -> String {
    format!(
        "SELECT r.id, r.requester_name, r.requester_email, r.requester_erased_at, r.organisation,
                r.purpose, r.status,
                (r.status = 'approved' AND r.expires_at <= statement_timestamp()) AS expired,
                r.requested_at, r.email_confirmed_at, r.decided_at, {decided_by} AS decided_by,
                r.auto_approved_domain, r.decline_reason,
                r.expires_at, r.link_issued_at, r.nda_version, r.nda_accepted_at,
                r.nda_accepted_name, r.nda_exempt_match, r.revoked_at,
                {revoked_by} AS revoked_by,
                coalesce((
                    SELECT jsonb_agg(jsonb_build_object(
                               'id', rd.trust_center_document_id,
                               'title', t.public_title,
                               'documentVersion', rd.document_version,
                               'published', t.withdrawn_at IS NULL,
                               'unstamped', CASE WHEN rd.document_version IS NULL
                                   THEN t.unstamped_confirmed_by_member_id IS NOT NULL
                                   ELSE rd.unstamped END,
                               'downloadCount', coalesce(dl.download_count, 0),
                               'lastDownloadedAt', dl.last_downloaded_at
                           ) ORDER BY lower(t.public_title), t.id)
                    FROM trust_center_access_request_documents rd
                    JOIN trust_center_documents t
                      ON (t.workspace_id, t.id) = (rd.workspace_id, rd.trust_center_document_id)
                    LEFT JOIN LATERAL (
                        SELECT sum(d.downloads)::bigint AS download_count,
                               max(d.last_downloaded_at) AS last_downloaded_at
                        FROM trust_center_document_downloads d
                        WHERE (d.workspace_id, d.access_request_id, d.trust_center_document_id)
                            = (rd.workspace_id, rd.request_id, rd.trust_center_document_id)
                    ) dl ON true
                    WHERE (rd.workspace_id, rd.request_id) = (r.workspace_id, r.id)
                ), '[]'::jsonb) AS documents
         FROM trust_center_access_requests r",
        decided_by = person_json("r.workspace_id", "r.decided_by_member_id"),
        revoked_by = person_json("r.workspace_id", "r.revoked_by_member_id"),
    )
}

async fn load_request(
    connection: &mut PgConnection,
    workspace_id: &str,
    id: &str,
) -> Result<Option<TrustCenterAccessRequest>, AppError> {
    let statement = format!(
        "{} WHERE r.workspace_id = $1 AND r.id = $2",
        request_select_sql()
    );
    let row = sqlx::query_as::<_, StoredRequest>(sqlx::AssertSqlSafe(&statement[..]))
        .bind(workspace_id)
        .bind(id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(row.map(TrustCenterAccessRequest::from))
}

fn valid_request_id(id: &str) -> bool {
    id.len() == REQUEST_ID_LEN && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The path of the page an access link opens on the app.
pub fn access_path(slug: &str, token: &str) -> String {
    format!("/trust/{slug}/access/{token}")
}

/// The full address of an access link: on the Trust Center site when it serves this workspace,
/// so a visitor who cannot reach the workspace app can still open it, otherwise on the app.
fn access_url(policy: &access::AccessPolicy, slug: &str, token: &str) -> String {
    match policy.trust_center_of(slug) {
        Some(site) => format!("{}/access/{token}", site.origin()),
        None => format!("{}{}", policy.origin(), access_path(slug, token)),
    }
}

fn grant_download_path(slug: &str, token: &str, id: &str) -> String {
    format!("/api/public/trust-center/{slug}/access/{token}/documents/{id}/download")
}

async fn record_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    request_id: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, trust_center_access_request_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(request_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Locks the request row and answers its stored status and whether its end has passed.
async fn lock_request(
    connection: &mut PgConnection,
    workspace_id: &str,
    id: &str,
) -> Result<(String, bool), AppError> {
    sqlx::query_as(
        "SELECT status, coalesce(expires_at <= statement_timestamp(), false)
         FROM trust_center_access_requests
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

fn new_token() -> Result<(String, [u8; 32]), AppError> {
    let token =
        access::random_token().map_err(|_| AppError::internal(ErrorCode::EntropyUnavailable))?;
    let digest =
        access::digest_token(&token).ok_or(AppError::internal(ErrorCode::EntropyUnavailable))?;
    Ok((token, digest))
}

#[utoipa::path(
    get, path = "/api/trust-center/access-requests", operation_id = "listTrustCenterAccessRequests",
    responses(
        (status = 200, description = "Every waiting access request and every one whose link is open, with the most recent decided ones, the documents each names and their downloads", body = TrustCenterAccessRequestList),
        (status = 500, description = "Access requests could not be read", body = crate::ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    mailer: Option<Extension<Mailer>>,
    headers: HeaderMap,
) -> Result<Json<TrustCenterAccessRequestList>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let statement = format!(
        "{} WHERE r.workspace_id = $1
           AND (r.status = 'pending'
                OR (r.status = 'approved' AND r.expires_at > statement_timestamp())
                OR r.id IN (SELECT newest.id FROM trust_center_access_requests newest
                            WHERE newest.workspace_id = $1
                            ORDER BY newest.requested_at DESC, newest.id DESC
                            LIMIT $2))
         ORDER BY (r.status = 'pending') DESC, r.requested_at DESC, r.id DESC",
        request_select_sql()
    );
    let requests: Vec<TrustCenterAccessRequest> =
        sqlx::query_as::<_, StoredRequest>(sqlx::AssertSqlSafe(&statement[..]))
            .bind(&member.workspace_id)
            .bind(LIST_LIMIT)
            .fetch_all(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
            .into_iter()
            .map(TrustCenterAccessRequest::from)
            .collect();
    let pending_count = requests
        .iter()
        .filter(|r| r.status == AccessRequestStatus::Pending)
        .count() as i64;
    let kept_count = kept_count(&mut tx, &member.workspace_id, mailer.is_some()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(TrustCenterAccessRequestList {
        access: member,
        requests,
        pending_count,
        kept_count,
    }))
}

#[utoipa::path(
    post, path = "/api/trust-center/access-requests/{id}/approve",
    operation_id = "approveTrustCenterAccessRequest",
    params(("id" = String, Path, description = "Access request ID")),
    request_body = ApproveAccessRequest,
    responses(
        (status = 200, description = "Request approved; the documents' current versions are pinned. The link is returned once and emailed to the requester; linkEmail says whether it was sent, and an email that fails does not undo the approval", body = AccessRequestDecision),
        (status = 400, description = "Invalid approval", body = crate::ApiError),
        (status = 404, description = "Access request not found in this workspace", body = crate::ApiError),
        (status = 409, description = "The request was already decided, changed since expectedRequestedAt (revision_changed), or none of its documents is still published", body = crate::ApiError),
        (status = 500, description = "The approval could not be stored", body = crate::ApiError)
    )
)]
pub async fn approve(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    mailer: Option<Extension<Mailer>>,
    payload: Result<Json<ApproveAccessRequest>, JsonRejection>,
) -> Result<Json<AccessRequestDecision>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_request_id(&id) {
        return Err(not_found());
    }
    let (default_days, nda_version, nda_exempt): (i32, Option<i32>, Vec<String>) = sqlx::query_as(
        "SELECT coalesce(s.access_days, $2), s.nda_version, coalesce(s.nda_exempt, '{}')
         FROM (SELECT 1) one
         LEFT JOIN trust_center_settings s ON s.workspace_id = $1",
    )
    .bind(&member.workspace_id)
    .bind(super::DEFAULT_ACCESS_DAYS)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let days = match input.days {
        Some(days) if (1..=MAX_ACCESS_DAYS).contains(&days) => days,
        Some(_) => return Err(invalid()),
        None => default_days,
    };

    let (status, _) = lock_request(&mut tx, &member.workspace_id, &id).await?;
    if status != "pending" {
        return Err(conflict(ErrorCode::AccessRequestDecided));
    }
    let (requester_email, requested_at): (String, DateTime<Utc>) = sqlx::query_as(
        "SELECT requester_email, requested_at FROM trust_center_access_requests
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    // An approval covers the documents and details the member read.
    if input
        .expected_requested_at
        .is_some_and(|expected| expected != requested_at)
    {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let (nda_version, nda_exempt_match) = terms_for(nda_version, &requester_email, &nda_exempt);

    // Pin the exact version each still-published document shows now.
    let pinned = sqlx::query(
        "UPDATE trust_center_access_request_documents rd
         SET document_id = t.document_id,
             document_version = t.document_version,
             content_digest = t.content_digest,
             unstamped = t.unstamped_confirmed_by_member_id IS NOT NULL
         FROM trust_center_documents t
         WHERE (t.workspace_id, t.id) = (rd.workspace_id, rd.trust_center_document_id)
           AND rd.workspace_id = $1 AND rd.request_id = $2
           AND t.withdrawn_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if pinned.rows_affected() == 0 {
        return Err(conflict(ErrorCode::Conflict));
    }

    let (token, digest) = new_token()?;
    sqlx::query(
        "UPDATE trust_center_access_requests
         SET status = 'approved',
             decided_by_member_id = $3,
             decided_at = statement_timestamp(),
             expires_at = statement_timestamp() + make_interval(days => $4),
             token_digest = $5,
             link_issued_at = statement_timestamp(),
             nda_version = $6,
             nda_exempt_match = $7
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .bind(days)
    .bind(digest.as_slice())
    .bind(nda_version)
    .bind(nda_exempt_match)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    record_event(&mut tx, &member, EVENT_APPROVED, &id).await?;
    drop_waiting_notice(&mut tx, &member.workspace_id, &id).await?;

    let request = load_request(&mut tx, &member.workspace_id, &id)
        .await?
        .ok_or_else(not_found)?;
    let sends_email = mailer.is_some();
    let delivery = LinkDelivery::prepare(&mut tx, mailer, &request, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let access_url = access_url(&state.access, &member.workspace_id, &token);
    let link_email = delivery.send(&request, &access_url, false).await;
    // After the email, which a browser that gives up meanwhile must not cost.
    fill_places(&state, &member.workspace_id, sends_email).await;
    Ok(Json(AccessRequestDecision {
        access: member,
        request,
        access_url: Some(access_url),
        link_email: Some(link_email),
    }))
}

#[utoipa::path(
    post, path = "/api/trust-center/access-requests/{id}/decline",
    operation_id = "declineTrustCenterAccessRequest",
    params(("id" = String, Path, description = "Access request ID")),
    request_body = DeclineAccessRequest,
    responses(
        (status = 200, description = "Request declined and recorded in Activity", body = AccessRequestDecision),
        (status = 400, description = "Invalid decision", body = crate::ApiError),
        (status = 404, description = "Access request not found in this workspace", body = crate::ApiError),
        (status = 409, description = "The request was already decided", body = crate::ApiError),
        (status = 500, description = "The decision could not be stored", body = crate::ApiError)
    )
)]
pub async fn decline(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    mailer: Option<Extension<Mailer>>,
    payload: Result<Json<DeclineAccessRequest>, JsonRejection>,
) -> Result<Json<AccessRequestDecision>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_request_id(&id) {
        return Err(not_found());
    }
    let reason = optional_text(input.reason.as_deref(), TEXT_MAX)?;
    let (status, _) = lock_request(&mut tx, &member.workspace_id, &id).await?;
    if status != "pending" {
        return Err(conflict(ErrorCode::AccessRequestDecided));
    }
    sqlx::query(
        "UPDATE trust_center_access_requests
         SET status = 'declined',
             decided_by_member_id = $3,
             decided_at = statement_timestamp(),
             decline_reason = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .bind(&reason)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    record_event(&mut tx, &member, EVENT_DECLINED, &id).await?;
    drop_waiting_notice(&mut tx, &member.workspace_id, &id).await?;
    let request = load_request(&mut tx, &member.workspace_id, &id)
        .await?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    fill_places(&state, &member.workspace_id, mailer.is_some()).await;
    Ok(Json(AccessRequestDecision {
        access: member,
        request,
        access_url: None,
        link_email: None,
    }))
}

#[utoipa::path(
    post, path = "/api/trust-center/access-requests/decline-waiting",
    operation_id = "declineWaitingTrustCenterAccessRequests",
    request_body = DeclineWaitingRequests,
    responses(
        (status = 200, description = "The named requests that still waited are declined, each recorded in Activity. Others, and IDs this workspace does not have, are left out of the count", body = DeclinedWaitingRequests),
        (status = 400, description = "Invalid decision", body = crate::ApiError),
        (status = 500, description = "The decisions could not be stored", body = crate::ApiError)
    )
)]
pub async fn decline_waiting(
    State(state): State<AppState>,
    headers: HeaderMap,
    mailer: Option<Extension<Mailer>>,
    payload: Result<Json<DeclineWaitingRequests>, JsonRejection>,
) -> Result<Json<DeclinedWaitingRequests>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if input.request_ids.is_empty()
        || input.request_ids.len() as i64 > MAX_PENDING_REQUESTS
        || !input.request_ids.iter().all(|id| valid_request_id(id))
    {
        return Err(invalid());
    }
    // Locked in one order, as an erasure locks them.
    let declined: Vec<String> = sqlx::query_scalar(
        "WITH waiting AS (
             SELECT id FROM trust_center_access_requests
             WHERE workspace_id = $1 AND id = ANY($2) AND status = 'pending'
             ORDER BY id FOR UPDATE)
         UPDATE trust_center_access_requests r
         SET status = 'declined', decided_by_member_id = $3, decided_at = statement_timestamp()
         FROM waiting WHERE r.workspace_id = $1 AND r.id = waiting.id
         RETURNING r.id",
    )
    .bind(&member.workspace_id)
    .bind(&input.request_ids)
    .bind(&member.member_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    for id in &declined {
        record_event(&mut tx, &member, EVENT_DECLINED, id).await?;
        drop_waiting_notice(&mut tx, &member.workspace_id, id).await?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    fill_places(&state, &member.workspace_id, mailer.is_some()).await;
    Ok(Json(DeclinedWaitingRequests {
        access: member,
        declined: declined.len() as i64,
    }))
}

#[utoipa::path(
    post, path = "/api/trust-center/access-requests/{id}/revoke",
    operation_id = "revokeTrustCenterAccessRequest",
    params(("id" = String, Path, description = "Access request ID")),
    request_body = AccessRequestAction,
    responses(
        (status = 200, description = "Access ended at once; the link stops working and the record, its acceptance and downloads stay", body = AccessRequestDecision),
        (status = 400, description = "Invalid request", body = crate::ApiError),
        (status = 404, description = "Access request not found in this workspace", body = crate::ApiError),
        (status = 409, description = "The request was not approved", body = crate::ApiError),
        (status = 500, description = "The revocation could not be stored", body = crate::ApiError)
    )
)]
pub async fn revoke(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AccessRequestAction>, JsonRejection>,
) -> Result<Json<AccessRequestDecision>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_request_id(&id) {
        return Err(not_found());
    }
    let (status, _) = lock_request(&mut tx, &member.workspace_id, &id).await?;
    if status != "approved" {
        return Err(conflict(ErrorCode::InvalidStateTransition));
    }
    sqlx::query(
        "UPDATE trust_center_access_requests
         SET status = 'revoked',
             revoked_by_member_id = $3,
             revoked_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    record_event(&mut tx, &member, EVENT_REVOKED, &id).await?;
    let request = load_request(&mut tx, &member.workspace_id, &id)
        .await?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(AccessRequestDecision {
        access: member,
        request,
        access_url: None,
        link_email: None,
    }))
}

#[utoipa::path(
    post, path = "/api/trust-center/access-requests/{id}/link",
    operation_id = "reissueTrustCenterAccessLink",
    params(("id" = String, Path, description = "Access request ID")),
    request_body = AccessRequestAction,
    responses(
        (status = 200, description = "A new link replaces the earlier one, which stops working; it is returned once, emailed to the requester as linkEmail says, and keeps the same end date", body = AccessRequestDecision),
        (status = 400, description = "Invalid request", body = crate::ApiError),
        (status = 404, description = "Access request not found in this workspace", body = crate::ApiError),
        (status = 409, description = "The request is not approved, or its access has ended", body = crate::ApiError),
        (status = 500, description = "The new link could not be stored", body = crate::ApiError)
    )
)]
pub async fn reissue_link(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    mailer: Option<Extension<Mailer>>,
    payload: Result<Json<AccessRequestAction>, JsonRejection>,
) -> Result<Json<AccessRequestDecision>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_request_id(&id) {
        return Err(not_found());
    }
    let (status, expired) = lock_request(&mut tx, &member.workspace_id, &id).await?;
    if status != "approved" {
        return Err(conflict(ErrorCode::InvalidStateTransition));
    }
    if expired {
        return Err(conflict(ErrorCode::TrustCenterAccessExpired));
    }
    let (token, digest) = new_token()?;
    sqlx::query(
        "UPDATE trust_center_access_requests
         SET token_digest = $3, link_issued_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(digest.as_slice())
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    record_event(&mut tx, &member, EVENT_LINK_REISSUED, &id).await?;
    let request = load_request(&mut tx, &member.workspace_id, &id)
        .await?
        .ok_or_else(not_found)?;
    let delivery = LinkDelivery::prepare(&mut tx, mailer, &request, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let access_url = access_url(&state.access, &member.workspace_id, &token);
    let link_email = delivery.send(&request, &access_url, true).await;
    Ok(Json(AccessRequestDecision {
        access: member,
        request,
        access_url: Some(access_url),
        link_email: Some(link_email),
    }))
}

#[utoipa::path(
    post, path = "/api/trust-center/access-requests/{id}/erase-requester",
    operation_id = "eraseTrustCenterRequester",
    params(("id" = String, Path, description = "Access request ID")),
    request_body = AccessRequestAction,
    responses(
        (status = 200, description = "The name, the email, the stated purpose, the team's note on a decline and the signed record are erased from every request of this requester's address. Open access ends and waiting requests are declined first. The decisions, the documents, the downloads, and the accepted version of the terms with its time stay", body = AccessRequestDecision),
        (status = 400, description = "Invalid request", body = crate::ApiError),
        (status = 404, description = "Access request not found in this workspace", body = crate::ApiError),
        (status = 409, description = "The requester was already erased (invalid_state_transition), or a legal hold covers every people record (legal_hold_active)", body = crate::ApiError),
        (status = 500, description = "The erasure could not be stored", body = crate::ApiError)
    )
)]
pub async fn erase_requester(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AccessRequestAction>, JsonRejection>,
) -> Result<Json<AccessRequestDecision>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_request_id(&id) {
        return Err(not_found());
    }
    lock_requests(&mut tx, &member.workspace_id).await?;
    // As an erasure under Evidence retention does, so no hold is placed while this one runs.
    lock_lifecycle_exclusive(
        &mut tx,
        &member.workspace_id,
        &[EvidenceRetentionClass::PeopleRecords],
    )
    .await
    .map_err(errors::database_unavailable)?;
    let address: Option<String> = sqlx::query_scalar(
        "SELECT requester_email FROM trust_center_access_requests
         WHERE workspace_id = $1 AND id = $2 AND requester_email IS NOT NULL",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let spellings = address
        .as_deref()
        .map(mailbox_spellings)
        .unwrap_or_default();
    // One person can have asked more than once: every request of the address is locked, in one order.
    // now() is the same in both statements, so what is recorded is what was changed.
    let requests: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT r.id, r.status, coalesce(r.expires_at <= now(), false)
         FROM trust_center_access_requests r
         WHERE r.workspace_id = $1 AND r.requester_erased_at IS NULL
           AND lower(r.requester_email)
               = ANY(SELECT lower(spelling) FROM unnest($2::text[]) spelling)
         ORDER BY r.id
         FOR UPDATE OF r",
    )
    .bind(&member.workspace_id)
    .bind(&spellings)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if !requests.iter().any(|(found, ..)| *found == id) {
        lock_request(&mut tx, &member.workspace_id, &id).await?;
        return Err(conflict(ErrorCode::InvalidStateTransition));
    }
    // A hold names either one people record or all of them; a request is no record it can name.
    let held = class_on_hold(
        &mut tx,
        &member.workspace_id,
        EvidenceRetentionClass::PeopleRecords,
    )
    .await
    .map_err(errors::database_unavailable)?;
    if held {
        return Err(conflict(ErrorCode::LegalHoldActive));
    }
    sqlx::query(
        "DELETE FROM trust_center_unconfirmed_requests
         WHERE workspace_id = $1 AND lower(requester_email)
               = ANY(SELECT lower(spelling) FROM unnest($2::text[]) spelling)",
    )
    .bind(&member.workspace_id)
    .bind(&spellings)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let ids: Vec<&str> = requests.iter().map(|(id, ..)| id.as_str()).collect();
    sqlx::query(
        "UPDATE trust_center_access_requests
         SET decided_by_member_id = CASE status WHEN 'pending' THEN $3 ELSE decided_by_member_id END,
             decided_at = CASE status WHEN 'pending' THEN statement_timestamp() ELSE decided_at END,
             revoked_by_member_id = CASE WHEN status = 'approved' AND expires_at > now()
                 THEN $3 ELSE revoked_by_member_id END,
             revoked_at = CASE WHEN status = 'approved' AND expires_at > now()
                 THEN statement_timestamp() ELSE revoked_at END,
             status = CASE WHEN status = 'pending' THEN 'declined'
                 WHEN status = 'approved' AND expires_at > now() THEN 'revoked'
                 ELSE status END,
             requester_name = NULL, requester_email = NULL, purpose = NULL, language = NULL,
             decline_reason = NULL,
             nda_accepted_name = NULL, nda_pdf = NULL,
             nda_exempt_match = CASE WHEN nda_exempt_match LIKE '%@%' THEN $4 ELSE nda_exempt_match END,
             requester_erased_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(&member.workspace_id)
    .bind(&ids)
    .bind(&member.member_id)
    .bind(ERASED)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    for (id, status, expired) in &requests {
        match status.as_str() {
            "pending" => {
                record_event(&mut tx, &member, EVENT_DECLINED, id).await?;
                drop_waiting_notice(&mut tx, &member.workspace_id, id).await?;
            }
            "approved" if !expired => record_event(&mut tx, &member, EVENT_REVOKED, id).await?,
            _ => {}
        }
        record_event(&mut tx, &member, EVENT_REQUESTER_ERASED, id).await?;
    }
    let request = load_request(&mut tx, &member.workspace_id, &id)
        .await?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(AccessRequestDecision {
        access: member,
        request,
        access_url: None,
        link_email: None,
    }))
}

/// A workspace whose public Trust Center may be read, or 404.
fn public_slug(state: &AppState, slug: &str) -> Result<(), AppError> {
    state.access.require_private_mode()?;
    if !valid_id(slug) || slug == access::DEMO_WORKSPACE {
        return Err(not_found());
    }
    Ok(())
}

#[utoipa::path(
    post, path = "/api/public/trust-center/{slug}/access-requests",
    operation_id = "requestTrustCenterAccess",
    params(("slug" = String, Path, description = "Trust Center workspace slug")),
    request_body = CreateAccessRequest,
    responses(
        (status = 202, description = "Request received. With outgoing email, the visitor first confirms their address from the email they get. A repeated request from an address that already waits adds the documents to it", body = AccessRequestReceived),
        (status = 400, description = "Invalid request, or a named document is not published on request", body = crate::ApiError),
        (status = 404, description = "Trust Center not found", body = crate::ApiError),
        (status = 429, description = "Too many requests are waiting, arrived at this workspace in the last hour, or came from this address in the last hour or day", body = crate::ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    mailer: Option<Extension<Mailer>>,
    visitor: Visitor,
    payload: Result<Json<CreateAccessRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AccessRequestReceived>), AppError> {
    public_slug(&state, &slug)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let request = input.check()?;
    let mut tx = lock_intake(&state, &slug).await?;

    if on_request(&mut tx, &slug, &request.document_ids)
        .await?
        .len()
        != request.document_ids.len()
    {
        return Err(invalid());
    }
    // Every submission counts toward the hourly limit, also one that adds to a waiting request.
    limit_intake(&mut tx, &slug, IntakeForm::AccessRequest, &visitor).await?;
    // Without email nobody can confirm an address, so the request goes straight to the team. So it
    // does on a restored copy that nobody confirmed yet, which mails no visitor.
    let confirm_by_email = mailer.is_some()
        && !open_compliance_core::installation_identity::is_paused_held(&mut tx)
            .await
            .map_err(errors::database_unavailable)?;
    require_room(&mut tx, &slug, confirm_by_email).await?;
    if !is_blocked(&mut tx, &slug, &request.email).await? {
        // Beside a confirmed request of the address, one nobody can confirm is kept for later too.
        if confirm_by_email || waits_confirmed(&mut tx, &slug, &request.email).await? {
            ask_to_confirm(&mut tx, &slug, &request).await?;
        } else {
            receive(&mut tx, &slug, &request, false).await?;
        }
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(AccessRequestReceived {
            received: true,
            confirm_by_email,
        }),
    ))
}

/// Whether the address already waits on the team's list with a request it confirmed.
async fn waits_confirmed(
    connection: &mut PgConnection,
    slug: &str,
    email: &str,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM trust_center_access_requests
         WHERE workspace_id = $1 AND lower(requester_email) = lower($2) AND status = 'pending'
           AND email_confirmed_at IS NOT NULL)",
    )
    .bind(slug)
    .bind(email)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Keeps a request aside and queues the email that asks its address to confirm it. An address that
/// was sent [`MAX_UNCONFIRMED_MAILS`] in a day and confirmed none gets no more.
async fn ask_to_confirm(
    connection: &mut PgConnection,
    slug: &str,
    request: &CheckedRequest,
) -> Result<(), AppError> {
    // The hourly cleanup may run late, so the age is checked here too. Those kept for the team are
    // sent no more emails and can be many, so only the last day's are read.
    let asked: Vec<String> = sqlx::query_scalar(
        "SELECT requester_email FROM trust_center_unconfirmed_requests
         WHERE workspace_id = $1
           AND ((next_attempt IS NOT NULL AND attempts < $2)
                OR requested_at > statement_timestamp() - interval '24 hours')",
    )
    .bind(slug)
    .bind(CONFIRMATION_ATTEMPTS)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mailbox = mailbox_key(&request.email);
    let sent = asked.iter().filter(|email| mailbox_key(email) == mailbox);
    if sent.count() >= MAX_UNCONFIRMED_MAILS {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO trust_center_unconfirmed_requests (workspace_id, requester_email, request)
         VALUES ($1, $2, $3)",
    )
    .bind(slug)
    .bind(&request.email)
    .bind(sqlx::types::Json(CreateAccessRequest {
        name: request.name.clone(),
        email: request.email.clone(),
        organisation: request.organisation.clone(),
        purpose: request.purpose.clone(),
        document_ids: request.document_ids.clone(),
        language: request.language,
    }))
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

#[utoipa::path(
    post, path = "/api/public/trust-center/{slug}/access-requests/unconfirmed",
    operation_id = "readUnconfirmedTrustCenterAccessRequest",
    params(("slug" = String, Path, description = "Trust Center workspace slug")),
    request_body = ConfirmAccessRequest,
    responses(
        (status = 200, description = "What the visitor is about to confirm; nothing changes", body = UnconfirmedRequest),
        (status = 400, description = "Invalid request", body = crate::ApiError),
        (status = 404, description = "Unknown, expired or used link, or none of the documents is still shared on request", body = crate::ApiError)
    )
)]
pub async fn unconfirmed(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    payload: Result<Json<ConfirmAccessRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    public_slug(&state, &slug)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let digest = access::digest_token(&input.token).ok_or_else(not_found)?;
    let request: UnconfirmedRequest = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT u.requester_email AS email, u.request->>'name' AS name,
                u.request->>'organisation' AS organisation, u.request->>'purpose' AS purpose, ARRAY(
                 SELECT d.public_title FROM trust_center_documents d
                 WHERE d.workspace_id = u.workspace_id AND u.request->'documentIds' ? d.id
                   AND d.withdrawn_at IS NULL AND d.access = 'on_request'
                 ORDER BY lower(d.public_title), d.id) AS documents
             FROM trust_center_unconfirmed_requests u
             WHERE u.workspace_id = $1 AND u.token_digests @> ARRAY[$2::bytea]
               AND u.requested_at > statement_timestamp() - interval '24 hours' AND {}",
        super::is_public_sql("$1")
    )))
    .bind(&slug)
    .bind(digest.as_slice())
    .fetch_optional(&state.pool)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if request.documents.is_empty() {
        return Err(not_found());
    }
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(request)))
}

#[utoipa::path(
    post, path = "/api/public/trust-center/{slug}/access-requests/confirm",
    operation_id = "confirmTrustCenterAccessRequest",
    params(("slug" = String, Path, description = "Trust Center workspace slug")),
    request_body = ConfirmAccessRequest,
    responses(
        (status = 204, description = "Address confirmed; the team can now decide on the request"),
        (status = 400, description = "Invalid request", body = crate::ApiError),
        (status = 404, description = "Unknown, expired or used link, or none of the documents is still shared on request", body = crate::ApiError),
        (status = 429, description = "Too many requests are waiting; the link still works later", body = crate::ApiError)
    )
)]
pub async fn confirm(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    mailer: Option<Extension<Mailer>>,
    payload: Result<Json<ConfirmAccessRequest>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    public_slug(&state, &slug)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let digest = access::digest_token(&input.token).ok_or_else(not_found)?;
    let mut tx = lock_intake(&state, &slug).await?;
    let sqlx::types::Json(kept): sqlx::types::Json<CreateAccessRequest> = sqlx::query_scalar(
        "DELETE FROM trust_center_unconfirmed_requests
         WHERE workspace_id = $1 AND token_digests @> ARRAY[$2::bytea]
           AND requested_at > statement_timestamp() - interval '24 hours'
         RETURNING request",
    )
    .bind(&slug)
    .bind(digest.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let mut request = kept.check()?;
    // A document withdrawn or opened to everyone since is left out.
    request.document_ids = on_request(&mut tx, &slug, &request.document_ids).await?;
    if request.document_ids.is_empty() {
        return Err(not_found());
    }
    require_room(&mut tx, &slug, mailer.is_some()).await?;
    if is_blocked(&mut tx, &slug, &request.email).await? {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(StatusCode::NO_CONTENT);
    }
    let received = receive(&mut tx, &slug, &request, mailer.is_some()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    if let (Some(Extension(mailer)), Some((request_id, approval, logo))) = (mailer, received) {
        let link = access_url(&state.access, &slug, &approval.token);
        // Decoded only now, with the transaction and its workspace lock gone.
        let logo = match logo {
            Some(stored) => stored.print().await,
            None => None,
        };
        let message = LinkMessage {
            language: &approval.language,
            site: &approval.title,
            name: Some(&request.name),
            expires_at: approval.expires_at,
            terms: approval.nda,
            replaces: false,
        }
        .write(&link, logo);
        if mailer
            .send(&request.email, &approval.language, message)
            .await
            .is_err()
        {
            tracing::warn!(workspace = %slug, request = %request_id, "The email with a Trust Center access link was not sent");
            // The visitor never received the link: the request waits for a member instead.
            return_to_pending(&state, &slug, &request_id, &approval.digest).await?;
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Opens a transaction on a public Trust Center and serializes its access requests, so the limits
/// hold under concurrent submissions.
async fn lock_intake(
    state: &AppState,
    slug: &str,
) -> Result<Transaction<'static, Postgres>, AppError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    let exists: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT id FROM workspaces WHERE id = $1 AND {} FOR KEY SHARE",
        super::is_public_sql("$1")
    )))
    .bind(slug)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if exists.is_none() {
        return Err(not_found());
    }
    lock_requests(&mut tx, slug).await?;
    Ok(tx)
}

/// Taken before any lock on a request's own rows, so that receiving and erasing never wait for
/// each other.
async fn lock_requests(connection: &mut PgConnection, slug: &str) -> Result<(), AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('trust_center_access:' || $1, 0))")
        .bind(slug)
        .execute(connection)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Kept requests whose confirmation nobody will be sent: the email was given up ($2 attempts), or
/// this server sends none ($1 is false).
pub(super) const UNSENT_SQL: &str = "next_attempt IS NOT NULL
    AND (NOT $1 OR (attempts >= $2 AND next_attempt <= statement_timestamp()))";

/// Whether the address of the kept request `u` waits on the list with a confirmed request, which an
/// unconfirmed one must not change.
const BEHIND_CONFIRMED_SQL: &str = "EXISTS (SELECT FROM trust_center_access_requests listed
    WHERE listed.workspace_id = u.workspace_id AND listed.status = 'pending'
      AND listed.email_confirmed_at IS NOT NULL
      AND lower(listed.requester_email) = lower(u.requester_email))";

/// How many requests wait for a place on the team's list. One about to be handed over is not counted.
async fn kept_count(
    connection: &mut PgConnection,
    slug: &str,
    sends_email: bool,
) -> Result<i64, AppError> {
    let is_full = room(connection, slug, false).await? == 0;
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM trust_center_unconfirmed_requests u
         WHERE u.workspace_id = $3 AND {UNSENT_SQL} AND ($4 OR {BEHIND_CONFIRMED_SQL}) AND {}",
        super::is_public_sql("$3")
    )))
    .bind(sends_email)
    .bind(CONFIRMATION_ATTEMPTS)
    .bind(slug)
    .bind(is_full)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Gives the team every request whose visitor could not be asked to confirm it, and answers the
/// workspaces whose requests stayed where they were: theirs wait longer, up to [`KEPT_DAYS_AT_MOST`].
pub(super) async fn hand_over_due(
    state: &AppState,
    sends_email: bool,
) -> Result<Vec<String>, AppError> {
    let slugs: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT DISTINCT workspace_id FROM trust_center_unconfirmed_requests
         WHERE {UNSENT_SQL} AND {}",
        super::is_public_sql("workspace_id")
    )))
    .bind(sends_email)
    .bind(CONFIRMATION_ATTEMPTS)
    .fetch_all(&state.pool)
    .await
    .map_err(errors::database_unavailable)?;
    let mut left = Vec::new();
    for slug in slugs {
        match hand_over(state, &slug, sends_email).await {
            Ok(true) => (),
            Ok(false) => left.push(slug),
            Err(_) => {
                // One workspace that fails holds up no other; the next round tries it again.
                tracing::warn!(workspace = %slug, "Could not hand unconfirmed Trust Center requests to the team");
                left.push(slug);
            }
        }
    }
    Ok(left)
}

/// After a decision made places free: the requests kept behind the list take them at once, so that
/// the next read of the list shows them. One that fails is tried again by [`hand_over_due`].
async fn fill_places(state: &AppState, slug: &str, sends_email: bool) {
    let _ = hand_over(state, slug, sends_email).await;
}

/// Puts the kept requests of one workspace that no email will ask about on the team's list, marked
/// as unconfirmed, the oldest first. One that finds no [`room`], or whose address waits with a
/// confirmed request, stays kept until the team has decided on others, for [`KEPT_DAYS`] and among
/// the newest [`MAX_KEPT_REQUESTS`]. A restored copy that nobody confirmed yet leaves them where
/// they are and answers false.
pub async fn hand_over(state: &AppState, slug: &str, sends_email: bool) -> Result<bool, AppError> {
    let mut tx = lock_intake(state, slug).await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Ok(false);
    }
    // A request that is dropped, such as one of a sender blocked meanwhile, leaves its place to the
    // next one before the oldest are cut.
    loop {
        let room = room(&mut tx, slug, false).await?;
        if room == 0 {
            break;
        }
        let kept: Vec<(i64, serde_json::Value)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "WITH unsent AS (
                 DELETE FROM trust_center_unconfirmed_requests
                 WHERE workspace_id = $3 AND id IN (
                     SELECT u.id FROM trust_center_unconfirmed_requests u
                     WHERE u.workspace_id = $3 AND {UNSENT_SQL} AND NOT {BEHIND_CONFIRMED_SQL}
                     ORDER BY u.id LIMIT $4)
                 RETURNING id, request)
             SELECT id, request FROM unsent ORDER BY id"
        )))
        .bind(sends_email)
        .bind(CONFIRMATION_ATTEMPTS)
        .bind(slug)
        .bind(room)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if kept.is_empty() {
            break;
        }
        for (id, request) in kept {
            // A request that a newer version cannot read or refuses cannot be shown either, and must
            // not hold up the others.
            let Ok(request) = serde_json::from_value::<CreateAccessRequest>(request) else {
                tracing::warn!(workspace = %slug, id, "Dropped a kept Trust Center request that this version cannot read");
                continue;
            };
            let Ok(mut request) = request.check() else {
                tracing::warn!(workspace = %slug, id, "Dropped a kept Trust Center request that this version's rules refuse");
                continue;
            };
            request.document_ids = on_request(&mut tx, slug, &request.document_ids).await?;
            if !request.document_ids.is_empty()
                && !is_blocked(&mut tx, slug, &request.email).await?
            {
                receive(&mut tx, slug, &request, false).await?;
            }
        }
    }
    let dropped = sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM trust_center_unconfirmed_requests
         WHERE workspace_id = $3 AND id IN (
             SELECT id FROM trust_center_unconfirmed_requests
             WHERE workspace_id = $3 AND {UNSENT_SQL} ORDER BY id DESC OFFSET $4)"
    )))
    .bind(sends_email)
    .bind(CONFIRMATION_ATTEMPTS)
    .bind(slug)
    .bind(MAX_KEPT_REQUESTS)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .rows_affected();
    if dropped > 0 {
        tracing::warn!(workspace = %slug, dropped, "Too many unconfirmed Trust Center requests are kept, so the oldest were dropped");
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(true)
}

/// Which of `ids` are published on request now.
async fn on_request(
    connection: &mut PgConnection,
    slug: &str,
    ids: &[String],
) -> Result<Vec<String>, AppError> {
    sqlx::query_scalar(
        "SELECT id FROM trust_center_documents
         WHERE workspace_id = $1 AND id = ANY($2) AND withdrawn_at IS NULL
           AND access = 'on_request'",
    )
    .bind(slug)
    .bind(ids)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// How many more requests may wait for the team. Those from a confirmed address and the others
/// have [`MAX_PENDING_REQUESTS`] each, so that made-up addresses never close the form for a
/// visitor who confirms theirs.
async fn room(connection: &mut PgConnection, slug: &str, confirmed: bool) -> Result<i64, AppError> {
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM trust_center_access_requests
         WHERE workspace_id = $1 AND status = 'pending'
           AND (email_confirmed_at IS NOT NULL) = $2",
    )
    .bind(slug)
    .bind(confirmed)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok((MAX_PENDING_REQUESTS - pending).max(0))
}

/// Refuses a request that finds no [`room`], also for an address that already waits: another
/// answer would tell who has asked.
async fn require_room(
    connection: &mut PgConnection,
    slug: &str,
    confirmed: bool,
) -> Result<(), AppError> {
    if room(connection, slug, confirmed).await? == 0 {
        return Err(AppError::too_many_requests(ErrorCode::RateLimited));
    }
    Ok(())
}

/// Puts a request before the team, or approves it when its confirmed address is at an approved work
/// domain; that answers the request's ID, the approval and the logo for its email.
///
/// It replaces the details of a request the address already has waiting, so one that nobody confirmed
/// must not come here beside a confirmed one ([`waits_confirmed`]).
async fn receive(
    tx: &mut PgConnection,
    slug: &str,
    request: &CheckedRequest,
    confirmed: bool,
) -> Result<Option<(String, DomainApproval, Option<StoredLogo>)>, AppError> {
    let CheckedRequest {
        name,
        organisation,
        email,
        purpose,
        language,
        document_ids,
    } = request;
    let language = language.map(SubscriptionLanguage::code);
    // Locked, so that a decision made meanwhile leaves this submission a request of its own.
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT id FROM trust_center_access_requests
         WHERE workspace_id = $1 AND lower(requester_email)
               = ANY(SELECT lower(spelling) FROM unnest($2::text[]) spelling)
           AND status = 'pending'
         ORDER BY id LIMIT 1
         FOR UPDATE",
    )
    .bind(slug)
    .bind(mailbox_spellings(email))
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let is_new = existing.is_none();
    let request_id = match existing {
        Some(id) => {
            // A new submission from the same address replaces the details the operator reads and
            // moves the request to the top, so nothing it adds goes unseen.
            sqlx::query(
                "UPDATE trust_center_access_requests
                 SET requester_name = $3, organisation = $4, purpose = $5,
                     requested_at = statement_timestamp(), language = coalesce($6, language),
                     email_confirmed_at = CASE WHEN $7 THEN statement_timestamp()
                         ELSE email_confirmed_at END
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(slug)
            .bind(&id)
            .bind(name)
            .bind(organisation)
            .bind(purpose)
            .bind(language)
            .bind(confirmed)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            id
        }
        None => {
            let token = access::random_token()
                .map_err(|_| AppError::internal(ErrorCode::EntropyUnavailable))?;
            let id = token[..REQUEST_ID_LEN].to_owned();
            sqlx::query(
                "INSERT INTO trust_center_access_requests
                     (workspace_id, id, requester_name, requester_email, organisation, purpose,
                      language, email_confirmed_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7,
                         CASE WHEN $8 THEN statement_timestamp() END)",
            )
            .bind(slug)
            .bind(&id)
            .bind(name)
            .bind(email)
            .bind(organisation)
            .bind(purpose)
            .bind(language)
            .bind(confirmed)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            id
        }
    };
    sqlx::query(
        "INSERT INTO trust_center_access_request_documents
             (workspace_id, request_id, trust_center_document_id)
         SELECT $1, $2, unnest($3::text[])
         ON CONFLICT DO NOTHING",
    )
    .bind(slug)
    .bind(&request_id)
    .bind(document_ids)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    // A restored copy that nobody confirmed yet approves nothing on its own and mails no link to
    // the documents: the request waits for a member.
    let approval = if confirmed
        && !open_compliance_core::installation_identity::is_paused_held(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
    {
        approve_by_domain(tx, slug, &request_id, email).await?
    } else {
        None
    };
    let Some(approval) = approval else {
        if is_new {
            tell_managers(tx, slug, &request_id).await?;
        }
        return Ok(None);
    };
    let logo = workspace_logo::load(&mut *tx, slug)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(Some((request_id, approval, logo)))
}

/// The terms a new grant must accept, and the exemption that waives them: none apply when the
/// workspace set none, and none when the requester's address or work domain is exempt.
fn terms_for<'a>(
    nda_version: Option<i32>,
    email: &str,
    exempt: &'a [String],
) -> (Option<i32>, Option<&'a str>) {
    match (nda_version, branding::sender_match(email, exempt)) {
        (Some(_), Some(entry)) => (None, Some(entry)),
        (version, _) => (version, None),
    }
}

/// A request approved on arrival, with the link's token, which is never stored.
struct DomainApproval {
    token: String,
    language: String,
    digest: [u8; 32],
    title: String,
    expires_at: DateTime<Utc>,
    nda: bool,
}

/// Whether the last decision on this address's access was to turn it off, also while another of
/// its links stays open. Its next request waits for a person, so that an approved work domain
/// never undoes that decision.
async fn last_access_was_revoked(
    connection: &mut PgConnection,
    slug: &str,
    email: &str,
) -> Result<bool, AppError> {
    let last: Option<String> = sqlx::query_scalar(
        "SELECT status FROM trust_center_access_requests
         WHERE workspace_id = $1 AND lower(requester_email)
               = ANY(SELECT lower(spelling) FROM unnest($2::text[]) spelling)
           AND status IN ('approved', 'revoked')
         ORDER BY coalesce(revoked_at, decided_at) DESC, id DESC
         LIMIT 1",
    )
    .bind(slug)
    .bind(mailbox_spellings(email))
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(last.as_deref() == Some("revoked"))
}

/// Approves the waiting request `id` when the requester's address is at one of the Trust
/// Center's approved work domains, exactly as a member's approval would, with the default length
/// and the terms in force. An address whose last access was turned off waits for a member.
async fn approve_by_domain(
    connection: &mut PgConnection,
    slug: &str,
    id: &str,
    email: &str,
) -> Result<Option<DomainApproval>, AppError> {
    #[derive(FromRow)]
    struct DomainSettings {
        title: String,
        auto_approve_domains: Vec<String>,
        access_days: i32,
        nda_version: Option<i32>,
        nda_exempt: Vec<String>,
    }
    let settings: Option<DomainSettings> = sqlx::query_as(
        "SELECT title, auto_approve_domains, access_days, nda_version, nda_exempt
         FROM trust_center_settings WHERE workspace_id = $1",
    )
    .bind(slug)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(DomainSettings {
        title,
        auto_approve_domains: domains,
        access_days: days,
        nda_version,
        nda_exempt,
    }) = settings
    else {
        return Ok(None);
    };
    let (nda_version, nda_exempt_match) = terms_for(nda_version, email, &nda_exempt);
    let Some(domain) = extras::approved_domain(email, &domains) else {
        return Ok(None);
    };
    if last_access_was_revoked(connection, slug, email).await? {
        return Ok(None);
    }
    sqlx::query(
        "UPDATE trust_center_access_request_documents rd
         SET document_id = t.document_id,
             document_version = t.document_version,
             content_digest = t.content_digest,
             unstamped = t.unstamped_confirmed_by_member_id IS NOT NULL
         FROM trust_center_documents t
         WHERE (t.workspace_id, t.id) = (rd.workspace_id, rd.trust_center_document_id)
           AND rd.workspace_id = $1 AND rd.request_id = $2
           AND t.withdrawn_at IS NULL",
    )
    .bind(slug)
    .bind(id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    let (token, digest) = new_token()?;
    let (expires_at, language): (DateTime<Utc>, String) = sqlx::query_as(
        "UPDATE trust_center_access_requests
         SET status = 'approved',
             auto_approved_domain = $3,
             decided_at = statement_timestamp(),
             expires_at = statement_timestamp() + make_interval(days => $4),
             token_digest = $5,
             link_issued_at = statement_timestamp(),
             nda_version = $6,
             nda_exempt_match = $7
         WHERE workspace_id = $1 AND id = $2 AND status = 'pending'
         RETURNING expires_at, coalesce(language, $8)",
    )
    .bind(slug)
    .bind(id)
    .bind(domain)
    .bind(days)
    .bind(digest.as_slice())
    .bind(nda_version)
    .bind(nda_exempt_match)
    .bind(UNTRANSLATED)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    drop_waiting_notice(connection, slug, id).await?;
    Ok(Some(DomainApproval {
        token,
        language,
        digest,
        title,
        expires_at,
        nda: nda_version.is_some(),
    }))
}

/// Puts a request approved by domain back to waiting when its link could not be emailed, unless
/// a member has acted on it since.
async fn return_to_pending(
    state: &AppState,
    slug: &str,
    id: &str,
    digest: &[u8; 32],
) -> Result<(), AppError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    let reset = sqlx::query(
        "UPDATE trust_center_access_requests
         SET status = 'pending', auto_approved_domain = NULL, decided_at = NULL,
             expires_at = NULL, token_digest = NULL, link_issued_at = NULL, nda_version = NULL,
             nda_exempt_match = NULL
         WHERE workspace_id = $1 AND id = $2 AND status = 'approved' AND token_digest = $3
           AND auto_approved_domain IS NOT NULL AND nda_accepted_at IS NULL",
    )
    .bind(slug)
    .bind(id)
    .bind(digest.as_slice())
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if reset.rows_affected() == 1 {
        sqlx::query(
            "UPDATE trust_center_access_request_documents
             SET document_id = NULL, document_version = NULL, content_digest = NULL,
                 unstamped = false
             WHERE workspace_id = $1 AND request_id = $2",
        )
        .bind(slug)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        tell_managers(&mut tx, slug, id).await?;
    }
    tx.commit().await.map_err(errors::database_unavailable)
}

/// Tells those who decide on access that a request waits for them. The visitor has not proved who they
/// are, so the notice repeats nothing they wrote. Requests that follow a notice within
/// [`ACCESS_NOTICE_HOURS`] wait for its end and go out as one, so a public form cannot flood anyone.
async fn tell_managers(
    connection: &mut PgConnection,
    slug: &str,
    request_id: &str,
) -> Result<(), AppError> {
    notices::approval_asked(
        connection,
        Change {
            workspace: slug,
            actor: None,
            kind: ACCESS_REQUEST_TARGET,
            id: request_id,
            title: "Trust Center access request",
            link: "/trust-center?section=access",
        },
        NotificationEventKind::ApprovalRequested,
        "new",
        Approvers::All(MANAGE_PROGRAM),
        &[],
    )
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(
        "UPDATE notification_events event
         SET next_attempt_at = last.processed_at + make_interval(hours => $4)
         FROM (SELECT max(processed_at) AS processed_at FROM notification_events
               WHERE workspace_id = $1 AND target_kind = $2) last
         WHERE event.workspace_id = $1 AND event.target_kind = $2 AND event.target_id = $3
           AND event.processed_at IS NULL
           AND last.processed_at > statement_timestamp() - make_interval(hours => $4)",
    )
    .bind(slug)
    .bind(ACCESS_REQUEST_TARGET)
    .bind(request_id)
    .bind(ACCESS_NOTICE_HOURS)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Drops the notice about a request that was decided before it went out.
async fn drop_waiting_notice(
    connection: &mut PgConnection,
    workspace: &str,
    request_id: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "DELETE FROM notification_events
         WHERE workspace_id = $1 AND target_kind = $2 AND target_id = $3
           AND processed_at IS NULL AND attempts = 0",
    )
    .bind(workspace)
    .bind(ACCESS_REQUEST_TARGET)
    .bind(request_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// The email that carries an access link.
struct LinkMessage<'a> {
    language: &'a str,
    /// Trust Center heading.
    site: &'a str,
    /// The requester's name, only for an address they confirmed: a visitor wrote it.
    name: Option<&'a str>,
    expires_at: DateTime<Utc>,
    /// Whether the confidentiality terms are still to be accepted.
    terms: bool,
    /// Whether an earlier link stopped working with this one.
    replaces: bool,
}

impl LinkMessage<'_> {
    /// The email, in the visitor's language.
    fn write(&self, link: &str, logo: Option<PrintLogo>) -> Email {
        let copy = &mail::mail_words(self.language).access;
        let account = account_mail::words(self.language);
        let expires = account.moment(self.expires_at);
        let values = [("site", self.site), ("expires", &*expires)];
        let mut about = vec![account_mail::fill(&copy.body, &values)];
        let mut paragraph = account_mail::fill(&copy.page.text, &values);
        for (applies, sentence) in [(self.replaces, &copy.replaced), (self.terms, &copy.terms)] {
            if applies {
                about.push(sentence.clone());
                paragraph.push(' ');
                paragraph.push_str(sentence);
            }
        }
        Email {
            subject: account_mail::fill(&copy.subject, &values),
            text: format!(
                "{greeting}{about}\n\n{link}\n\n{ignore}\n",
                greeting = account.greeting(self.name),
                about = about.join("\n\n"),
                ignore = copy.ignore,
            ),
            page: Page {
                drawing: Drawing::Folder,
                heading: copy.page.heading.clone(),
                paragraphs: vec![paragraph],
                button: Some(Link::new(&copy.page.button, link)),
                note: Some(account_mail::fill(&copy.page.note, &values)),
                why: Some(account_mail::fill(&copy.page.why, &values)),
                from: Some(self.site.to_owned()),
                ..Page::default()
            },
            logo,
        }
    }
}

/// How the link a member issued reaches the requester. It is read in the transaction that stores
/// the link, and used once that has ended.
enum LinkDelivery {
    NotSetUp,
    Paused,
    Ready {
        mailer: Mailer,
        language: String,
        site: String,
        confirmed: bool,
        logo: Option<StoredLogo>,
    },
}

impl LinkDelivery {
    async fn prepare(
        connection: &mut PgConnection,
        mailer: Option<Extension<Mailer>>,
        request: &TrustCenterAccessRequest,
        workspace_id: &str,
    ) -> Result<Self, AppError> {
        let Some(Extension(mailer)) = mailer else {
            return Ok(Self::NotSetUp);
        };
        if open_compliance_core::installation_identity::is_paused_held(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?
        {
            return Ok(Self::Paused);
        }
        let (language, site, confirmed): (String, String, bool) = sqlx::query_as(
            "SELECT coalesce(r.language, $3), coalesce(s.title, $4),
                    r.email_confirmed_at IS NOT NULL
             FROM trust_center_access_requests r
             LEFT JOIN trust_center_settings s ON s.workspace_id = r.workspace_id
             WHERE r.workspace_id = $1 AND r.id = $2",
        )
        .bind(workspace_id)
        .bind(&request.id)
        .bind(UNTRANSLATED)
        .bind(DEFAULT_TITLE)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        let logo = workspace_logo::load(connection, workspace_id)
            .await
            .map_err(errors::database_unavailable)?;
        Ok(Self::Ready {
            mailer,
            language,
            site,
            confirmed,
            logo,
        })
    }

    /// Emails `link` to the requester. A failure is answered, never raised: the link is issued.
    async fn send(
        self,
        request: &TrustCenterAccessRequest,
        link: &str,
        replaces: bool,
    ) -> LinkEmail {
        let (mailer, language, site, confirmed, logo) = match self {
            Self::NotSetUp => return LinkEmail::NotSetUp,
            Self::Paused => return LinkEmail::Paused,
            Self::Ready {
                mailer,
                language,
                site,
                confirmed,
                logo,
            } => (mailer, language, site, confirmed, logo),
        };
        let (Some(email), Some(name), Some(expires_at)) = (
            &request.requester_email,
            &request.requester_name,
            request.expires_at,
        ) else {
            return LinkEmail::Failed;
        };
        let logo = match logo {
            Some(stored) => stored.print().await,
            None => None,
        };
        let message = LinkMessage {
            language: &language,
            site: &site,
            name: confirmed.then_some(name),
            expires_at,
            terms: request.nda_version.is_some() && request.nda_accepted_at.is_none(),
            replaces,
        }
        .write(link, logo);
        match mailer.send(email, &language, message).await {
            Ok(()) => LinkEmail::Sent,
            Err(_) => {
                tracing::warn!(request = %request.id, "The email with a Trust Center access link was not sent");
                LinkEmail::Failed
            }
        }
    }
}

#[derive(FromRow)]
struct StoredGrant {
    id: String,
    title: String,
    requester_name: String,
    requester_email: String,
    organisation: String,
    status: String,
    expires_at: DateTime<Utc>,
    expired: bool,
    nda_text: Option<String>,
    nda_version: Option<i32>,
    nda_accepted_at: Option<DateTime<Utc>>,
}

/// The grant a token opens. An unknown token answers 404, a revoked or expired one 410: also one
/// whose requester was erased, which is always revoked or past its end.
async fn open_grant(
    connection: &mut PgConnection,
    slug: &str,
    token: &str,
    lock: bool,
) -> Result<StoredGrant, AppError> {
    let digest = access::digest_token(token).ok_or_else(not_found)?;
    let statement = format!(
        "SELECT r.id, coalesce(s.title, $3) AS title,
                coalesce(r.requester_name, '') AS requester_name,
                coalesce(r.requester_email, '') AS requester_email,
                r.organisation, r.status,
                r.expires_at, r.expires_at <= statement_timestamp() AS expired,
                n.body AS nda_text, r.nda_version, r.nda_accepted_at
         FROM trust_center_access_requests r
         LEFT JOIN trust_center_settings s ON s.workspace_id = r.workspace_id
         LEFT JOIN trust_center_nda_versions n
           ON (n.workspace_id, n.version) = (r.workspace_id, r.nda_version)
         WHERE r.workspace_id = $1 AND r.token_digest = $2
           AND r.status IN ('approved', 'revoked')
         {lock}",
        lock = if lock { "FOR UPDATE OF r" } else { "" }
    );
    let grant: StoredGrant = sqlx::query_as(sqlx::AssertSqlSafe(&statement[..]))
        .bind(slug)
        .bind(digest.as_slice())
        .bind(super::DEFAULT_TITLE)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    if grant.status == "revoked" {
        return Err(AppError::new(
            StatusCode::GONE,
            ErrorCode::TrustCenterAccessRevoked,
        ));
    }
    if grant.expired {
        return Err(AppError::new(
            StatusCode::GONE,
            ErrorCode::TrustCenterAccessExpired,
        ));
    }
    Ok(grant)
}

fn terms_accepted(grant: &StoredGrant) -> bool {
    grant.nda_version.is_none() || grant.nda_accepted_at.is_some()
}

async fn grant_view(
    connection: &mut PgConnection,
    slug: &str,
    token: &str,
    grant: StoredGrant,
) -> Result<PublicAccessGrant, AppError> {
    #[derive(FromRow)]
    struct Row {
        id: String,
        title: String,
        summary: Option<String>,
        file_name: String,
        content_type: String,
        size_bytes: i64,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT t.id, t.public_title AS title, t.public_summary AS summary,
                v.file_name, v.content_type, v.size_bytes
         FROM trust_center_access_request_documents rd
         JOIN trust_center_documents t
           ON (t.workspace_id, t.id) = (rd.workspace_id, rd.trust_center_document_id)
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version, v.content_digest)
            = (rd.workspace_id, rd.document_id, rd.document_version, rd.content_digest)
         WHERE rd.workspace_id = $1 AND rd.request_id = $2
           AND t.withdrawn_at IS NULL AND v.tombstoned_at IS NULL
         ORDER BY lower(t.public_title), t.id",
    )
    .bind(slug)
    .bind(&grant.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let open = terms_accepted(&grant);
    let documents = rows
        .into_iter()
        .map(|row| GrantedDocument {
            download_path: open.then(|| grant_download_path(slug, token, &row.id)),
            id: row.id,
            title: row.title,
            summary: row.summary,
            file_name: row.file_name,
            content_type: row.content_type,
            size_bytes: row.size_bytes,
        })
        .collect();
    Ok(PublicAccessGrant {
        slug: slug.to_owned(),
        title: grant.title,
        requester_name: grant.requester_name,
        organisation: grant.organisation,
        expires_at: grant.expires_at,
        nda_text: grant.nda_text,
        nda_version: grant.nda_version,
        nda_record_path: grant
            .nda_accepted_at
            .map(|_| format!("/api/public/trust-center/{slug}/access/{token}/nda-record")),
        nda_accepted_at: grant.nda_accepted_at,
        documents,
    })
}

#[utoipa::path(
    get, path = "/api/public/trust-center/{slug}/access/{token}",
    operation_id = "getTrustCenterAccessGrant",
    params(
        ("slug" = String, Path, description = "Trust Center workspace slug"),
        ("token" = String, Path, description = "Access link token")
    ),
    responses(
        (status = 200, description = "The documents the link opens, and the confidentiality terms to accept first when they apply", body = PublicAccessGrant),
        (status = 404, description = "Unknown link", body = crate::ApiError),
        (status = 410, description = "The link was revoked or its access has ended", body = crate::ApiError)
    )
)]
pub async fn public_grant(
    State(state): State<AppState>,
    Path((slug, token)): Path<(String, String)>,
) -> Result<Json<PublicAccessGrant>, AppError> {
    public_slug(&state, &slug)?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    let grant = open_grant(&mut tx, &slug, &token, false).await?;
    let view = grant_view(&mut tx, &slug, &token, grant).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    post, path = "/api/public/trust-center/{slug}/access/{token}/accept",
    operation_id = "acceptTrustCenterAccessTerms",
    params(
        ("slug" = String, Path, description = "Trust Center workspace slug"),
        ("token" = String, Path, description = "Access link token")
    ),
    request_body = AcceptAccessTerms,
    responses(
        (status = 200, description = "Terms accepted with the typed name and time; the documents can be downloaded. Accepting again keeps the first acceptance", body = PublicAccessGrant),
        (status = 400, description = "Invalid acceptance", body = crate::ApiError),
        (status = 404, description = "Unknown link", body = crate::ApiError),
        (status = 409, description = "The terms shown are not the version of this grant", body = crate::ApiError),
        (status = 410, description = "The link was revoked or its access has ended", body = crate::ApiError),
        (status = 422, description = "The PDF record could not show some characters of the name", body = crate::control_register::policies::pdf::MissingCharacters)
    )
)]
pub async fn accept_terms(
    State(state): State<AppState>,
    Path((slug, token)): Path<(String, String)>,
    payload: Result<Json<AcceptAccessTerms>, JsonRejection>,
) -> Result<Json<PublicAccessGrant>, AppError> {
    public_slug(&state, &slug)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let name = typed_name(&input.name).ok_or_else(invalid)?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    let mut grant = open_grant(&mut tx, &slug, &token, true).await?;
    if grant.nda_version != Some(input.nda_version) {
        return Err(conflict(ErrorCode::Conflict));
    }
    if grant.nda_accepted_at.is_none() {
        // The record of the acceptance prints the name.
        require_printable(&name)?;
        let accepted_at: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        let record = nda_pdf::render(&nda_pdf::NdaRecord {
            trust_center_title: &grant.title,
            request_id: &grant.id,
            requester_name: &grant.requester_name,
            requester_email: &grant.requester_email,
            organisation: &grant.organisation,
            accepted_name: &name,
            accepted_at,
            nda_version: input.nda_version,
            nda_text: grant.nda_text.as_deref().unwrap_or_default(),
        })
        .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
        sqlx::query(
            "UPDATE trust_center_access_requests
             SET nda_accepted_at = $3, nda_accepted_name = $4, nda_pdf = $5
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&slug)
        .bind(&grant.id)
        .bind(accepted_at)
        .bind(&name)
        // A record past the column's limit is not kept; the download renders it again.
        .bind((record.len() <= nda_pdf::RECORD_MAX_BYTES).then_some(&record))
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        grant.nda_accepted_at = Some(accepted_at);
    }
    let view = grant_view(&mut tx, &slug, &token, grant).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

#[utoipa::path(
    get, path = "/api/public/trust-center/{slug}/access/{token}/documents/{id}/download",
    operation_id = "downloadTrustCenterGrantedDocument",
    params(
        ("slug" = String, Path, description = "Trust Center workspace slug"),
        ("token" = String, Path, description = "Access link token"),
        ("id" = String, Path, description = "Trust Center publication ID")
    ),
    responses(
        (status = 200, description = "The version pinned at approval, verified against its digest; the download is recorded. A PDF carries a line naming the requester, the day and the Trust Center on every page, appended after the stored file, unless it is encrypted and an operator accepted that it goes out as stored. A HEAD request answers as a GET would and is not recorded", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 403, description = "The confidentiality terms must be accepted first", body = crate::ApiError),
        (status = 404, description = "Unknown link, or the document is not part of this grant or was withdrawn", body = crate::ApiError),
        (status = 410, description = "The link was revoked or its access has ended", body = crate::ApiError),
        (status = 429, description = "This address, or all visitors together, have too many files open; try again when one has arrived", body = crate::ApiError),
        (status = 500, description = "Stored bytes are missing or no longer match the digest (document_unavailable), or the PDF cannot carry the requester's line and is not served: it is encrypted (pdf_encrypted), cannot be read (pdf_unreadable), or it or its stamped copy is past the evidence store's object limit (pdf_too_large)", body = crate::ApiError),
        (status = 503, description = "Document storage is not configured, or there is not enough memory to watermark the PDF (pdf_insufficient_memory)", body = crate::ApiError)
    )
)]
pub async fn download(
    State(state): State<AppState>,
    method: Method,
    Path((slug, token, id)): Path<(String, String, String)>,
    visitor: Visitor,
) -> Result<Response, AppError> {
    public_slug(&state, &slug)?;
    if !valid_id(&id) {
        return Err(not_found());
    }
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    let grant = open_grant(&mut tx, &slug, &token, false).await?;
    if !terms_accepted(&grant) {
        return Err(AppError::forbidden(ErrorCode::NdaAcceptanceRequired));
    }
    let (version, digest, content_type, file_name, unstamped): (
        i32,
        String,
        String,
        String,
        bool,
    ) = sqlx::query_as(
        "SELECT rd.document_version, rd.content_digest, v.content_type, v.file_name, rd.unstamped
             FROM trust_center_access_request_documents rd
             JOIN trust_center_documents t
               ON (t.workspace_id, t.id) = (rd.workspace_id, rd.trust_center_document_id)
             JOIN evidence_document_versions v
               ON (v.workspace_id, v.document_id, v.version, v.content_digest)
                = (rd.workspace_id, rd.document_id, rd.document_version, rd.content_digest)
             WHERE rd.workspace_id = $1 AND rd.request_id = $2
               AND rd.trust_center_document_id = $3
               AND t.withdrawn_at IS NULL AND v.tombstoned_at IS NULL",
    )
    .bind(&slug)
    .bind(&grant.id)
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let place = open_downloads::download(&visitor)?;
    let store = evidence_documents::storage(&state)?;
    // An operator accepted that this encrypted file goes out without the line, so it is sent as
    // stored, like every file that is not a PDF.
    let body = if unstamped || !watermark::stamps(&content_type) {
        evidence_documents::stored_pieces(store, &digest)
            .await?
            .body(Vec::new(), place)
    } else {
        let slot = watermark::reserve(&content_type).await;
        let stored = evidence_documents::read_stored(store, &digest).await?;
        let size = stored.len();
        // A HEAD request is stamped too, so that it answers as a GET would; it sends no file, so
        // it is not a download.
        let stamped = slot
            .served(
                stored,
                watermark::line(&grant.requester_email, &grant.title, Utc::now()),
            )
            .await
            .map_err(|reason| {
                tracing::warn!(
                    reason = reason.code().as_str(),
                    "A granted Trust Center PDF could not be watermarked and was not served"
                );
                if reason == watermark::Unstampable::InsufficientMemory {
                    AppError::service_unavailable(reason.code())
                } else {
                    AppError::internal(reason.code())
                }
            })?;
        // The line follows the stored file, so only what was added stays in memory.
        let added = stamped
            .get(size..)
            .ok_or_else(|| AppError::internal(ErrorCode::DocumentUnavailable))?
            .to_vec();
        drop(stamped);
        evidence_documents::stored_pieces(store, &digest)
            .await?
            .body(added, place)
    };
    if method != Method::HEAD {
        record_download(&state, &slug, &id, version, Some(&grant.id)).await;
    }
    Ok(evidence_documents::attachment(
        &content_type,
        &file_name,
        body,
    ))
}

/// The stored PDF record of a grant's acceptance. A grant accepted before records were kept
/// gets one rendered from what it stored, with the same content, and so does one whose requester
/// was erased, without their details.
async fn nda_record_bytes(
    connection: &mut PgConnection,
    workspace_id: &str,
    id: &str,
) -> Result<Option<Vec<u8>>, AppError> {
    #[derive(FromRow)]
    struct Row {
        nda_pdf: Option<Vec<u8>>,
        title: String,
        requester_name: Option<String>,
        requester_email: Option<String>,
        organisation: String,
        nda_accepted_name: Option<String>,
        nda_accepted_at: DateTime<Utc>,
        nda_version: i32,
        nda_text: String,
    }
    let row: Option<Row> = sqlx::query_as(
        "SELECT r.nda_pdf, coalesce(s.title, $3) AS title, r.requester_name, r.requester_email,
                r.organisation, r.nda_accepted_name, r.nda_accepted_at, r.nda_version,
                n.body AS nda_text
         FROM trust_center_access_requests r
         JOIN trust_center_nda_versions n
           ON (n.workspace_id, n.version) = (r.workspace_id, r.nda_version)
         LEFT JOIN trust_center_settings s ON s.workspace_id = r.workspace_id
         WHERE r.workspace_id = $1 AND r.id = $2 AND r.nda_accepted_at IS NOT NULL",
    )
    .bind(workspace_id)
    .bind(id)
    .bind(super::DEFAULT_TITLE)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    row.map(|row| {
        row.nda_pdf.map_or_else(
            || {
                nda_pdf::render(&nda_pdf::NdaRecord {
                    trust_center_title: &row.title,
                    request_id: id,
                    requester_name: row.requester_name.as_deref().unwrap_or(ERASED),
                    requester_email: row.requester_email.as_deref().unwrap_or(ERASED),
                    organisation: &row.organisation,
                    accepted_name: row.nda_accepted_name.as_deref().unwrap_or(ERASED),
                    accepted_at: row.nda_accepted_at,
                    nda_version: row.nda_version,
                    nda_text: &row.nda_text,
                })
                .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))
            },
            Ok,
        )
    })
    .transpose()
}

#[utoipa::path(
    get, path = "/api/trust-center/access-requests/{id}/nda-record",
    operation_id = "downloadTrustCenterNdaRecord",
    params(("id" = String, Path, description = "Access request ID")),
    responses(
        (status = 200, description = "The PDF record of the requester's acceptance of the confidentiality terms", content_type = "application/pdf", body = Vec<u8>),
        (status = 404, description = "Access request not found in this workspace, or its terms were not accepted", body = crate::ApiError)
    )
)]
pub async fn nda_record(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    if !valid_request_id(&id) {
        return Err(not_found());
    }
    let bytes = nda_record_bytes(&mut tx, &member.workspace_id, &id)
        .await?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(evidence_documents::attachment(
        "application/pdf",
        &nda_pdf::file_name(&id),
        bytes,
    ))
}

#[utoipa::path(
    get, path = "/api/public/trust-center/{slug}/access/{token}/nda-record",
    operation_id = "downloadTrustCenterGrantNdaRecord",
    params(
        ("slug" = String, Path, description = "Trust Center workspace slug"),
        ("token" = String, Path, description = "Access link token")
    ),
    responses(
        (status = 200, description = "The requester's own PDF record of accepting the confidentiality terms", content_type = "application/pdf", body = Vec<u8>),
        (status = 404, description = "Unknown link, or the terms were not accepted", body = crate::ApiError),
        (status = 410, description = "The link was revoked or its access has ended", body = crate::ApiError),
        (status = 429, description = "This address, or all visitors together, have too many files open; try again when one has arrived", body = crate::ApiError)
    )
)]
pub async fn public_nda_record(
    State(state): State<AppState>,
    Path((slug, token)): Path<(String, String)>,
    visitor: Visitor,
) -> Result<Response, AppError> {
    public_slug(&state, &slug)?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    let grant = open_grant(&mut tx, &slug, &token, false).await?;
    let bytes = nda_record_bytes(&mut tx, &slug, &grant.id)
        .await?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(evidence_documents::attachment(
        "application/pdf",
        &nda_pdf::file_name(&grant.id),
        held_body(bytes, open_downloads::download(&visitor)?),
    ))
}

#[cfg(test)]
mod tests {
    use super::super::TrustCenterDocumentAccess;
    use super::*;

    #[test]
    fn public_request_refuses_unknown_fields() {
        let refused = serde_json::from_value::<CreateAccessRequest>(serde_json::json!({
            "name": "Ana", "email": "ana@example.com", "organisation": "Example",
            "documentIds": ["a"], "status": "approved"
        }));
        assert!(refused.is_err());
    }

    #[test]
    fn a_document_starts_public_and_a_public_mail_service_is_no_new_approved_domain() {
        assert_eq!(
            TrustCenterDocumentAccess::default(),
            TrustCenterDocumentAccess::Public
        );
        let asked = || vec!["acme.example".to_owned(), "Gmail.com".to_owned()];
        assert!(extras::approved_domains(asked(), &[]).is_err());
        // One saved before the rule keeps working.
        let kept = extras::approved_domains(asked(), &["gmail.com".to_owned()]);
        assert_eq!(kept.ok().unwrap(), ["acme.example", "gmail.com"]);
    }
}
