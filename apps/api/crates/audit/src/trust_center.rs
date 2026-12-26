//! Trust Center (IAN-15) and read-only subprocessor list (IAN-311).
//!
//! Operators with program management choose existing workspace evidence documents to publish
//! publicly, withdraw them immediately, choose policies to publish ([`policies`]), and toggle the read-only subprocessor list sourced live
//! from the vendor register (`vendor_current`). Anonymous visitors read only currently published
//! documents and, when enabled, only the public subprocessor fields named by IAN-311.

use std::net::IpAddr;

use axum::{
    Extension, Json,
    extract::{FromRequestParts, Path, State, rejection::JsonRejection},
    http::{HeaderMap, Method, StatusCode, request::Parts},
    response::Response,
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use open_compliance_core::{
    file_pieces::held_body,
    signin_throttle::{FormShare, PeerAddr, SignInThrottle},
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::policies::pdf::require_printable,
    errors::{self, conflict, forbidden, invalid, not_found},
    evidence_documents::{self, require_nameable},
    limits::{BODY_LIMIT_16K, BODY_LIMIT_64K, EMAIL_MAX, TEXT_MAX, TITLE_MAX},
    malware_scan,
    outbound_mail::Mailer,
    people::{PersonRef, person_json},
    route_guard, valid_id,
    validation::{multiline_text, optional_text, positive_id, text},
    vendors::{ProcessingRole, VendorStatus, catalog},
};

pub mod access_requests;
pub mod branding;
pub mod custom_domain;
pub mod extras;
pub mod mail;
pub mod nda_pdf;
mod open_downloads;
pub mod pages;
pub mod policies;
mod policy_files;
mod policy_line;
pub mod privacy;
pub mod proof_expiry;
pub mod questionnaires;
pub mod subscriptions;
pub mod updates;

use branding::{BrandAccent, PageDesign, PublicSection, TrustCenterCommitment, TrustCenterFaq};
use extras::{FrameworkSetting, PublicFramework, TrustCenterFramework, TrustCenterLink};

/// Maximum JSON request body size accepted on operator Trust Center write endpoints.
pub const BODY_LIMIT: usize = BODY_LIMIT_16K;
/// The most bytes one character takes in the JSON a browser sends (`\uXXXX`).
const JSON_BYTES_PER_CHAR: usize = 6;
/// Maximum JSON request body size of a settings update. A settings update carries the whole
/// list of questions, the confidentiality terms, the skip and block lists and the favicon, so the limit is
/// what the longest of each takes, plus the room the other fields had before them.
pub const SETTINGS_BODY_LIMIT: usize = BODY_LIMIT_64K
    + JSON_BYTES_PER_CHAR
        * (branding::FAQ_MAX * (branding::FAQ_QUESTION_MAX + branding::FAQ_ANSWER_MAX)
            + branding::COMMITMENT_MAX
                * (branding::COMMITMENT_TITLE_MAX
                    + branding::COMMITMENT_DESCRIPTION_MAX
                    + branding::COMMITMENT_GROUP_MAX
                    + branding::COMMITMENT_LABEL_MAX)
            + NDA_TEXT_MAX
            + 2 * branding::SENDER_LIST_MAX * EMAIL_MAX)
    + branding::FAVICON_MAX_BYTES.div_ceil(3) * 4;
/// What Activity calls a refused favicon: the app sends the file without its name.
const FAVICON_NAME: &str = "favicon";
/// Longest confidentiality terms (NDA) text, in Unicode scalar values.
pub const NDA_TEXT_MAX: usize = 10_000;
/// Default and bounds of how many days an approved access request stays open.
pub const DEFAULT_ACCESS_DAYS: i32 = 30;
pub const MAX_ACCESS_DAYS: i32 = 365;

/// The years a document's last valid day may lie in: one that a date field can show again.
const VALID_UNTIL_YEARS: std::ops::RangeInclusive<i32> = 1..=9999;

const DEFAULT_TITLE: &str = "Trust Center";
const DIGEST_PREFIX: &str = "sha256:";
const PUBLICATION_ID_LEN: usize = 32;

const EVENT_DOCUMENT_PUBLISHED: &str = "trust_center_document_published";
const EVENT_DOCUMENT_UPDATED: &str = "trust_center_document_updated";
const EVENT_DOCUMENT_WITHDRAWN: &str = "trust_center_document_withdrawn";
const EVENT_SETTINGS_UPDATED: &str = "trust_center_settings_updated";

/// Whether a Trust Center document publication is currently served publicly.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TrustCenterDocumentStatus {
    Published,
    Withdrawn,
}

/// Who may download a published Trust Center document.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema, sqlx::Type,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum TrustCenterDocumentAccess {
    /// Anyone with the page can download it.
    #[default]
    Public,
    /// Visitors see it listed and download it only through an approved access request.
    OnRequest,
}

impl TrustCenterDocumentAccess {
    fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::OnRequest => "on_request",
        }
    }
}

/// Workspace Trust Center display and subprocessor publication settings.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TrustCenterSettings {
    slug: String,
    /// The public page's address: the Trust Center site's origin when this workspace is the one
    /// `OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN` serves, otherwise `<APP_ORIGIN>/trust/<slug>`.
    public_url: String,
    title: String,
    #[schema(required = true)]
    summary: Option<String>,
    public_visible: bool,
    indexing_enabled: bool,
    privacy_requests_enabled: bool,
    questionnaire_uploads_enabled: bool,
    subprocessors_enabled: bool,
    /// Whether the public page lists the workspace's active frameworks.
    frameworks_enabled: bool,
    /// Confidentiality terms a visitor accepts before opening documents shared on request.
    #[schema(required = true)]
    nda_text: Option<String>,
    /// Version of `ndaText`; it goes up each time the text changes.
    #[schema(required = true)]
    nda_version: Option<i32>,
    /// Days an approved access request stays open, unless the approver picks another length.
    access_days: i32,
    /// Address visitors write to with security questions.
    #[schema(required = true)]
    contact_email: Option<String>,
    /// The organisation's privacy notice.
    #[schema(required = true)]
    privacy_url: Option<String>,
    /// The organisation's own links, in the order the page lists them.
    links: Vec<TrustCenterLink>,
    /// Work domains whose access requests are approved on arrival and their link emailed. Used
    /// only while the server can send email.
    auto_approve_domains: Vec<String>,
    /// Addresses and work domains whose grants open without the confidentiality terms.
    nda_exempt: Vec<String>,
    /// Addresses and domains whose access requests, questionnaires and subscriptions are dropped.
    blocked_senders: Vec<String>,
    /// Sections with content that the public page leaves out for now. Their content is kept.
    hidden_sections: Vec<PublicSection>,
    /// Accent of the public page; null keeps it neutral.
    #[schema(required = true)]
    brand_accent: Option<BrandAccent>,
    /// How the public page is laid out.
    design: PageDesign,
    /// Where the favicon is served; null when none is set.
    #[schema(required = true)]
    favicon_url: Option<String>,
    /// Questions and answers the public page lists, in order.
    faqs: Vec<TrustCenterFaq>,
    /// Security commitments the public page shows, in order.
    commitments: Vec<TrustCenterCommitment>,
    /// The organisation's own domain for the page and what DNS showed about it; null when none
    /// is set.
    #[schema(required = true)]
    custom_domain: Option<custom_domain::CustomDomain>,
    #[schema(required = true)]
    updated_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    updated_by: Option<PersonRef>,
}

/// One Trust Center disclosure record for an evidence document version, as operators see it.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TrustCenterDocument {
    id: String,
    document_id: String,
    document_title: String,
    document_version: i32,
    file_name: String,
    content_type: String,
    size_bytes: i64,
    /// SHA-256 frozen when the version was published, prefixed with `sha256:`.
    digest: String,
    public_title: String,
    #[schema(required = true)]
    public_summary: Option<String>,
    access: TrustCenterDocumentAccess,
    /// The last day the document is valid; null when it has no end. After it, a framework that
    /// names the document as its proof is listed by name only on the public page.
    #[schema(required = true)]
    valid_until: Option<NaiveDate>,
    /// `validUntil` has passed, in UTC.
    expired: bool,
    /// Whether it is shared on request as stored: it is an encrypted PDF, so its downloads do not
    /// name their requester, and an operator accepted that.
    unstamped: bool,
    /// Downloads recorded since publication, anonymous and through access requests.
    download_count: i64,
    status: TrustCenterDocumentStatus,
    published_at: DateTime<Utc>,
    published_by: PersonRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    updated_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    updated_by: Option<PersonRef>,
    #[schema(required = true)]
    withdrawn_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    withdrawn_by: Option<PersonRef>,
}

/// Read-only public subprocessor entry taken live from the vendor register (IAN-311).
/// Only the fields IAN-311 names appear here, with the catalog vendor the published name itself
/// names, so the page can show that vendor's logo; internal vendor fields are never selected or sent.
#[derive(Clone, Debug, Deserialize, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PublicSubprocessor {
    name: String,
    processing_role: ProcessingRole,
    status: VendorStatus,
    /// The ID of the public vendor catalog's entry with exactly the published name, or `null` when
    /// the catalog has none. It is worked out from the name alone and never from the catalog vendor
    /// the record was started from or linked to: a record published under another name must not
    /// name its vendor through a logo.
    #[serde(default)]
    #[sqlx(default)]
    catalog_vendor_id: Option<String>,
}

/// Operator Trust Center overview: settings, full disclosure history, and live subprocessor preview.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrustCenterOverview {
    access: Member,
    document_storage_available: bool,
    settings: TrustCenterSettings,
    documents: Vec<TrustCenterDocument>,
    published_count: i64,
    withdrawn_count: i64,
    subprocessors: Vec<PublicSubprocessor>,
    /// Active frameworks the public page lists when `settings.frameworksEnabled` is on, with the
    /// status and certificate it shows for each.
    frameworks: Vec<TrustCenterFramework>,
    /// Access requests waiting for a decision.
    pending_request_count: i64,
    /// Whether the server can email an access link, which approving by domain needs.
    email_available: bool,
}

fn deserialize_optional_nullable<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

/// Request body to update Trust Center display settings and toggle the subprocessor list.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateTrustCenterSettings {
    workspace_id: String,
    member_id: String,
    /// `updatedAt` of the settings the change was made on, null while they were never saved. When they changed since,
    /// the update is refused with `revision_changed`; without it, with `expected_updated_at_required`.
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    #[schema(value_type = Option<DateTime<Utc>>, required = true)]
    expected_updated_at: Option<Option<DateTime<Utc>>>,
    public_visible: Option<bool>,
    indexing_enabled: Option<bool>,
    /// Administrators can opt in to public privacy intake. Omit to keep the current choice.
    privacy_requests_enabled: Option<bool>,
    questionnaire_uploads_enabled: Option<bool>,
    subprocessors_enabled: bool,
    /// Public Trust Center heading, up to 160 characters; omitted preserves the current title.
    #[serde(default)]
    title: Option<String>,
    /// Public Trust Center summary, up to 2,000 characters; null or blank clears it, omitted preserves it.
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    #[schema(value_type = Option<String>)]
    summary: Option<Option<String>>,
    /// Whether the public page lists active frameworks; omitted preserves the current choice.
    #[serde(default)]
    frameworks_enabled: Option<bool>,
    /// Confidentiality terms, up to 10,000 characters; null or blank removes them, omitted
    /// preserves them. A changed text becomes a new version.
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    #[schema(value_type = Option<String>)]
    nda_text: Option<Option<String>>,
    /// Days an approved request stays open by default, 1 to 365; omitted preserves the current length.
    #[serde(default)]
    access_days: Option<i32>,
    /// Address visitors write to; null or blank removes it, omitted preserves it.
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    #[schema(value_type = Option<String>)]
    contact_email: Option<Option<String>>,
    /// An `https://` privacy notice; null or blank removes it, omitted preserves it.
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    #[schema(value_type = Option<String>)]
    privacy_url: Option<Option<String>>,
    /// The full list of links, in order; omitted preserves it.
    #[serde(default)]
    links: Option<Vec<TrustCenterLink>>,
    /// The full list of work domains approved on arrival; omitted preserves it.
    #[serde(default)]
    auto_approve_domains: Option<Vec<String>>,
    /// What the page says about each active framework; omitted preserves it. A framework left out
    /// is listed by name only.
    #[serde(default)]
    frameworks: Option<Vec<FrameworkSetting>>,
    /// The full list of addresses and work domains whose grants skip the terms; omitted preserves it.
    #[serde(default)]
    nda_exempt: Option<Vec<String>>,
    /// The full list of addresses and domains whose requests are dropped; omitted preserves it.
    #[serde(default)]
    blocked_senders: Option<Vec<String>>,
    /// The full list of sections the public page leaves out; omitted preserves it.
    #[serde(default)]
    hidden_sections: Option<Vec<PublicSection>>,
    /// Accent of the public page; null removes it, omitted preserves it.
    #[serde(default, deserialize_with = "deserialize_optional_accent")]
    #[schema(value_type = Option<BrandAccent>)]
    brand_accent: Option<Option<BrandAccent>>,
    /// How the public page is laid out; omitted preserves it.
    #[serde(default)]
    design: Option<PageDesign>,
    /// A PNG or ICO file up to 32 KB, base64-encoded; null removes it, omitted preserves it.
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    #[schema(value_type = Option<String>)]
    favicon: Option<Option<String>>,
    /// The full list of questions and answers, in order; omitted preserves it.
    #[serde(default)]
    faqs: Option<Vec<TrustCenterFaq>>,
    /// The full list of security commitments, in order; omitted preserves it.
    #[serde(default)]
    commitments: Option<Vec<TrustCenterCommitment>>,
    /// The organisation's own domain for the page; null removes it, omitted preserves it. A new
    /// domain gets a new proof to publish and starts unverified.
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    #[schema(value_type = Option<String>)]
    custom_domain: Option<Option<String>>,
}

fn deserialize_optional_accent<'de, D>(
    deserializer: D,
) -> Result<Option<Option<BrandAccent>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

/// Response after updating Trust Center settings.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrustCenterSettingsResponse {
    access: Member,
    settings: TrustCenterSettings,
}

/// Request body to publish an existing workspace evidence document on the Trust Center.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublishTrustCenterDocument {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    document_id: String,
    /// Specific evidence document version to publish; defaults to the document's latest version.
    #[serde(default)]
    version: Option<i32>,
    /// Public display title, up to 160 characters; defaults to the evidence document's title.
    #[serde(default)]
    public_title: Option<String>,
    /// Optional public description shown alongside the document, up to 2,000 characters.
    #[serde(default)]
    public_summary: Option<String>,
    /// Explicit operator acknowledgement required before publishing an `internal`, `confidential`,
    /// or `restricted` evidence document publicly on the Trust Center.
    #[serde(default)]
    confirm_non_public_disclosure: bool,
    /// Who may download it; defaults to anyone.
    #[serde(default)]
    access: TrustCenterDocumentAccess,
    /// The last day the document is valid, such as the end of a certificate; omitted for no end.
    #[serde(default)]
    valid_until: Option<NaiveDate>,
    /// Accepts that a PDF shared on request is downloaded as stored, without the line that names
    /// its requester, when it is encrypted and cannot carry one. Any other PDF is still stamped.
    #[serde(default)]
    allow_unstamped: bool,
}

/// Response after publishing or withdrawing a Trust Center document.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrustCenterDocumentResponse {
    access: Member,
    document: TrustCenterDocument,
}

/// Request body to update a published Trust Center document's display metadata or publish a newer
/// version of the same evidence document in place without withdrawing it.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateTrustCenterDocument {
    workspace_id: String,
    member_id: String,
    /// Evidence document version of the same document to publish in place; omitted preserves the current version.
    #[serde(default)]
    version: Option<i32>,
    /// Public display title, up to 160 characters; omitted preserves the current title.
    #[serde(default)]
    public_title: Option<String>,
    /// Optional public description, up to 2,000 characters; null or blank clears it, omitted preserves it.
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    #[schema(value_type = Option<String>)]
    public_summary: Option<Option<String>>,
    /// Explicit operator acknowledgement required before switching to a different version of an
    /// `internal`, `confidential`, or `restricted` evidence document, or before one shared on
    /// request becomes a public download.
    #[serde(default)]
    confirm_non_public_disclosure: bool,
    /// Who may download it; omitted preserves the current choice.
    #[serde(default)]
    access: Option<TrustCenterDocumentAccess>,
    /// The last day the document is valid; null clears it, omitted preserves it.
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    #[schema(value_type = Option<NaiveDate>)]
    valid_until: Option<Option<NaiveDate>>,
    /// Accepts that a PDF this update shares on request is downloaded as stored, without the line
    /// that names its requester, when it is encrypted and cannot carry one.
    #[serde(default)]
    allow_unstamped: bool,
    /// The publication's `updatedAt` as the editor read it, or its `publishedAt` when it had none.
    /// An update of a publication that changed since is refused with `revision_changed`. Required
    /// with a non-public disclosure acknowledgement, which confirms what the editor read.
    #[serde(default)]
    expected_updated_at: Option<DateTime<Utc>>,
}

/// What a framework shown as compliant reads once its proof is withdrawn.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UnprovenStatus {
    /// Stays as it is, without a proof.
    Keep,
    InProgress,
    /// Listed by name only.
    Unset,
}

impl UnprovenStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::InProgress => "in_progress",
            Self::Unset => "unset",
        }
    }
}

/// Request body to withdraw a published Trust Center document immediately.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WithdrawTrustCenterDocument {
    workspace_id: String,
    member_id: String,
    /// What the frameworks shown as compliant with this document as their proof read from now on.
    /// Required while there is one. `keep` is refused once the document's last valid day has passed.
    /// From then on the answer covers every part of such a framework, not only the part this document proves.
    framework_status: Option<UnprovenStatus>,
}

/// One currently published document as anonymous Trust Center visitors see it.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PublicTrustCenterDocument {
    id: String,
    title: String,
    #[schema(required = true)]
    summary: Option<String>,
    file_name: String,
    content_type: String,
    size_bytes: i64,
    published_at: DateTime<Utc>,
    access: TrustCenterDocumentAccess,
    /// Anonymous download path; null for a document shared on request.
    #[schema(required = true)]
    download_path: Option<String>,
}

/// Anonymous Trust Center payload: display info, currently published documents, and optional subprocessors.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PublicTrustCenter {
    slug: String,
    title: String,
    #[schema(required = true)]
    summary: Option<String>,
    #[schema(required = true)]
    updated_at: Option<DateTime<Utc>>,
    documents: Vec<PublicTrustCenterDocument>,
    /// Published policies with a revision in force, by title.
    policies: Vec<policies::PublicTrustCenterPolicy>,
    updates: Vec<updates::TrustCenterUpdate>,
    email_enabled: bool,
    privacy_requests_enabled: bool,
    questionnaire_uploads_enabled: bool,
    subprocessors_enabled: bool,
    subprocessors: Vec<PublicSubprocessor>,
    /// Active frameworks, listed only when the workspace chose to show them.
    frameworks: Vec<PublicFramework>,
    /// Whether a visitor must accept confidentiality terms before opening documents shared on request.
    nda_required: bool,
    /// Address visitors write to with security questions.
    #[schema(required = true)]
    contact_email: Option<String>,
    /// The organisation's privacy notice.
    #[schema(required = true)]
    privacy_url: Option<String>,
    links: Vec<TrustCenterLink>,
    /// Accent of the page; null keeps it neutral.
    #[schema(required = true)]
    brand_accent: Option<BrandAccent>,
    /// How the page is laid out.
    design: PageDesign,
    /// Where the organisation's favicon is served: the one set for the Trust Center, else the icon
    /// made from the workspace's logo; null when it has neither.
    #[schema(required = true)]
    favicon_url: Option<String>,
    /// Where the workspace's logo is served; null when none is uploaded.
    #[schema(required = true)]
    logo_url: Option<String>,
    faqs: Vec<TrustCenterFaq>,
    /// Security commitments the organisation states about itself, in order.
    commitments: Vec<TrustCenterCommitment>,
}

#[derive(FromRow)]
struct StoredSettings {
    title: String,
    summary: Option<String>,
    public_visible: bool,
    indexing_enabled: bool,
    privacy_requests_enabled: bool,
    questionnaire_uploads_enabled: bool,
    subprocessors_enabled: bool,
    frameworks_enabled: bool,
    nda_text: Option<String>,
    nda_version: Option<i32>,
    access_days: i32,
    contact_email: Option<String>,
    privacy_url: Option<String>,
    auto_approve_domains: Vec<String>,
    nda_exempt: Vec<String>,
    blocked_senders: Vec<String>,
    hidden_sections: Vec<String>,
    brand_accent: Option<BrandAccent>,
    design: PageDesign,
    favicon: Option<Vec<u8>>,
    custom_domain: Option<String>,
    custom_domain_token: Option<String>,
    custom_domain_verified_at: Option<DateTime<Utc>>,
    custom_domain_checked_at: Option<DateTime<Utc>>,
    custom_domain_alias: Option<String>,
    custom_domain_certificate: Option<String>,
    custom_domain_certificate_at: Option<DateTime<Utc>>,
    updated_at: DateTime<Utc>,
    #[sqlx(json)]
    updated_by: PersonRef,
}

#[derive(FromRow)]
struct StoredDocument {
    id: String,
    document_id: String,
    document_title: String,
    document_version: i32,
    file_name: String,
    content_type: String,
    size_bytes: i64,
    digest: String,
    public_title: String,
    public_summary: Option<String>,
    access: TrustCenterDocumentAccess,
    valid_until: Option<NaiveDate>,
    expired: bool,
    unstamped: bool,
    download_count: i64,
    published_at: DateTime<Utc>,
    #[sqlx(json)]
    published_by: PersonRef,
    updated_at: Option<DateTime<Utc>>,
    #[sqlx(json(nullable))]
    updated_by: Option<PersonRef>,
    withdrawn_at: Option<DateTime<Utc>>,
    #[sqlx(json(nullable))]
    withdrawn_by: Option<PersonRef>,
}

impl From<StoredDocument> for TrustCenterDocument {
    fn from(row: StoredDocument) -> Self {
        let status = if row.withdrawn_at.is_some() {
            TrustCenterDocumentStatus::Withdrawn
        } else {
            TrustCenterDocumentStatus::Published
        };
        Self {
            id: row.id,
            document_id: row.document_id,
            document_title: row.document_title,
            document_version: row.document_version,
            file_name: row.file_name,
            content_type: row.content_type,
            size_bytes: row.size_bytes,
            digest: row.digest,
            public_title: row.public_title,
            public_summary: row.public_summary,
            access: row.access,
            valid_until: row.valid_until,
            expired: row.expired,
            unstamped: row.unstamped,
            download_count: row.download_count,
            status,
            published_at: row.published_at,
            published_by: row.published_by,
            updated_at: row.updated_at,
            updated_by: row.updated_by,
            withdrawn_at: row.withdrawn_at,
            withdrawn_by: row.withdrawn_by,
        }
    }
}

#[derive(FromRow)]
struct StoredPublicDocument {
    id: String,
    title: String,
    summary: Option<String>,
    file_name: String,
    content_type: String,
    size_bytes: i64,
    published_at: DateTime<Utc>,
    access: TrustCenterDocumentAccess,
}

#[derive(FromRow)]
struct StoredDownload {
    document_version: i32,
    content_digest: String,
    content_type: String,
    file_name: String,
}

fn bind_actor(member: &Member, workspace_id: &str, member_id: &str) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

/// Keep an existing visibility decision stable while accepting a public form or publishing.
async fn is_visible(connection: &mut PgConnection, slug: &str) -> Result<bool, AppError> {
    let present: Option<String> =
        sqlx::query_scalar("SELECT id FROM workspaces WHERE id = $1 FOR KEY SHARE")
            .bind(slug)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
    if present.is_none() {
        return Ok(false);
    }
    // The exclusive settings lock also covers the first save, when there is no row yet.
    sqlx::query(
        "SELECT pg_advisory_xact_lock_shared(hashtextextended('trust_center_settings:' || $1, 0))",
    )
    .bind(slug)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let visible: Option<bool> = sqlx::query_scalar(
        "SELECT public_visible FROM trust_center_settings WHERE workspace_id = $1 FOR SHARE",
    )
    .bind(slug)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    match visible {
        Some(visible) => Ok(visible),
        None => is_public(connection, slug).await,
    }
}

/// [`trust_center_is_public_sql!`](open_compliance_core::trust_center_is_public_sql) for a
/// `workspace` that is an SQL expression in the code (`'static`), never request input. Every public
/// read and write asks this, so none stays open while the page is closed.
pub(crate) fn is_public_sql(workspace: &'static str) -> String {
    format!(
        open_compliance_core::trust_center_is_public_sql!("{workspace}"),
        workspace = workspace
    )
}

/// Whether the Trust Center of `workspace` is public now. See [`is_public_sql`].
async fn is_public(connection: &mut PgConnection, workspace: &str) -> Result<bool, AppError> {
    let statement = format!("SELECT {}", is_public_sql("$1"));
    sqlx::query_scalar(sqlx::AssertSqlSafe(statement))
        .bind(workspace)
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// Hold the visibility and settings locks through the public write.
async fn public_intake(
    state: &AppState,
    slug: &str,
) -> Result<Transaction<'static, Postgres>, AppError> {
    state.access.require_private_mode()?;
    if !valid_id(slug) || slug == access::DEMO_WORKSPACE {
        return Err(not_found());
    }
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    if !is_visible(&mut tx, slug).await? {
        return Err(not_found());
    }
    Ok(tx)
}

/// A public form of the Trust Center, counted on its own.
#[derive(Clone, Copy, Debug)]
enum IntakeForm {
    AccessRequest,
    Questionnaire,
    Privacy,
    Subscription,
}

impl IntakeForm {
    /// The form's name in `trust_center_intake_limits.kind`.
    const fn kind(self) -> &'static str {
        match self {
            Self::AccessRequest => "access_request",
            Self::Questionnaire => "questionnaire",
            Self::Privacy => "privacy",
            Self::Subscription => "subscription",
        }
    }

    /// Most submissions a workspace accepts in one hour, from everyone together.
    const fn per_hour(self) -> i32 {
        match self {
            Self::AccessRequest | Self::Questionnaire => access_requests::MAX_REQUESTS_PER_HOUR,
            Self::Privacy | Self::Subscription => 100,
        }
    }

    /// What one address may send of it. At most half the workspace's hour, so one visitor never
    /// closes the form for everyone, and far more than the people behind one office address
    /// send to one company. The day keeps one address from filling a queue someone must clear by
    /// hand; it is a fifth of `MAX_PENDING_REQUESTS`.
    const fn share(self) -> FormShare {
        match self {
            Self::AccessRequest | Self::Questionnaire | Self::Privacy => FormShare {
                per_hour: 15,
                per_day: 40,
            },
            Self::Subscription => FormShare {
                per_hour: 50,
                per_day: 200,
            },
        }
    }
}

/// Who sends a public form: the address their share is counted under, when it can be told.
pub struct Visitor {
    throttle: Option<SignInThrottle>,
    source: Option<IpAddr>,
}

impl<S: Send + Sync> FromRequestParts<S> for Visitor {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let peer = PeerAddr::from_request_parts(parts, state).await?;
        let throttle = parts.extensions.get::<SignInThrottle>().cloned();
        let source = throttle
            .as_ref()
            .and_then(|throttle| throttle.visitor_source(peer, &parts.headers));
        Ok(Self { throttle, source })
    }
}

/// Serialize each public form's writes and cap them independently per workspace. The visitor's
/// own share comes first, so what is refused there uses up nothing of the workspace's. Call it
/// once the workspace is known to exist: the share is kept per workspace.
async fn limit_intake(
    connection: &mut PgConnection,
    slug: &str,
    form: IntakeForm,
    visitor: &Visitor,
) -> Result<(), AppError> {
    if let (Some(throttle), Some(source)) = (&visitor.throttle, visitor.source) {
        throttle.admit_public_form(source, slug, form.kind(), form.share())?;
    }
    let count: i32 = sqlx::query_scalar(
        "INSERT INTO trust_center_intake_limits AS l (workspace_id, kind) VALUES ($1, $2)
         ON CONFLICT (workspace_id, kind) DO UPDATE SET
            started_at = CASE WHEN l.started_at <= statement_timestamp() - interval '1 hour'
                              THEN statement_timestamp() ELSE l.started_at END,
            submissions = CASE WHEN l.started_at <= statement_timestamp() - interval '1 hour'
                               THEN 1 ELSE l.submissions + 1 END
         RETURNING submissions",
    )
    .bind(slug)
    .bind(form.kind())
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if count > form.per_hour() {
        return Err(AppError::too_many_requests(ErrorCode::RateLimited));
    }
    Ok(())
}

/// Whether the team blocked the address, its domain or a domain above it. What a blocked sender sends is dropped and
/// answered like any other, so that the answer never tells them.
async fn is_blocked(
    connection: &mut PgConnection,
    slug: &str,
    email: &str,
) -> Result<bool, AppError> {
    let blocked: Option<Vec<String>> = sqlx::query_scalar(
        "SELECT blocked_senders FROM trust_center_settings WHERE workspace_id = $1",
    )
    .bind(slug)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mailbox = mailbox_key(email);
    let email = email.trim().to_lowercase();
    let Some((_, domain)) = email.rsplit_once('@') else {
        return Ok(false);
    };
    Ok(blocked.is_some_and(|blocked| {
        blocked.iter().any(|entry| {
            if entry.contains('@') {
                return mailbox_key(entry) == mailbox;
            }
            // `mail.example.com` is under `example.com`; `notexample.com` is not.
            let above = domain.strip_suffix(entry.as_str());
            above.is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        })
    }))
}

/// One text for every way to write the same mailbox: in lower case, without a `+tag`, and without
/// dots at Gmail, which ignores them. Compare with it only; mail goes to the address as typed.
fn mailbox_key(email: &str) -> String {
    let email = email.trim().to_lowercase();
    let Some((local, domain)) = email.rsplit_once('@') else {
        return email;
    };
    let local = match local.split_once('+') {
        Some((name, _)) if !name.is_empty() => name,
        _ => local,
    };
    if matches!(domain, "gmail.com" | "googlemail.com") {
        return format!("{}@gmail.com", local.replace('.', ""));
    }
    format!("{local}@{domain}")
}

/// The public page's canonical address for `workspace_id`.
pub(crate) fn public_url(access: &access::AccessPolicy, workspace_id: &str) -> String {
    match access.trust_center_of(workspace_id) {
        Some(site) => site.page_url(),
        None => format!("{}/trust/{workspace_id}", access.origin()),
    }
}

fn public_download_path(slug: &str, id: &str) -> String {
    format!("/api/public/trust-center/{slug}/documents/{id}/download")
}

fn document_select_sql() -> String {
    format!(
        "SELECT t.id, t.document_id::text AS document_id, d.title AS document_title,
                t.document_version, v.file_name, v.content_type, v.size_bytes,
                '{DIGEST_PREFIX}' || t.content_digest AS digest,
                t.public_title, t.public_summary, t.access, t.valid_until,
                {expired} AS expired,
                t.unstamped_confirmed_by_member_id IS NOT NULL AS unstamped,
                (SELECT coalesce(sum(dl.downloads), 0) FROM trust_center_document_downloads dl
                 WHERE (dl.workspace_id, dl.trust_center_document_id) = (t.workspace_id, t.id))
                    AS download_count,
                t.published_at,
                {published_by} AS published_by, t.updated_at,
                {updated_by} AS updated_by, t.withdrawn_at,
                {withdrawn_by} AS withdrawn_by
         FROM trust_center_documents t
         JOIN evidence_documents d
           ON (d.workspace_id, d.id) = (t.workspace_id, t.document_id)
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version, v.content_digest)
            = (t.workspace_id, t.document_id, t.document_version, t.content_digest)",
        expired = proof_expiry::EXPIRED,
        published_by = person_json("t.workspace_id", "t.published_by_member_id"),
        updated_by = person_json("t.workspace_id", "t.updated_by_member_id"),
        withdrawn_by = person_json("t.workspace_id", "t.withdrawn_by_member_id"),
    )
}

async fn load_settings(
    connection: &mut PgConnection,
    access: &access::AccessPolicy,
    workspace_id: &str,
) -> Result<TrustCenterSettings, AppError> {
    let public_url = public_url(access, workspace_id);
    let statement = format!(
        "SELECT s.title, s.summary, s.public_visible, s.indexing_enabled, s.privacy_requests_enabled, s.questionnaire_uploads_enabled,
                s.subprocessors_enabled, s.frameworks_enabled,
                n.body AS nda_text, s.nda_version, s.access_days, s.contact_email,
                s.privacy_url, s.auto_approve_domains, s.nda_exempt, s.blocked_senders, s.hidden_sections, s.brand_accent,
                s.design, s.favicon, s.custom_domain, s.custom_domain_token, s.custom_domain_verified_at,
                s.custom_domain_checked_at, s.custom_domain_alias, s.custom_domain_certificate,
                s.custom_domain_certificate_at, s.updated_at,
                {updated_by} AS updated_by
         FROM trust_center_settings s
         LEFT JOIN trust_center_nda_versions n
           ON (n.workspace_id, n.version) = (s.workspace_id, s.nda_version)
         WHERE s.workspace_id = $1",
        updated_by = person_json("s.workspace_id", "s.updated_by_member_id"),
    );
    let stored = sqlx::query_as::<_, StoredSettings>(sqlx::AssertSqlSafe(&statement[..]))
        .bind(workspace_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    let links = extras::load_links(connection, workspace_id).await?;
    let faqs = branding::load_faqs(connection, workspace_id).await?;
    let commitments = branding::load_commitments(connection, workspace_id).await?;
    Ok(match stored {
        Some(row) => TrustCenterSettings {
            slug: workspace_id.to_owned(),
            public_url,
            title: row.title,
            summary: row.summary,
            public_visible: row.public_visible,
            indexing_enabled: row.indexing_enabled,
            privacy_requests_enabled: row.privacy_requests_enabled,
            questionnaire_uploads_enabled: row.questionnaire_uploads_enabled,
            subprocessors_enabled: row.subprocessors_enabled,
            frameworks_enabled: row.frameworks_enabled,
            nda_text: row.nda_text,
            nda_version: row.nda_version,
            access_days: row.access_days,
            contact_email: row.contact_email,
            privacy_url: row.privacy_url,
            links,
            auto_approve_domains: row.auto_approve_domains,
            nda_exempt: row.nda_exempt,
            blocked_senders: row.blocked_senders,
            hidden_sections: branding::stored_sections(&row.hidden_sections),
            brand_accent: row.brand_accent,
            design: row.design,
            favicon_url: row
                .favicon
                .map(|bytes| branding::favicon_path(workspace_id, &bytes)),
            faqs,
            commitments,
            custom_domain: row
                .custom_domain
                .zip(row.custom_domain_token)
                .map(|(domain, token)| {
                    custom_domain::view(
                        access,
                        workspace_id,
                        custom_domain::StoredDomain {
                            domain,
                            token,
                            verified_at: row.custom_domain_verified_at,
                            checked_at: row.custom_domain_checked_at,
                            alias: row.custom_domain_alias,
                            certificate: row.custom_domain_certificate,
                            certificate_at: row.custom_domain_certificate_at,
                        },
                    )
                }),
            updated_at: Some(row.updated_at),
            updated_by: Some(row.updated_by),
        },
        None => TrustCenterSettings {
            slug: workspace_id.to_owned(),
            public_url,
            title: DEFAULT_TITLE.to_owned(),
            summary: None,
            public_visible: is_public(connection, workspace_id).await?,
            indexing_enabled: true,
            privacy_requests_enabled: false,
            questionnaire_uploads_enabled: false,
            subprocessors_enabled: false,
            frameworks_enabled: false,
            nda_text: None,
            nda_version: None,
            access_days: DEFAULT_ACCESS_DAYS,
            contact_email: None,
            privacy_url: None,
            links,
            auto_approve_domains: Vec::new(),
            nda_exempt: Vec::new(),
            blocked_senders: Vec::new(),
            hidden_sections: Vec::new(),
            brand_accent: None,
            design: PageDesign::default(),
            favicon_url: None,
            faqs,
            commitments,
            custom_domain: None,
            updated_at: None,
            updated_by: None,
        },
    })
}

/// The `WHERE` condition that selects the vendors a Trust Center lists as subprocessors from
/// `vendor_current v`: the workspace's subprocessors that are in use. `workspace` is an SQL
/// expression for the workspace ID, a literal in the code (`'static`), never request input. The page lists exactly these ([`load_subprocessors`]) and the
/// sitemaps ask whether there is one, so the two cannot drift apart.
pub(crate) fn listed_subprocessor_condition(workspace: &'static str) -> String {
    format!(
        "v.workspace_id = {workspace}
           AND v.processing_role = 'subprocessor'
           AND v.status = 'in_use'"
    )
}

/// The SQL value for when a workspace's public page last changed: its settings, a document published,
/// edited or withdrawn, a policy published or replaced by a later revision, an update posted, and,
/// while the page shows them, the subprocessors and the active frameworks. A vendor's revision counts only when it changes a name the page lists, or
/// whether the page lists it: other work on the vendor register is not public. `workspace` is an SQL
/// expression, as in [`listed_subprocessor_condition`]. The page and the sitemaps both state this
/// time.
pub(crate) fn last_changed_sql(workspace: &'static str) -> String {
    format!(
        "GREATEST(
             (SELECT updated_at FROM trust_center_settings WHERE workspace_id = {workspace}),
             (SELECT max(GREATEST(published_at, updated_at, withdrawn_at))
              FROM trust_center_documents WHERE workspace_id = {workspace}),
             (SELECT max(published_at) FROM trust_center_updates WHERE workspace_id = {workspace}),
             {policies},
             (SELECT max(a.recorded_at) FROM framework_pack_activations a
              WHERE a.workspace_id = {workspace}
                AND EXISTS (SELECT 1 FROM trust_center_settings shown
                            WHERE shown.workspace_id = {workspace} AND shown.frameworks_enabled)),
             (SELECT max(change.revised_at)
              FROM (SELECT v.revised_at, listed.name,
                           lag(listed.name) OVER (PARTITION BY v.vendor_id ORDER BY v.revision) AS before
                    FROM vendor_revisions v
                    CROSS JOIN LATERAL (SELECT CASE WHEN {condition} THEN v.name END AS name) listed
                    WHERE v.workspace_id = {workspace}) change
              WHERE change.name IS DISTINCT FROM change.before
                AND EXISTS (SELECT 1 FROM trust_center_settings shown
                            WHERE shown.workspace_id = {workspace} AND shown.subprocessors_enabled))
         )",
        condition = listed_subprocessor_condition(workspace),
        policies = policies::last_changed_sql(workspace),
    )
}

async fn load_subprocessors(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Vec<PublicSubprocessor>, AppError> {
    let statement = format!(
        "SELECT v.name, v.processing_role, v.status
         FROM vendor_current v
         WHERE {}
         ORDER BY lower(v.name) ASC, v.vendor_id ASC",
        listed_subprocessor_condition("$1")
    );
    let mut listed = sqlx::query_as::<_, PublicSubprocessor>(sqlx::AssertSqlSafe(&statement[..]))
        .bind(workspace_id)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;
    // The logo follows the published name and nothing else, so the stored catalog link is never read here.
    for entry in &mut listed {
        entry.catalog_vendor_id = catalog::id_named(&entry.name).map(str::to_owned);
    }
    Ok(listed)
}

async fn load_document(
    connection: &mut PgConnection,
    workspace_id: &str,
    id: &str,
) -> Result<Option<TrustCenterDocument>, AppError> {
    let statement = format!(
        "{} WHERE t.workspace_id = $1 AND t.id = $2",
        document_select_sql()
    );
    let row = sqlx::query_as::<_, StoredDocument>(sqlx::AssertSqlSafe(&statement[..]))
        .bind(workspace_id)
        .bind(id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(row.map(TrustCenterDocument::from))
}

async fn load_document_by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
) -> Result<Option<TrustCenterDocument>, AppError> {
    let statement = format!(
        "{} WHERE t.workspace_id = $1 AND t.published_by_member_id = $2 AND t.request_id = $3",
        document_select_sql()
    );
    let row = sqlx::query_as::<_, StoredDocument>(sqlx::AssertSqlSafe(&statement[..]))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(request_id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(row.map(TrustCenterDocument::from))
}

#[utoipa::path(
    get, path = "/api/trust-center", operation_id = "getTrustCenter",
    responses(
        (status = 200, description = "Trust Center settings, published and withdrawn document history, and live subprocessor preview", body = TrustCenterOverview),
        (status = 404, description = "Trust Center unavailable in this workspace", body = ApiError),
        (status = 500, description = "Trust Center could not be read", body = ApiError)
    )
)]
pub async fn overview(
    State(state): State<AppState>,
    headers: HeaderMap,
    mailer: Option<Extension<Mailer>>,
) -> Result<Json<TrustCenterOverview>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let settings = load_settings(&mut tx, &state.access, &member.workspace_id).await?;
    let (published_count, withdrawn_count): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE withdrawn_at IS NULL),
                count(*) FILTER (WHERE withdrawn_at IS NOT NULL)
         FROM trust_center_documents
         WHERE workspace_id = $1",
    )
    .bind(&member.workspace_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let list_sql = format!(
        "{} WHERE t.workspace_id = $1 ORDER BY t.published_at DESC, t.id DESC",
        document_select_sql()
    );
    let documents: Vec<TrustCenterDocument> =
        sqlx::query_as::<_, StoredDocument>(sqlx::AssertSqlSafe(&list_sql[..]))
            .bind(&member.workspace_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
            .into_iter()
            .map(TrustCenterDocument::from)
            .collect();
    let subprocessors = load_subprocessors(&mut tx, &member.workspace_id).await?;
    let frameworks = extras::load_frameworks(&mut tx, &member.workspace_id).await?;
    let pending_request_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM trust_center_access_requests
         WHERE workspace_id = $1 AND status = 'pending'",
    )
    .bind(&member.workspace_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(TrustCenterOverview {
        access: member,
        document_storage_available: state.evidence_store.is_some(),
        settings,
        documents,
        published_count,
        withdrawn_count,
        subprocessors,
        frameworks,
        pending_request_count,
        email_available: mailer.is_some(),
    }))
}

/// A settings update too large for the limit says so; any other unreadable body is invalid.
fn json_rejection(rejection: JsonRejection) -> AppError {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        AppError::payload_too_large(ErrorCode::PayloadTooLarge)
    } else {
        invalid()
    }
}

#[utoipa::path(
    put, path = "/api/trust-center/settings", operation_id = "updateTrustCenterSettings",
    request_body = UpdateTrustCenterSettings,
    responses(
        (status = 200, description = "Trust Center settings updated and recorded in Activity", body = TrustCenterSettingsResponse),
        (status = 400, description = "Invalid Trust Center settings", body = ApiError),
        (status = 403, description = "Changing public privacy intake requires workspace administration", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "Another workspace already uses this custom domain, the settings changed since they were read, or a framework stays compliant while its document past the last valid day is removed (framework_status_undecided)", body = ApiError),
        (status = 413, description = "The settings update is larger than its limit", body = ApiError),
        (status = 422, description = "The PDF record of accepted terms could not show some characters of the new terms, or the malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored", body = crate::control_register::policies::pdf::MissingCharacters),
        (status = 500, description = "Trust Center settings could not be stored", body = ApiError),
        (status = 503, description = "The malware scanner did not answer (malware_scanner_unavailable)", body = ApiError)
    )
)]
pub async fn update_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<UpdateTrustCenterSettings>, JsonRejection>,
) -> Result<Json<TrustCenterSettingsResponse>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let Json(input) = payload.map_err(json_rejection)?;
    if let Some(Some(raw)) = &input.favicon {
        let bytes = branding::favicon(raw)?.bytes;
        malware_scan::check(&state.pool, &member, FAVICON_NAME, &bytes).await?;
    }
    let (mut tx, member) = access::guard(&state, &headers).await?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if (input.privacy_requests_enabled.is_some() || input.questionnaire_uploads_enabled.is_some())
        && !member.has_workspace_administration()
    {
        return Err(route_guard::wrong_role_error());
    }

    #[derive(FromRow)]
    struct Existing {
        title: String,
        summary: Option<String>,
        frameworks_enabled: bool,
        nda_text: Option<String>,
        nda_version: Option<i32>,
        access_days: i32,
        contact_email: Option<String>,
        privacy_url: Option<String>,
        auto_approve_domains: Vec<String>,
        nda_exempt: Vec<String>,
        blocked_senders: Vec<String>,
        hidden_sections: Vec<String>,
        brand_accent: Option<BrandAccent>,
        design: PageDesign,
        favicon: Option<Vec<u8>>,
        favicon_content_type: Option<String>,
        updated_at: Option<DateTime<Utc>>,
    }
    // Serialize settings writes per workspace: the first save has no row to lock, and the NDA
    // version number below must not be chosen twice.
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('trust_center_settings:' || $1, 0))",
    )
    .bind(&member.workspace_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let existing: Option<Existing> = sqlx::query_as(
        "SELECT s.title, s.summary, s.frameworks_enabled, n.body AS nda_text, s.nda_version,
                s.access_days, s.contact_email, s.privacy_url, s.auto_approve_domains,
                s.nda_exempt, s.blocked_senders, s.hidden_sections, s.brand_accent, s.design, s.favicon,
                s.favicon_content_type, s.updated_at
         FROM trust_center_settings s
         LEFT JOIN trust_center_nda_versions n
           ON (n.workspace_id, n.version) = (s.workspace_id, s.nda_version)
         WHERE s.workspace_id = $1
         FOR UPDATE OF s",
    )
    .bind(&member.workspace_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let expected = input
        .expected_updated_at
        .ok_or_else(|| errors::invalid_code(ErrorCode::ExpectedUpdatedAtRequired))?;
    if expected != existing.as_ref().and_then(|row| row.updated_at) {
        return Err(errors::conflict(ErrorCode::RevisionChanged));
    }

    let existing = existing.unwrap_or_else(|| Existing {
        title: DEFAULT_TITLE.to_owned(),
        summary: None,
        frameworks_enabled: false,
        nda_text: None,
        nda_version: None,
        access_days: DEFAULT_ACCESS_DAYS,
        contact_email: None,
        privacy_url: None,
        auto_approve_domains: Vec::new(),
        nda_exempt: Vec::new(),
        blocked_senders: Vec::new(),
        hidden_sections: Vec::new(),
        brand_accent: None,
        design: PageDesign::default(),
        favicon: None,
        favicon_content_type: None,
        updated_at: None,
    });
    let title = match input.title.as_deref() {
        Some(raw) => text(raw, TITLE_MAX)?,
        None => existing.title,
    };
    let summary = match input.summary {
        None => existing.summary,
        Some(None) => None,
        Some(Some(raw)) => optional_text(Some(&raw), TEXT_MAX)?,
    };
    let frameworks_enabled = input
        .frameworks_enabled
        .unwrap_or(existing.frameworks_enabled);
    let access_days = match input.access_days {
        Some(days) if (1..=MAX_ACCESS_DAYS).contains(&days) => days,
        Some(_) => return Err(invalid()),
        None => existing.access_days,
    };
    let contact_email = match input.contact_email {
        None => existing.contact_email,
        Some(raw) => extras::contact_email(raw.as_deref())?,
    };
    let privacy_url = match input.privacy_url {
        None => existing.privacy_url,
        Some(raw) => extras::https_url(raw.as_deref())?,
    };
    let auto_approve_domains = match input.auto_approve_domains {
        None => existing.auto_approve_domains,
        Some(raw) => extras::approved_domains(raw, &existing.auto_approve_domains)?,
    };
    let hidden_sections = match input.hidden_sections {
        None => existing.hidden_sections,
        Some(sections) => branding::section_names(&sections),
    };
    let nda_exempt = match input.nda_exempt {
        None => existing.nda_exempt,
        Some(raw) => branding::sender_list(raw)?,
    };
    let blocked_senders = match input.blocked_senders {
        None => existing.blocked_senders,
        Some(raw) => branding::sender_list(raw)?,
    };
    let brand_accent = input.brand_accent.unwrap_or(existing.brand_accent);
    let design = input.design.unwrap_or(existing.design);
    let (favicon, favicon_content_type) = match input.favicon {
        None => (existing.favicon, existing.favicon_content_type),
        Some(None) => (None, None),
        Some(Some(raw)) => {
            let accepted = branding::favicon(&raw)?;
            (Some(accepted.bytes), Some(accepted.content_type.to_owned()))
        }
    };
    let links = input.links.map(extras::links).transpose()?;
    let faqs = input.faqs.map(branding::faqs).transpose()?;
    let commitments = input.commitments.map(branding::commitments).transpose()?;
    let nda_text = match input.nda_text {
        None => existing.nda_text.clone(),
        Some(None) => None,
        Some(Some(raw)) if raw.trim().is_empty() => None,
        Some(Some(raw)) => Some(multiline_text(
            &raw,
            NDA_TEXT_MAX,
            ErrorCode::InvalidRequest,
        )?),
    };
    if let Some(body) = nda_text.as_ref().filter(|_| nda_text != existing.nda_text) {
        // The record a visitor accepts the terms with prints them.
        require_printable(body)?;
    }
    let nda_version = if nda_text == existing.nda_text {
        existing.nda_version
    } else if let Some(body) = &nda_text {
        let version: i32 = sqlx::query_scalar(
            "INSERT INTO trust_center_nda_versions (workspace_id, version, body, recorded_by_member_id)
             SELECT $1, coalesce(max(version), 0) + 1, $2, $3
             FROM trust_center_nda_versions WHERE workspace_id = $1
             RETURNING version",
        )
        .bind(&member.workspace_id)
        .bind(body)
        .bind(&member.member_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        Some(version)
    } else {
        None
    };

    sqlx::query(
        "INSERT INTO trust_center_settings
             (workspace_id, title, summary, subprocessors_enabled, frameworks_enabled,
              nda_version, access_days, updated_by_member_id, contact_email, privacy_url,
              auto_approve_domains, nda_exempt, brand_accent, favicon, favicon_content_type,
              public_visible, indexing_enabled, privacy_requests_enabled, questionnaire_uploads_enabled,
              hidden_sections, design, blocked_senders, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
                 COALESCE($16, (SELECT trust_center_open_by_default FROM workspaces WHERE id = $1)),
                 COALESCE($17, true), COALESCE($18, false), COALESCE($19, false),
                 $20, $21, $22, statement_timestamp())
         ON CONFLICT (workspace_id) DO UPDATE
             SET title = EXCLUDED.title,
                 summary = EXCLUDED.summary,
                 public_visible = COALESCE($16, trust_center_settings.public_visible),
                 indexing_enabled = COALESCE($17, trust_center_settings.indexing_enabled),
                 privacy_requests_enabled = COALESCE($18, trust_center_settings.privacy_requests_enabled),
                 questionnaire_uploads_enabled = COALESCE($19, trust_center_settings.questionnaire_uploads_enabled),
                 subprocessors_enabled = EXCLUDED.subprocessors_enabled,
                 frameworks_enabled = EXCLUDED.frameworks_enabled,
                 nda_version = EXCLUDED.nda_version,
                 access_days = EXCLUDED.access_days,
                 contact_email = EXCLUDED.contact_email,
                 privacy_url = EXCLUDED.privacy_url,
                 auto_approve_domains = EXCLUDED.auto_approve_domains,
                 nda_exempt = EXCLUDED.nda_exempt,
                 blocked_senders = EXCLUDED.blocked_senders,
                 hidden_sections = EXCLUDED.hidden_sections,
                 brand_accent = EXCLUDED.brand_accent,
                 design = EXCLUDED.design,
                 favicon = EXCLUDED.favicon,
                 favicon_content_type = EXCLUDED.favicon_content_type,
                 updated_by_member_id = EXCLUDED.updated_by_member_id,
                 updated_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(&title)
    .bind(&summary)
    .bind(input.subprocessors_enabled)
    .bind(frameworks_enabled)
    .bind(nda_version)
    .bind(access_days)
    .bind(&member.member_id)
    .bind(&contact_email)
    .bind(&privacy_url)
    .bind(&auto_approve_domains)
    .bind(&nda_exempt)
    .bind(brand_accent)
    .bind(&favicon)
    .bind(&favicon_content_type)
    .bind(input.public_visible)
    .bind(input.indexing_enabled)
    .bind(input.privacy_requests_enabled)
    .bind(input.questionnaire_uploads_enabled)
    .bind(&hidden_sections)
    .bind(design)
    .bind(&blocked_senders)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if let Some(links) = &links {
        extras::store_links(&mut tx, &member.workspace_id, links).await?;
    }
    if let Some(faqs) = &faqs {
        branding::store_faqs(&mut tx, &member.workspace_id, faqs).await?;
    }
    if let Some(commitments) = &commitments {
        branding::store_commitments(&mut tx, &member.workspace_id, commitments).await?;
    }
    if let Some(raw) = input.custom_domain {
        let domain = raw
            .as_deref()
            .filter(|raw| !raw.trim().is_empty())
            .map(custom_domain::domain)
            .transpose()?;
        let token = domain
            .as_ref()
            .map(|_| custom_domain::new_token())
            .transpose()?;
        // The same domain keeps its proof and what the last check found; another one starts over.
        sqlx::query(
            "UPDATE trust_center_settings
             SET custom_domain = $2,
                 custom_domain_token = $3,
                 custom_domain_verified_at = NULL,
                 custom_domain_checked_at = NULL,
                 custom_domain_alias = NULL,
                 custom_domain_certificate = NULL,
                 custom_domain_certificate_at = NULL
             WHERE workspace_id = $1 AND custom_domain IS DISTINCT FROM $2",
        )
        .bind(&member.workspace_id)
        .bind(&domain)
        .bind(&token)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }
    if let Some(frameworks) = input.frameworks {
        extras::store_frameworks(&mut tx, &member.workspace_id, frameworks).await?;
    }

    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_SETTINGS_UPDATED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;

    let settings = load_settings(&mut tx, &state.access, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let settings =
        custom_domain::settings_after_change(&state, &member.workspace_id, settings).await?;
    Ok(Json(TrustCenterSettingsResponse {
        access: member,
        settings,
    }))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DisclosureCheck {
    NoConfirmationNeeded,
    ConfirmedNonPublic,
}

fn check_disclosure_confirmation(
    classification: &str,
    confirm_non_public_disclosure: bool,
) -> Result<DisclosureCheck, AppError> {
    if classification == "public" {
        return Ok(DisclosureCheck::NoConfirmationNeeded);
    }
    // Every non-public classification (`internal`, `confidential`, `restricted`, and any unknown
    // future non-public value) requires explicit operator confirmation before public disclosure.
    if !confirm_non_public_disclosure {
        return Err(conflict(ErrorCode::DisclosureConfirmationRequired));
    }
    Ok(DisclosureCheck::ConfirmedNonPublic)
}

fn valid_until_in_range(day: Option<NaiveDate>) -> bool {
    day.is_none_or(|day| VALID_UNTIL_YEARS.contains(&day.year()))
}

fn matches_publish_request(
    existing: &TrustCenterDocument,
    input: &PublishTrustCenterDocument,
    request: &PublishRequest,
    final_title: &str,
) -> bool {
    existing.document_id == request.document_id.to_string()
        && input
            .version
            .is_none_or(|version| version == existing.document_version)
        && existing.public_title == final_title
        && existing.public_summary == request.summary
        && existing.access == input.access
        && existing.valid_until == input.valid_until
        && (input.allow_unstamped || !existing.unstamped)
}

/// A version a publication would share on request, with its file.
#[derive(Debug, PartialEq, Eq)]
struct StampTarget {
    version: i32,
    content_type: String,
    content_digest: String,
}

/// A version checked before it is shared on request.
struct Checked {
    target: StampTarget,
    /// It cannot carry its requester's line, and the operator accepted that it goes out without.
    unstamped: bool,
}

/// One pass of a publish or an update: it answered, or it ended its transaction before writing
/// anything because the version it would share on request must be checked first.
enum Pass<T> {
    Answered(T),
    CheckFirst(StampTarget),
}

/// Whether a pass must have `target` checked before it shares it on request: a PDF, unless an
/// earlier pass checked that very version and file.
fn needs_check(checked: Option<&Checked>, target: &StampTarget) -> bool {
    access_requests::watermark::stamps(&target.content_type)
        && checked.map(|checked| &checked.target) != Some(target)
}

/// Who accepted that the version this pass shares on request goes out unstamped, if anyone had to.
fn unstamped_by<'a>(
    access: TrustCenterDocumentAccess,
    checked: Option<&Checked>,
    member: &'a Member,
) -> Option<&'a str> {
    (access == TrustCenterDocumentAccess::OnRequest
        && checked.is_some_and(|checked| checked.unstamped))
    .then_some(member.member_id.as_str())
}

/// Refuses a version shared on request when a grant download could not stamp its requester's
/// line on it, and says why. Only an encrypted file may go out without the line, and only when the
/// operator accepted that: its lock is its author's, and a copy must not drop it. It runs with no
/// transaction open, so the stamp, and its wait for a stamp slot, holds no lock and no connection.
async fn check_stampable(
    state: &AppState,
    target: StampTarget,
    allow_unstamped: bool,
) -> Result<Checked, AppError> {
    let slot = access_requests::watermark::reserve(&target.content_type).await;
    let bytes = evidence_documents::storage(state)?
        .read(&target.content_digest)
        .await
        .map_err(|_| {
            tracing::error!("Trust Center document bytes are missing or changed");
            AppError::internal(ErrorCode::DocumentUnavailable)
        })?;
    let unstamped = match slot.check(bytes).await {
        Ok(()) => false,
        Err(access_requests::watermark::Unstampable::Encrypted) if allow_unstamped => true,
        Err(reason @ access_requests::watermark::Unstampable::InsufficientMemory) => {
            return Err(AppError::service_unavailable(reason.code()));
        }
        Err(reason) => return Err(AppError::unprocessable(reason.code())),
    };
    Ok(Checked { target, unstamped })
}

/// The publication request as validated once for both passes.
struct PublishRequest {
    document_id: i64,
    title: Option<String>,
    summary: Option<String>,
}

#[utoipa::path(
    post, path = "/api/trust-center/documents", operation_id = "publishTrustCenterDocument",
    request_body = PublishTrustCenterDocument,
    responses(
        (status = 200, description = "Original publication for an identical request by this operator", body = TrustCenterDocumentResponse),
        (status = 201, description = "Document version published on the Trust Center and recorded in Activity", body = TrustCenterDocumentResponse),
        (status = 400, description = "Invalid publication request", body = ApiError),
        (status = 404, description = "Document version not found in this workspace", body = ApiError),
        (status = 409, description = "Non-public disclosure confirmation required, request ID reused with different inputs, this document version is already published, or a newer version was added while the PDF to share on request was checked (document_changed)", body = ApiError),
        (status = 422, description = "A PDF shared on request cannot carry the line each download stamps with its requester: it is encrypted (pdf_encrypted, unless allowUnstamped accepts that), cannot be read (pdf_unreadable), or it or its stamped copy is past the evidence store's object limit (pdf_too_large)", body = ApiError),
        (status = 500, description = "Document could not be published", body = ApiError),
        (status = 503, description = "Not enough memory to watermark the PDF (pdf_insufficient_memory)", body = ApiError)
    )
)]
pub async fn publish_document(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<PublishTrustCenterDocument>, JsonRejection>,
) -> Result<(StatusCode, Json<TrustCenterDocumentResponse>), AppError> {
    let (tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let document_id = positive_id(&input.document_id)?;
    if input.version.is_some_and(|version| version <= 0) || !valid_until_in_range(input.valid_until)
    {
        return Err(invalid());
    }
    let request = PublishRequest {
        document_id,
        title: optional_text(input.public_title.as_deref(), TITLE_MAX)?,
        summary: optional_text(input.public_summary.as_deref(), TEXT_MAX)?,
    };
    let target = match publish_pass(tx, member, &input, &request, None).await? {
        Pass::Answered(answer) => return Ok(answer),
        Pass::CheckFirst(target) => target,
    };
    let checked = check_stampable(&state, target, input.allow_unstamped).await?;
    let (tx, member) = access::guard(&state, &headers).await?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    match publish_pass(tx, member, &input, &request, Some(&checked)).await? {
        Pass::Answered(answer) => Ok(answer),
        Pass::CheckFirst(_) => Err(conflict(ErrorCode::DocumentChanged)),
    }
}

/// One pass of a publish, in the transaction of `access::guard`. A pass that would share on
/// request a PDF that `checked` is not ends before it writes and asks for the check.
async fn publish_pass(
    mut tx: Transaction<'static, Postgres>,
    member: Member,
    input: &PublishTrustCenterDocument,
    request: &PublishRequest,
    checked: Option<&Checked>,
) -> Result<Pass<(StatusCode, Json<TrustCenterDocumentResponse>)>, AppError> {
    let document_id = request.document_id;
    require_nameable(&mut tx, &member, document_id).await?;

    // Lock the workspace's evidence document row first so concurrent publishes of the same
    // document serialize cleanly and another workspace's document always answers 404.
    let (doc_title, doc_classification): (String, String) = sqlx::query_as(
        "SELECT title, classification::text
         FROM evidence_documents
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(document_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let disclosure =
        check_disclosure_confirmation(&doc_classification, input.confirm_non_public_disclosure)?;
    let (confirmed_by, confirmed_classification) = match disclosure {
        DisclosureCheck::ConfirmedNonPublic => (
            Some(member.member_id.as_str()),
            Some(doc_classification.as_str()),
        ),
        DisclosureCheck::NoConfirmationNeeded => (None, None),
    };

    let final_title = request.title.clone().unwrap_or(doc_title);

    if let Some(existing) = load_document_by_request(&mut tx, &member, &input.request_id).await? {
        if !matches_publish_request(&existing, input, request, &final_title) {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Pass::Answered((
            StatusCode::OK,
            Json(TrustCenterDocumentResponse {
                access: member,
                document: existing,
            }),
        )));
    }

    let (version, content_digest, content_type): (i32, String, String) = match input.version {
        Some(requested_version) => {
            let (version, content_digest, content_type, tombstoned_at): (
                i32,
                String,
                String,
                Option<DateTime<Utc>>,
            ) = sqlx::query_as(
                "SELECT version, content_digest, content_type, tombstoned_at
                 FROM evidence_document_versions
                 WHERE workspace_id = $1 AND document_id = $2 AND version = $3
                 FOR SHARE",
            )
            .bind(&member.workspace_id)
            .bind(document_id)
            .bind(requested_version)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(not_found)?;
            if tombstoned_at.is_some() {
                return Err(conflict(ErrorCode::EvidenceTombstoned));
            }
            (version, content_digest, content_type)
        }
        None => {
            let active: Option<(i32, String, String)> = sqlx::query_as(
                "SELECT version, content_digest, content_type FROM evidence_document_versions
                 WHERE workspace_id = $1 AND document_id = $2 AND tombstoned_at IS NULL
                 ORDER BY version DESC LIMIT 1
                 FOR SHARE",
            )
            .bind(&member.workspace_id)
            .bind(document_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            match active {
                Some(row) => row,
                None => {
                    let any_tombstoned: bool = sqlx::query_scalar(
                        "SELECT EXISTS (
                             SELECT 1 FROM evidence_document_versions
                             WHERE workspace_id = $1 AND document_id = $2
                         )",
                    )
                    .bind(&member.workspace_id)
                    .bind(document_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(errors::database_unavailable)?;
                    if any_tombstoned {
                        return Err(conflict(ErrorCode::EvidenceTombstoned));
                    }
                    return Err(not_found());
                }
            }
        }
    };

    let already_published: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM trust_center_documents
             WHERE workspace_id = $1 AND document_id = $2 AND document_version = $3
               AND withdrawn_at IS NULL
         )",
    )
    .bind(&member.workspace_id)
    .bind(document_id)
    .bind(version)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if already_published {
        return Err(conflict(ErrorCode::DocumentAlreadyPublished));
    }
    if input.access == TrustCenterDocumentAccess::OnRequest {
        let target = StampTarget {
            version,
            content_type,
            content_digest: content_digest.clone(),
        };
        if needs_check(checked, &target) {
            tx.commit().await.map_err(errors::database_unavailable)?;
            return Ok(Pass::CheckFirst(target));
        }
    }

    let token =
        access::random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    let publication_id = &token[..PUBLICATION_ID_LEN];

    let inserted: Option<String> = sqlx::query_scalar(
        "INSERT INTO trust_center_documents
             (workspace_id, id, document_id, document_version, content_digest,
              public_title, public_summary, published_by_member_id, request_id,
              published_document_classification, disclosure_confirmed_by_member_id, access,
              valid_until, unstamped_confirmed_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         ON CONFLICT (workspace_id, published_by_member_id, request_id) DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(publication_id)
    .bind(document_id)
    .bind(version)
    .bind(&content_digest)
    .bind(&final_title)
    .bind(&request.summary)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(&doc_classification)
    .bind(confirmed_by)
    .bind(input.access.as_str())
    .bind(input.valid_until)
    .bind(unstamped_by(input.access, checked, &member))
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    let Some(inserted_id) = inserted else {
        let existing = load_document_by_request(&mut tx, &member, &input.request_id)
            .await?
            .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
        if !matches_publish_request(&existing, input, request, &final_title) {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Pass::Answered((
            StatusCode::OK,
            Json(TrustCenterDocumentResponse {
                access: member,
                document: existing,
            }),
        )));
    };

    sqlx::query(
        "INSERT INTO access_events
             (workspace_id, member_id, kind, document_id, document_version,
              trust_center_document_id, disclosure_confirmed_by_member_id,
              disclosure_document_classification, trust_center_unstamped)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(EVENT_DOCUMENT_PUBLISHED)
    .bind(document_id)
    .bind(version)
    .bind(&inserted_id)
    .bind(confirmed_by)
    .bind(confirmed_classification)
    .bind(unstamped_by(input.access, checked, &member).map(|_| true))
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let document = load_document(&mut tx, &member.workspace_id, &inserted_id)
        .await?
        .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Pass::Answered((
        StatusCode::CREATED,
        Json(TrustCenterDocumentResponse {
            access: member,
            document,
        }),
    )))
}

/// The update request as validated once for both passes.
struct UpdateRequest {
    title: Option<String>,
    summary: Option<Option<String>>,
}

#[utoipa::path(
    put, path = "/api/trust-center/documents/{id}",
    operation_id = "updateTrustCenterDocument",
    params(("id" = String, Path, description = "Published Trust Center document ID")),
    request_body = UpdateTrustCenterDocument,
    responses(
        (status = 200, description = "Published document updated in place and recorded in Activity", body = TrustCenterDocumentResponse),
        (status = 400, description = "Invalid document update request", body = ApiError),
        (status = 404, description = "Published document or requested version not found in this workspace", body = ApiError),
        (status = 409, description = "Document is withdrawn, non-public disclosure confirmation is required, target version is tombstoned, target version is already published, the publication changed since expectedUpdatedAt (revision_changed), or it changed while the PDF to share on request was checked (document_changed)", body = ApiError),
        (status = 422, description = "A PDF shared on request cannot carry the line each download stamps with its requester: it is encrypted (pdf_encrypted, unless allowUnstamped accepts that), cannot be read (pdf_unreadable), or it or its stamped copy is past the evidence store's object limit (pdf_too_large)", body = ApiError),
        (status = 500, description = "Document could not be updated", body = ApiError),
        (status = 503, description = "Not enough memory to watermark the PDF (pdf_insufficient_memory)", body = ApiError)
    )
)]
pub async fn update_document(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateTrustCenterDocument>, JsonRejection>,
) -> Result<Json<TrustCenterDocumentResponse>, AppError> {
    let (tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&id) {
        return Err(not_found());
    }
    if input.version.is_some_and(|version| version <= 0)
        || !valid_until_in_range(input.valid_until.flatten())
    {
        return Err(invalid());
    }
    let request = UpdateRequest {
        title: match input.public_title.as_deref() {
            Some(raw) => Some(text(raw, TITLE_MAX)?),
            None => None,
        },
        summary: match &input.public_summary {
            None => None,
            Some(None) => Some(None),
            Some(Some(raw)) => Some(optional_text(Some(raw), TEXT_MAX)?),
        },
    };
    let target = match update_pass(tx, member, &id, &input, &request, None).await? {
        Pass::Answered(answer) => return Ok(answer),
        Pass::CheckFirst(target) => target,
    };
    let checked = check_stampable(&state, target, input.allow_unstamped).await?;
    let (tx, member) = access::guard(&state, &headers).await?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    match update_pass(tx, member, &id, &input, &request, Some(&checked)).await? {
        Pass::Answered(answer) => Ok(answer),
        Pass::CheckFirst(_) => Err(conflict(ErrorCode::DocumentChanged)),
    }
}

/// One pass of an update, in the transaction of `access::guard`. A pass that would share on
/// request a PDF that `checked` is not ends before it writes and asks for the check.
async fn update_pass(
    mut tx: Transaction<'static, Postgres>,
    member: Member,
    id: &str,
    input: &UpdateTrustCenterDocument,
    request: &UpdateRequest,
    checked: Option<&Checked>,
) -> Result<Pass<Json<TrustCenterDocumentResponse>>, AppError> {
    // Lock the parent evidence document before the publication row so concurrent publishes and
    // in-place updates acquire locks in the same order and never invert lock order.
    let parent_document_id: i64 = sqlx::query_scalar(
        "SELECT document_id
         FROM trust_center_documents
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let (doc_classification,): (String,) = sqlx::query_as(
        "SELECT classification::text
         FROM evidence_documents
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(parent_document_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    #[derive(FromRow)]
    struct LockedPublication {
        document_id: i64,
        document_version: i32,
        public_title: String,
        public_summary: Option<String>,
        access: TrustCenterDocumentAccess,
        valid_until: Option<NaiveDate>,
        /// When it last changed: its latest update, or its publication.
        changed_at: DateTime<Utc>,
        withdrawn_at: Option<DateTime<Utc>>,
    }
    let existing: LockedPublication = sqlx::query_as(
        "SELECT document_id, document_version, public_title, public_summary, access,
                valid_until, coalesce(updated_at, published_at) AS changed_at, withdrawn_at
         FROM trust_center_documents
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    if existing.withdrawn_at.is_some() {
        return Err(conflict(ErrorCode::Conflict));
    }

    let next_title = request
        .title
        .clone()
        .unwrap_or_else(|| existing.public_title.clone());
    let next_summary = match &request.summary {
        Some(summary) => summary.clone(),
        None => existing.public_summary.clone(),
    };

    let title_changed = next_title != existing.public_title;
    let summary_changed = next_summary != existing.public_summary;
    let version_changed = input
        .version
        .is_some_and(|requested| requested != existing.document_version);
    let next_access = input.access.unwrap_or(existing.access);
    let access_changed = next_access != existing.access;

    let mut changed_fields: Vec<&'static str> = Vec::new();
    if title_changed {
        changed_fields.push("title");
    }
    if summary_changed {
        changed_fields.push("summary");
    }
    if version_changed {
        changed_fields.push("version");
    }
    if access_changed {
        changed_fields.push("access");
    }
    let next_valid_until = input.valid_until.unwrap_or(existing.valid_until);
    if next_valid_until != existing.valid_until {
        changed_fields.push("valid_until");
    }

    if changed_fields.is_empty() {
        let document = load_document(&mut tx, &member.workspace_id, id)
            .await?
            .ok_or_else(not_found)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Pass::Answered(Json(TrustCenterDocumentResponse {
            access: member,
            document,
        })));
    }

    // What the editor read decided what they confirm, so a publication that changed since is refused.
    if input
        .expected_updated_at
        .is_some_and(|expected| expected != existing.changed_at)
    {
        return Err(conflict(ErrorCode::RevisionChanged));
    }

    // A different file, or the same one opened to everyone, is a new disclosure.
    let becomes_public = access_changed && next_access == TrustCenterDocumentAccess::Public;
    let discloses = version_changed || becomes_public;
    if discloses {
        require_nameable(&mut tx, &member, existing.document_id).await?;
    }
    let (confirmed_by, confirmed_classification) = if discloses {
        match check_disclosure_confirmation(
            &doc_classification,
            input.confirm_non_public_disclosure,
        )? {
            DisclosureCheck::ConfirmedNonPublic => (
                Some(member.member_id.as_str()),
                Some(doc_classification.as_str()),
            ),
            DisclosureCheck::NoConfirmationNeeded => (None, None),
        }
    } else {
        (None, None)
    };
    // An acknowledgement that does not say which state it was given for confirms nothing.
    if confirmed_by.is_some() && input.expected_updated_at.is_none() {
        return Err(invalid());
    }

    if version_changed {
        let target_version = input.version.unwrap();

        let (content_digest, content_type, tombstoned_at): (String, String, Option<DateTime<Utc>>) =
            sqlx::query_as(
                "SELECT content_digest, content_type, tombstoned_at
             FROM evidence_document_versions
             WHERE workspace_id = $1 AND document_id = $2 AND version = $3
             FOR SHARE",
            )
            .bind(&member.workspace_id)
            .bind(existing.document_id)
            .bind(target_version)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(not_found)?;

        if tombstoned_at.is_some() {
            return Err(conflict(ErrorCode::EvidenceTombstoned));
        }

        let already_published: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM trust_center_documents
                 WHERE workspace_id = $1 AND document_id = $2 AND document_version = $3
                   AND id <> $4 AND withdrawn_at IS NULL
             )",
        )
        .bind(&member.workspace_id)
        .bind(existing.document_id)
        .bind(target_version)
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if already_published {
            return Err(conflict(ErrorCode::DocumentAlreadyPublished));
        }
        if next_access == TrustCenterDocumentAccess::OnRequest {
            let target = StampTarget {
                version: target_version,
                content_type,
                content_digest: content_digest.clone(),
            };
            if needs_check(checked, &target) {
                tx.commit().await.map_err(errors::database_unavailable)?;
                return Ok(Pass::CheckFirst(target));
            }
        }

        // Preserve the original (published_by_member_id, request_id) so cross-operator edits
        // never collide on UNIQUE (workspace_id, published_by_member_id, request_id) or break
        // the original publisher's POST idempotency. Record who edited in updated_by_member_id.
        sqlx::query(
            "UPDATE trust_center_documents
             SET document_version = $3,
                 content_digest = $4,
                 public_title = $5,
                 public_summary = $6,
                 published_at = statement_timestamp(),
                 updated_at = statement_timestamp(),
                 updated_by_member_id = $7,
                 published_document_classification = $8,
                 disclosure_confirmed_by_member_id = $9,
                 access = $10,
                 valid_until = $11,
                 unstamped_confirmed_by_member_id = $12
             WHERE workspace_id = $1 AND id = $2 AND withdrawn_at IS NULL",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(target_version)
        .bind(&content_digest)
        .bind(&next_title)
        .bind(&next_summary)
        .bind(&member.member_id)
        .bind(&doc_classification)
        .bind(confirmed_by)
        .bind(next_access.as_str())
        .bind(next_valid_until)
        .bind(unstamped_by(next_access, checked, &member))
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;

        sqlx::query(
            "INSERT INTO access_events
                 (workspace_id, member_id, kind, document_id, document_version,
                  trust_center_document_id, disclosure_confirmed_by_member_id,
                  disclosure_document_classification, trust_center_changed_fields,
                  trust_center_previous_document_version, trust_center_unstamped)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(EVENT_DOCUMENT_UPDATED)
        .bind(existing.document_id)
        .bind(target_version)
        .bind(id)
        .bind(confirmed_by)
        .bind(confirmed_classification)
        .bind(&changed_fields)
        .bind(existing.document_version)
        .bind(unstamped_by(next_access, checked, &member).map(|_| true))
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    } else {
        if access_changed && next_access == TrustCenterDocumentAccess::OnRequest {
            let (content_type, content_digest): (String, String) = sqlx::query_as(
                "SELECT content_type, content_digest FROM evidence_document_versions
                 WHERE workspace_id = $1 AND document_id = $2 AND version = $3",
            )
            .bind(&member.workspace_id)
            .bind(existing.document_id)
            .bind(existing.document_version)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            let target = StampTarget {
                version: existing.document_version,
                content_type,
                content_digest,
            };
            if needs_check(checked, &target) {
                tx.commit().await.map_err(errors::database_unavailable)?;
                return Ok(Pass::CheckFirst(target));
            }
        }
        sqlx::query(
            "UPDATE trust_center_documents
             SET public_title = $3,
                 public_summary = $4,
                 access = $6,
                 updated_at = statement_timestamp(),
                 updated_by_member_id = $5,
                 published_document_classification =
                     CASE WHEN $7 THEN $8 ELSE published_document_classification END,
                 disclosure_confirmed_by_member_id =
                     CASE WHEN $7 THEN $9 ELSE disclosure_confirmed_by_member_id END,
                 valid_until = $10,
                 unstamped_confirmed_by_member_id =
                     CASE WHEN $11 THEN $12 ELSE unstamped_confirmed_by_member_id END
             WHERE workspace_id = $1 AND id = $2 AND withdrawn_at IS NULL",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&next_title)
        .bind(&next_summary)
        .bind(&member.member_id)
        .bind(next_access.as_str())
        .bind(discloses)
        .bind(&doc_classification)
        .bind(confirmed_by)
        .bind(next_valid_until)
        .bind(access_changed)
        .bind(unstamped_by(next_access, checked, &member))
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;

        sqlx::query(
            "INSERT INTO access_events
                 (workspace_id, member_id, kind, document_id, document_version,
                  trust_center_document_id, trust_center_changed_fields,
                  disclosure_confirmed_by_member_id, disclosure_document_classification,
                  trust_center_unstamped)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(EVENT_DOCUMENT_UPDATED)
        .bind(existing.document_id)
        .bind(existing.document_version)
        .bind(id)
        .bind(&changed_fields)
        .bind(confirmed_by)
        .bind(confirmed_classification)
        .bind(unstamped_by(next_access, checked, &member).map(|_| true))
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }

    let document = load_document(&mut tx, &member.workspace_id, id)
        .await?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Pass::Answered(Json(TrustCenterDocumentResponse {
        access: member,
        document,
    })))
}

#[utoipa::path(
    post, path = "/api/trust-center/documents/{id}/withdraw",
    operation_id = "withdrawTrustCenterDocument",
    params(("id" = String, Path, description = "Published Trust Center document ID")),
    request_body = WithdrawTrustCenterDocument,
    responses(
        (status = 200, description = "Document withdrawn immediately from public Trust Center access and recorded in Activity", body = TrustCenterDocumentResponse),
        (status = 400, description = "Invalid withdrawal request", body = ApiError),
        (status = 404, description = "Published Trust Center document not found in this workspace", body = ApiError),
        (status = 409, description = "A framework shown as compliant names this document as its proof, and frameworkStatus does not say what it reads from now on, or keeps it for a document past its last valid day (framework_status_undecided)", body = ApiError),
        (status = 500, description = "Document could not be withdrawn", body = ApiError)
    )
)]
pub async fn withdraw_document(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<WithdrawTrustCenterDocument>, JsonRejection>,
) -> Result<Json<TrustCenterDocumentResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&id) {
        return Err(not_found());
    }

    let withdrawn: Option<(i64, i32)> = sqlx::query_as(
        "UPDATE trust_center_documents
         SET withdrawn_at = statement_timestamp(),
             withdrawn_by_member_id = $3
         WHERE workspace_id = $1 AND id = $2 AND withdrawn_at IS NULL
         RETURNING document_id, document_version",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    if let Some((document_id, document_version)) = withdrawn {
        let restated = extras::restate_unproven(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            &id,
            input.framework_status,
        )
        .await?;
        sqlx::query(
            "INSERT INTO access_events
                 (workspace_id, member_id, kind, document_id, document_version,
                  trust_center_document_id, trust_center_unproven_status)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(EVENT_DOCUMENT_WITHDRAWN)
        .bind(document_id)
        .bind(document_version)
        .bind(&id)
        .bind(restated.decided.map(UnprovenStatus::as_str))
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if restated.changed {
            access::event(
                &mut tx,
                &member.workspace_id,
                &member.member_id,
                EVENT_SETTINGS_UPDATED,
                None,
            )
            .await
            .map_err(errors::database_unavailable)?;
        }
    }

    let document = load_document(&mut tx, &member.workspace_id, &id)
        .await?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(TrustCenterDocumentResponse {
        access: member,
        document,
    }))
}

#[utoipa::path(
    get, path = "/api/public/trust-center/{slug}", operation_id = "getPublicTrustCenter",
    params(("slug" = String, Path, description = "Trust Center workspace slug")),
    responses(
        (status = 200, description = "Public Trust Center view with currently published documents and, when enabled, the read-only subprocessor list", body = PublicTrustCenter),
        (status = 404, description = "Trust Center not found", body = ApiError),
        (status = 500, description = "Trust Center could not be read", body = ApiError)
    )
)]
pub async fn public_view(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    mailer: Option<Extension<Mailer>>,
) -> Result<Json<PublicTrustCenter>, AppError> {
    state.access.require_private_mode()?;
    load_public(&state, &slug, mailer.is_some())
        .await?
        .map(|page| Json(page.payload))
        .ok_or_else(not_found)
}

/// A workspace's public Trust Center as anonymous visitors see it.
pub(crate) struct PublicPage {
    payload: PublicTrustCenter,
    /// The workspace permits indexing and has content to show.
    indexable: bool,
    /// Where the picture made from the workspace's logo is served, for link previews and a
    /// phone's home screen; `None` without a logo the server can decode. Only the page the server
    /// writes names it, so it is not part of the payload.
    share_image_path: Option<String>,
}

/// Whether a Trust Center has public content: a published update, a document not withdrawn, a
/// policy visitors see ([`policies::PUBLIC_POLICY`])
/// or a subprocessor list that is switched on and has a vendor to show
/// ([`listed_subprocessor_condition`]). Saved settings alone are not content, and neither is an
/// empty list, which the page does not show. The page asks crawlers to index itself, and the
/// sitemaps list it, when this holds and indexing is enabled.
pub(crate) fn has_public_content(has_publication: bool, has_listed_subprocessor: bool) -> bool {
    has_publication || has_listed_subprocessor
}

/// The public Trust Center of `slug`, or `None` when no workspace of that ID serves one.
async fn load_public(
    state: &AppState,
    slug: &str,
    email_enabled: bool,
) -> Result<Option<PublicPage>, AppError> {
    if !valid_id(slug) || slug == access::DEMO_WORKSPACE {
        return Ok(None);
    }
    let slug = slug.to_owned();
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    let workspace: Option<(Option<DateTime<Utc>>,)> =
        sqlx::query_as("SELECT logo_updated_at FROM workspaces WHERE id = $1 AND id <> $2")
            .bind(&slug)
            .bind(access::DEMO_WORKSPACE)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    let Some((logo_updated_at,)) = workspace else {
        return Ok(None);
    };
    let logo_url = logo_updated_at.map(|at| branding::logo_path(&slug, at));

    #[derive(FromRow)]
    struct PublicSettings {
        title: String,
        summary: Option<String>,
        subprocessors_enabled: bool,
        frameworks_enabled: bool,
        public_visible: bool,
        indexing_enabled: bool,
        questionnaire_uploads_enabled: bool,
        hidden_sections: Vec<String>,
        nda_required: bool,
        contact_email: Option<String>,
        privacy_url: Option<String>,
        brand_accent: Option<BrandAccent>,
        design: PageDesign,
        favicon: Option<Vec<u8>>,
    }
    let settings_row: Option<PublicSettings> = sqlx::query_as(
        "SELECT title, summary, subprocessors_enabled, frameworks_enabled, public_visible, indexing_enabled,
                questionnaire_uploads_enabled, hidden_sections, nda_version IS NOT NULL AS nda_required, contact_email, privacy_url,
                brand_accent, design, favicon
         FROM trust_center_settings
         WHERE workspace_id = $1",
    )
    .bind(&slug)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let visible = match &settings_row {
        Some(row) => row.public_visible,
        None => is_public(&mut tx, &slug).await?,
    };
    if !visible {
        return Ok(None);
    }
    let questionnaire_uploads_enabled = settings_row
        .as_ref()
        .is_some_and(|row| row.questionnaire_uploads_enabled);
    let indexing_enabled = settings_row.as_ref().is_none_or(|row| row.indexing_enabled);
    let hidden_sections = settings_row
        .as_ref()
        .map(|row| branding::stored_sections(&row.hidden_sections))
        .unwrap_or_default();
    let shown = |section: PublicSection| !hidden_sections.contains(&section);
    // Without a favicon of its own the page takes the icon made from the logo. A logo that cannot
    // be decoded makes none, and the page then keeps the product's icon.
    let own_favicon = settings_row
        .as_ref()
        .is_some_and(|row| row.favicon.is_some());
    let decoded_logo_at = match logo_updated_at {
        Some(at) => open_compliance_core::workspace_logo::tab_icon(&mut tx, &slug, at)
            .await
            .map_err(errors::database_unavailable)?
            .map(|_| at),
        None => None,
    };
    let logo_favicon_url = decoded_logo_at
        .filter(|_| !own_favicon)
        .map(|at| branding::logo_favicon_path(&slug, at));
    let share_image_path = decoded_logo_at.map(|at| branding::share_image_path(&slug, at));
    let (
        title,
        summary,
        subprocessors_enabled,
        frameworks_enabled,
        nda_required,
        contact_email,
        privacy_url,
        brand_accent,
        design,
        favicon_url,
    ) = match settings_row {
        Some(row) => (
            row.title,
            row.summary,
            row.subprocessors_enabled,
            row.frameworks_enabled,
            row.nda_required,
            row.contact_email,
            row.privacy_url,
            row.brand_accent,
            row.design,
            row.favicon
                .map(|bytes| branding::favicon_path(&slug, &bytes))
                .or(logo_favicon_url),
        ),
        None => (
            DEFAULT_TITLE.to_owned(),
            None,
            false,
            false,
            false,
            None,
            None,
            None,
            PageDesign::default(),
            logo_favicon_url,
        ),
    };

    let stored_docs: Vec<StoredPublicDocument> = sqlx::query_as(
        "SELECT t.id, t.public_title AS title, t.public_summary AS summary,
                v.file_name, v.content_type, v.size_bytes, t.published_at, t.access
         FROM trust_center_documents t
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version, v.content_digest)
            = (t.workspace_id, t.document_id, t.document_version, t.content_digest)
         WHERE t.workspace_id = $1 AND t.withdrawn_at IS NULL
         ORDER BY t.published_at DESC, t.id DESC",
    )
    .bind(&slug)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let updates = updates::recent(&mut tx, &slug, None, 10).await?;
    let privacy_requests_enabled = privacy::available(&mut tx, &slug).await?;
    let updated_at: Option<DateTime<Utc>> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {}",
        last_changed_sql("$1")
    )))
    .bind(&slug)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let documents: Vec<PublicTrustCenterDocument> = stored_docs
        .into_iter()
        .map(|doc| {
            let download_path = (doc.access == TrustCenterDocumentAccess::Public)
                .then(|| public_download_path(&slug, &doc.id));
            PublicTrustCenterDocument {
                id: doc.id,
                title: doc.title,
                summary: doc.summary,
                file_name: doc.file_name,
                content_type: doc.content_type,
                size_bytes: doc.size_bytes,
                published_at: doc.published_at,
                access: doc.access,
                download_path,
            }
        })
        .collect();

    let policies = policies::load_public(&mut tx, &slug).await?;
    let subprocessors = if subprocessors_enabled {
        load_subprocessors(&mut tx, &slug).await?
    } else {
        Vec::new()
    };
    let frameworks = if frameworks_enabled {
        extras::load_public_frameworks(&mut tx, &slug).await?
    } else {
        Vec::new()
    };
    // A hidden section is not read at all, so nothing of it reaches the public payload.
    let links = if shown(PublicSection::Links) {
        extras::load_links(&mut tx, &slug).await?
    } else {
        Vec::new()
    };
    let faqs = if shown(PublicSection::Faqs) {
        branding::load_faqs(&mut tx, &slug).await?
    } else {
        Vec::new()
    };
    let commitments = if shown(PublicSection::Commitments) {
        branding::load_commitments(&mut tx, &slug).await?
    } else {
        Vec::new()
    };

    tx.commit().await.map_err(errors::database_unavailable)?;
    let has_content = has_public_content(
        !documents.is_empty() || !policies.is_empty() || !updates.is_empty(),
        !subprocessors.is_empty(),
    );
    Ok(Some(PublicPage {
        share_image_path,
        payload: PublicTrustCenter {
            slug,
            title,
            summary,
            updated_at,
            updates,
            email_enabled,
            privacy_requests_enabled,
            questionnaire_uploads_enabled,
            documents,
            policies,
            subprocessors_enabled,
            subprocessors,
            frameworks,
            nda_required,
            contact_email,
            privacy_url,
            links,
            brand_accent,
            design,
            favicon_url,
            logo_url,
            faqs,
            commitments,
        },
        indexable: indexing_enabled && has_content,
    }))
}

#[utoipa::path(
    get, path = "/api/public/trust-center/{slug}/documents/{id}/download",
    operation_id = "downloadPublicTrustCenterDocument",
    params(
        ("slug" = String, Path, description = "Trust Center workspace slug"),
        ("id" = String, Path, description = "Published Trust Center document ID")
    ),
    responses(
        (status = 200, description = "The published document bytes as an attachment, verified against the frozen digest", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 404, description = "Published document not found", body = ApiError),
        (status = 429, description = "This address, or all visitors together, have too many files open; try again when one has arrived", body = ApiError),
        (status = 500, description = "Stored bytes are missing or no longer match the frozen digest", body = ApiError),
        (status = 503, description = "Document storage is not configured", body = ApiError)
    )
)]
pub async fn public_download(
    State(state): State<AppState>,
    Path((slug, id)): Path<(String, String)>,
    method: Method,
    visitor: Visitor,
) -> Result<Response, AppError> {
    state.access.require_private_mode()?;
    if !valid_id(&slug) || slug == access::DEMO_WORKSPACE || !valid_id(&id) {
        return Err(not_found());
    }
    let stored: StoredDownload = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT t.document_version, t.content_digest, v.content_type, v.file_name
         FROM trust_center_documents t
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version, v.content_digest)
            = (t.workspace_id, t.document_id, t.document_version, t.content_digest)
         WHERE t.workspace_id = $1
           AND t.workspace_id <> $2
           AND t.id = $3
           AND t.withdrawn_at IS NULL
           AND t.access = 'public'
           AND {}",
        is_public_sql("t.workspace_id")
    )))
    .bind(&slug)
    .bind(access::DEMO_WORKSPACE)
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let store = evidence_documents::storage(&state)?;
    let place = open_downloads::download(&visitor)?;
    let file = evidence_documents::stored_pieces(store, &stored.content_digest).await?;
    // A HEAD request sends no file, so it is not a download.
    if method != Method::HEAD {
        record_download(&state, &slug, &id, stored.document_version, None).await;
    }
    let mut response = evidence_documents::attachment(
        &stored.content_type,
        &stored.file_name,
        file.body(Vec::new(), place),
    );
    // The Trust Center page is what search results lead to; its files are reached from there.
    response.headers_mut().insert(
        route_guard::X_ROBOTS_TAG,
        axum::http::HeaderValue::from_static(route_guard::NOINDEX),
    );
    Ok(response)
}

/// Records one download of a published document, anonymous or through an access request.
///
/// Counting is best-effort: the file is served even when the count cannot be written.
pub(crate) async fn record_download(
    state: &AppState,
    workspace_id: &str,
    trust_center_document_id: &str,
    document_version: i32,
    access_request_id: Option<&str>,
) {
    let recorded = sqlx::query(
        "INSERT INTO trust_center_document_downloads AS d
             (workspace_id, trust_center_document_id, document_version, access_request_id,
              hour, downloads, last_downloaded_at)
         VALUES ($1, $2, $3, $4, date_bin('1 hour', statement_timestamp(), 'epoch'), 1,
                 statement_timestamp())
         ON CONFLICT ON CONSTRAINT trust_center_document_downloads_bucket DO UPDATE
         SET downloads = d.downloads + 1, last_downloaded_at = excluded.last_downloaded_at",
    )
    .bind(workspace_id)
    .bind(trust_center_document_id)
    .bind(document_version)
    .bind(access_request_id)
    .execute(&state.pool)
    .await;
    if let Err(error) = recorded {
        tracing::warn!(?error, "a Trust Center download could not be counted");
    }
}

#[utoipa::path(
    get, path = "/api/public/trust-center/{slug}/favicon",
    operation_id = "getTrustCenterFavicon",
    params(("slug" = String, Path, description = "Trust Center workspace slug")),
    responses(
        (status = 200, description = "The Trust Center's favicon, a PNG or ICO file; while none is set, a PNG icon made from the workspace's logo", content_type = "image/png", body = Vec<u8>),
        (status = 404, description = "No favicon is set and the workspace has no logo, or the Trust Center is not public", body = ApiError),
        (status = 429, description = "This address, or all visitors together, have too many files open; try again when one has arrived", body = ApiError)
    )
)]
pub async fn public_favicon(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    visitor: Visitor,
) -> Result<Response, AppError> {
    state.access.require_private_mode()?;
    if !valid_id(&slug) || slug == access::DEMO_WORKSPACE {
        return Err(not_found());
    }
    let place = open_downloads::picture(&visitor)?;
    let own: Option<(Vec<u8>, String)> = sqlx::query_as(
        "SELECT favicon, favicon_content_type FROM trust_center_settings
         WHERE workspace_id = $1 AND public_visible AND favicon IS NOT NULL",
    )
    .bind(&slug)
    .fetch_optional(&state.pool)
    .await
    .map_err(errors::database_unavailable)?;
    let (bytes, content_type) = match own {
        Some(own) => own,
        // No favicon is set: the icon made from the workspace's logo, under the same rule as the
        // logo itself (`public_logo`), so a Trust Center that is switched off serves neither.
        None => {
            let mut connection = state
                .pool
                .acquire()
                .await
                .map_err(errors::database_unavailable)?;
            let updated_at = public_logo_time(&mut connection, &slug).await?;
            let icon =
                open_compliance_core::workspace_logo::tab_icon(&mut connection, &slug, updated_at)
                    .await
                    .map_err(errors::database_unavailable)?
                    .ok_or_else(not_found)?;
            (icon.to_vec(), "image/png".to_owned())
        }
    };
    let mut response = Response::new(held_body(bytes, place));
    let headers = response.headers_mut();
    let content_type = axum::http::HeaderValue::from_str(&content_type).map_err(|_| not_found())?;
    headers.insert(axum::http::header::CONTENT_TYPE, content_type);
    // The address names the file's content, so a browser may keep it.
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("public, max-age=86400"),
    );
    headers.insert(
        route_guard::X_ROBOTS_TAG,
        axum::http::HeaderValue::from_static(route_guard::NOINDEX),
    );
    Ok(response)
}

/// When the logo of `slug`'s workspace was uploaded, under the same rule as the logo itself
/// (`public_logo`): a workspace whose Trust Center is switched off, or that has no logo, answers
/// like a workspace that does not exist.
async fn public_logo_time(
    connection: &mut PgConnection,
    slug: &str,
) -> Result<DateTime<Utc>, AppError> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT w.logo_updated_at FROM workspaces w
         WHERE w.id = $1 AND w.id <> $2 AND w.logo_updated_at IS NOT NULL
           AND {}",
        is_public_sql("w.id")
    )))
    .bind(slug)
    .bind(access::DEMO_WORKSPACE)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

#[utoipa::path(
    get, path = "/api/public/trust-center/{slug}/share-image",
    operation_id = "getTrustCenterShareImage",
    params(("slug" = String, Path, description = "Trust Center workspace slug")),
    responses(
        (status = 200, description = "The picture link previews and a phone's home screen show for the Trust Center: a square PNG made from the workspace's logo", content_type = "image/png", body = Vec<u8>),
        (status = 404, description = "The workspace has no logo the server can read, or the Trust Center is not public", body = ApiError),
        (status = 429, description = "This address, or all visitors together, have too many files open; try again when one has arrived", body = ApiError)
    )
)]
pub async fn public_share_image(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    visitor: Visitor,
) -> Result<Response, AppError> {
    state.access.require_private_mode()?;
    if !valid_id(&slug) || slug == access::DEMO_WORKSPACE {
        return Err(not_found());
    }
    let place = open_downloads::picture(&visitor)?;
    let mut connection = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    let updated_at = public_logo_time(&mut connection, &slug).await?;
    let picture =
        open_compliance_core::workspace_logo::share_image(&mut connection, &slug, updated_at)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(not_found)?;
    let mut response = Response::new(held_body(picture.to_vec(), place));
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("image/png"),
    );
    headers.insert(
        route_guard::X_ROBOTS_TAG,
        axum::http::HeaderValue::from_static(route_guard::NOINDEX),
    );
    Ok(response)
}

#[utoipa::path(
    get, path = "/api/public/trust-center/{slug}/logo",
    operation_id = "getTrustCenterLogo",
    params(("slug" = String, Path, description = "Trust Center workspace slug")),
    responses(
        (status = 200, description = "The workspace's logo, a PNG, JPEG or WebP image, while its Trust Center page is public", content_type = "image/*", body = Vec<u8>),
        (status = 404, description = "No logo is uploaded, or the Trust Center is not public", body = ApiError),
        (status = 429, description = "This address, or all visitors together, have too many files open; try again when one has arrived", body = ApiError)
    )
)]
pub async fn public_logo(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    visitor: Visitor,
) -> Result<Response, AppError> {
    state.access.require_private_mode()?;
    if !valid_id(&slug) || slug == access::DEMO_WORKSPACE {
        return Err(not_found());
    }
    let place = open_downloads::picture(&visitor)?;
    // The same rule as the page itself (`load_public`): a workspace whose Trust Center is switched
    // off serves nothing, and so its logo is not served either.
    let (bytes, content_type): (Vec<u8>, String) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT w.logo, w.logo_media_type FROM workspaces w
         WHERE w.id = $1 AND w.id <> $2 AND w.logo IS NOT NULL
           AND {}",
        is_public_sql("w.id")
    )))
    .bind(&slug)
    .bind(access::DEMO_WORKSPACE)
    .fetch_optional(&state.pool)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let mut response = Response::new(held_body(bytes, place));
    let headers = response.headers_mut();
    let content_type = axum::http::HeaderValue::from_str(&content_type).map_err(|_| not_found())?;
    headers.insert(axum::http::header::CONTENT_TYPE, content_type);
    // The address names the upload time, so a browser may keep it.
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("public, max-age=86400"),
    );
    // An uploaded file opened on its own address runs nothing.
    headers.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    headers.insert(
        route_guard::X_ROBOTS_TAG,
        axum::http::HeaderValue::from_static(route_guard::NOINDEX),
    );
    Ok(response)
}

/// A deliberately small projection of the same publication snapshot as the public page.
#[derive(Serialize, ToSchema)]
pub struct PublishedTrustEntry {
    title: String,
    #[schema(required = true)]
    summary: Option<String>,
}

#[utoipa::path(
    get, path = "/api/public/trust-center/{slug}/entries", operation_id = "listPublishedTrustEntries",
    params(("slug" = String, Path, description = "Public Trust Center slug")),
    responses(
        (status = 200, description = "Titles and summaries of published documents, then of published policies", body = [PublishedTrustEntry]),
        (status = 404, description = "Page unavailable", body = ApiError)
    )
)]
pub async fn public_entries(
    State(state): State<AppState>,
    Path(slug): Path<String>,
) -> Result<Response, AppError> {
    use axum::{http::header, response::IntoResponse};
    state.access.require_private_mode()?;
    let page = load_public(&state, &slug, false)
        .await?
        .ok_or_else(not_found)?;
    let entries: Vec<_> = page
        .payload
        .documents
        .into_iter()
        .map(|doc| PublishedTrustEntry {
            title: doc.title,
            summary: doc.summary,
        })
        .chain(
            page.payload
                .policies
                .into_iter()
                .map(|policy| PublishedTrustEntry {
                    title: policy.title,
                    summary: policy.summary,
                }),
        )
        .collect();
    // Anonymous cross-origin reads only. No credentialed CORS or member fields.
    Ok(([(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], Json(entries)).into_response())
}

#[cfg(test)]
mod tests {

    use std::collections::BTreeSet;

    use serde_json::Value;

    use super::*;

    #[test]
    fn optional_text_trims_and_rejects_oversized_or_nul() {
        assert_eq!(optional_text(None, TITLE_MAX).ok(), Some(None));
        assert_eq!(optional_text(Some("   "), TITLE_MAX).ok(), Some(None));
        assert_eq!(
            optional_text(Some("  SOC 2 Report  "), TITLE_MAX).ok(),
            Some(Some("SOC 2 Report".to_owned()))
        );
        assert!(optional_text(Some("bad\0title"), TITLE_MAX).is_err());
        assert!(optional_text(Some(&"a".repeat(TITLE_MAX + 1)), TITLE_MAX).is_err());
    }

    #[test]
    fn public_document_never_serializes_internal_fields() {
        let doc = PublicTrustCenterDocument {
            id: "abc123".to_owned(),
            title: "SOC 2 Summary".to_owned(),
            summary: Some("Public summary".to_owned()),
            file_name: "soc2.pdf".to_owned(),
            content_type: "application/pdf".to_owned(),
            size_bytes: 1024,
            published_at: DateTime::parse_from_rfc3339("2026-12-06T12:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            access: TrustCenterDocumentAccess::Public,
            download_path: Some(public_download_path("acme", "abc123")),
        };
        let value: Value = serde_json::to_value(&doc).unwrap();
        let keys: BTreeSet<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            BTreeSet::from([
                "id",
                "title",
                "summary",
                "fileName",
                "contentType",
                "sizeBytes",
                "publishedAt",
                "access",
                "downloadPath",
            ]),
            "{value}"
        );
    }
}
