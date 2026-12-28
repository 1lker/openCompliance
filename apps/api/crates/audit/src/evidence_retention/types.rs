//! Shared enums, limits, request/response DTOs, and canonical digest helpers for evidence
//! retention, legal holds, redaction, and restricted export (IAN-75).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

pub use open_compliance_core::canonical_json::{
    canonical_sha256_prefixed, sha256_hex, sha256_prefixed,
};

use super::redactions::PROTECTED_CHECK_FIELDS;
use crate::{
    AppError, ErrorCode, access::Member, audit_engagement::MAX_SELECTIONS, errors,
    people::PersonRef, validation::parse_positive_id,
};

/// Pause between two scheduled retention passes. Periods are counted in whole days, so a pass
/// every few minutes keeps them, and a pass looks again at every record that something holds.
pub(crate) const RETENTION_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);
/// Records one scheduled transaction deletes. A first run over a long history then commits its
/// progress as it goes, and a restart does not begin again.
pub(crate) const SCHEDULED_DELETIONS_PER_RUN: usize = 5000;
/// Minimum retention period an operator may configure.
pub const MIN_RETENTION_DAYS: i32 = 1;
pub use open_compliance_core::limits::PAGE_SIZE;
/// Default number of preview rows returned per bucket.
pub const DEFAULT_PREVIEW_LIMIT: usize = 30;
/// Maximum preview rows per bucket (matching `checks::MAX_PAGE_SIZE`).
pub const MAX_PREVIEW_LIMIT: usize = 100;
/// Maximum character length of a retention `record_id` matching migration `0178`.
pub const MAX_RECORD_ID_LEN: usize = 256;
/// Actor identifier recorded on scheduled retention runs (no FK to `workspace_members`).
pub const SYSTEM_RETENTION_ACTOR: &str = "system:retention-scheduler";
/// OpenAPI top-level extension publishing the kept evidence retention and redaction limits.
pub const EVIDENCE_RETENTION_LIMITS_EXTENSION: &str = "x-evidence-retention-limits";

/// Kept evidence retention and redaction bounds published in the OpenAPI contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceRetentionLimits {
    /// Minimum configurable retention period in days (`1`). The column type (`integer`) and
    /// timestamp representability bound the upper range.
    pub min_retention_days: i32,
    /// Cursor page size for legal holds, tombstones, and redaction lists (`30`).
    pub page_size: usize,
    /// Default item limit per bucket on `GET /api/retention/preview` (`30`).
    pub default_preview_limit: usize,
    /// Maximum item limit per bucket on `GET /api/retention/preview` (`100`).
    pub max_preview_limit: usize,
    /// Maximum character length of a retention or legal-hold `recordId` (`256`).
    pub max_record_id_len: usize,
    /// Maximum target or retained-legal-basis selections per DSR erasure request (`50`).
    pub max_erasure_selections: usize,
    /// Pause between two scheduled retention passes in seconds (`600`).
    pub poll_interval_seconds: u64,
    /// Root check fields that redaction always preserves (`["id", "status", "rule", "checkedAt"]`).
    #[schema(value_type = Vec<String>)]
    pub protected_check_fields: [&'static str; 4],
}

impl EvidenceRetentionLimits {
    pub const fn current() -> Self {
        Self {
            min_retention_days: MIN_RETENTION_DAYS,
            page_size: PAGE_SIZE,
            default_preview_limit: DEFAULT_PREVIEW_LIMIT,
            max_preview_limit: MAX_PREVIEW_LIMIT,
            max_record_id_len: MAX_RECORD_ID_LEN,
            max_erasure_selections: MAX_SELECTIONS,
            poll_interval_seconds: RETENTION_INTERVAL.as_secs(),
            protected_check_fields: PROTECTED_CHECK_FIELDS,
        }
    }
}

/// Publishes [`EvidenceRetentionLimits`] on the OpenAPI document as
/// [`EVIDENCE_RETENTION_LIMITS_EXTENSION`].
pub fn document_limits(contract: &mut utoipa::openapi::OpenApi) {
    use utoipa::openapi::extensions::ExtensionsBuilder;

    let value = serde_json::to_value(EvidenceRetentionLimits::current()).expect("limits serialize");
    let extension = ExtensionsBuilder::new()
        .add(EVIDENCE_RETENTION_LIMITS_EXTENSION, value)
        .build();
    match contract.extensions.as_mut() {
        Some(extensions) => extensions.merge(extension),
        None => contract.extensions = Some(extension),
    }
}

/// Evidence classes governed by per-workspace retention rules and legal holds.
///
/// - `connector_receipts`: recorded connector checks (`checks`).
/// - `uploaded_documents`: uploaded evidence document versions (`<document_id>:v<version>`).
/// - `people_records`: deactivated workspace member profiles (`member:<member_id>`), Google
///   Workspace admin accounts (`google_admin:<user_id>`), HR rosters (`hr_roster:<provider>`),
///   code-host identity records (`azure_devops_identity:<identity_key>`,
///   `azure_devops_pr_author:<repository_id>:<pull_request_id>`, `bitbucket_identity:<user_uuid>`,
///   `gitlab_identity:<project_id>:<username_lower>`,
///   `gitlab_mr_author:<project_id>:<merge_request_iid>`, and
///   `gitlab_retrospective_approval:<project_id>:<merge_request_iid>`), vendor contacts (`vendor_contact:<id>`), training completion
///   snapshots (`training_snapshot:<provider>`), people-joins import rows
///   (`people_joins_screening_import:<id>` and `people_joins_training_import:<id>`), and accounts
///   in the asset inventory (`account_asset:<asset_id>`), records of the workspace's own lists
///   (`custom_list_record:<record_id>`), Okta and Microsoft Entra ID administrator
///   accounts (`okta_admin:<user_id>` and `entra_admin:<object_id>`), and people without a
///   membership (`person:<person_id>`); these three are erased on request and never by age. When a
///   code-host key would push its plain record ID past `256` characters or begins with `sha256:`,
///   the canonical compact form replaces the text key segment with `sha256:<64-lowercase-hex>`.
/// - `activity_log`: workspace activity events (`<event_id>`).
#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
    ToSchema,
    sqlx::Type,
)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "evidence_retention_class", rename_all = "snake_case")]
pub enum EvidenceRetentionClass {
    ConnectorReceipts,
    UploadedDocuments,
    PeopleRecords,
    ActivityLog,
}

impl EvidenceRetentionClass {
    pub const ALL: [Self; 4] = [
        Self::ConnectorReceipts,
        Self::UploadedDocuments,
        Self::PeopleRecords,
        Self::ActivityLog,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConnectorReceipts => "connector_receipts",
            Self::UploadedDocuments => "uploaded_documents",
            Self::PeopleRecords => "people_records",
            Self::ActivityLog => "activity_log",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "connector_receipts" => Some(Self::ConnectorReceipts),
            "uploaded_documents" => Some(Self::UploadedDocuments),
            "people_records" => Some(Self::PeopleRecords),
            "activity_log" => Some(Self::ActivityLog),
            _ => None,
        }
    }
}

/// Kind of active holder preventing retention or DSR erasure from deleting a record.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlockerKind {
    ControlPin,
    OpenEngagement,
    TrustCenterPublication,
    LegalHold,
    ActiveMember,
    OpenRemediation,
    Soc2SignedCopy,
    /// An audit that is over and whose framework figure, which may rest on the record, cannot be stored.
    AuditFigure,
}

/// One active holder blocking deletion of an evidence record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RetentionBlocker {
    pub kind: BlockerKind,
    pub id: String,
    pub label: String,
    #[schema(required = true)]
    pub reason: Option<String>,
}

/// What triggered a deletion tombstone or retention run.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeletionTrigger {
    Schedule,
    Manual,
    DsrErasure,
}

impl DeletionTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Schedule => "schedule",
            Self::Manual => "manual",
            Self::DsrErasure => "dsr_erasure",
        }
    }
}

impl TryFrom<String> for DeletionTrigger {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "schedule" => Ok(Self::Schedule),
            "manual" => Ok(Self::Manual),
            "dsr_erasure" => Ok(Self::DsrErasure),
            _ => Err("unknown deletion trigger"),
        }
    }
}

/// Record types that an audit engagement can restrict to redacted derivatives only.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RestrictedExportClass {
    DocumentVersions,
    CheckReceipts,
}

impl RestrictedExportClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DocumentVersions => "document_versions",
            Self::CheckReceipts => "check_receipts",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "document_versions" => Some(Self::DocumentVersions),
            "check_receipts" => Some(Self::CheckReceipts),
            _ => None,
        }
    }
}

/// Filter for listing legal holds by lifecycle state.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LegalHoldStatusFilter {
    #[default]
    Active,
    Released,
    All,
}

/// Lookup key for a retention-tracked text primary-key column: either the literal value or a
/// deterministic lowercase SHA-256 hex digest emitted when the plain prefixed `record_id` exceeds
/// [`MAX_RECORD_ID_LEN`] (`256`) or when the raw key starts with `"sha256:"`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TextKeyRef<'a> {
    Exact(&'a str),
    Sha256(&'a str),
}

fn is_lower_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parses a text primary-key segment into [`TextKeyRef::Exact`] or [`TextKeyRef::Sha256`].
/// Any segment starting with `"sha256:"` is accepted only when followed by exactly 64 lowercase
/// ASCII hex characters.
pub fn parse_text_key(raw: &str) -> Option<TextKeyRef<'_>> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    if let Some(hex) = raw.strip_prefix("sha256:") {
        is_lower_sha256_hex(hex).then_some(TextKeyRef::Sha256(hex))
    } else {
        Some(TextKeyRef::Exact(raw))
    }
}

/// Formats the canonical `people_records` ID for an `azure_devops_identities` row, switching to
/// `azure_devops_identity:sha256:<64-hex>` when the plain form exceeds [`MAX_RECORD_ID_LEN`] or
/// `identity_key` starts with `"sha256:"`.
pub fn format_azure_devops_identity_record_id(identity_key: &str) -> String {
    let plain = format!("azure_devops_identity:{identity_key}");
    if plain.chars().count() <= MAX_RECORD_ID_LEN && !identity_key.starts_with("sha256:") {
        plain
    } else {
        format!(
            "azure_devops_identity:sha256:{}",
            sha256_hex(identity_key.as_bytes())
        )
    }
}

/// Formats the canonical `people_records` ID for an `azure_devops_pr_authors` row, switching to
/// `azure_devops_pr_author:sha256:<64-hex>:<pr_id>` when the plain form exceeds
/// [`MAX_RECORD_ID_LEN`] or `repository_id` starts with `"sha256:"`.
pub fn format_azure_devops_pr_author_record_id(
    repository_id: &str,
    pull_request_id: i64,
) -> String {
    let plain = format!("azure_devops_pr_author:{repository_id}:{pull_request_id}");
    if plain.chars().count() <= MAX_RECORD_ID_LEN && !repository_id.starts_with("sha256:") {
        plain
    } else {
        format!(
            "azure_devops_pr_author:sha256:{}:{pull_request_id}",
            sha256_hex(repository_id.as_bytes())
        )
    }
}

/// Formats the canonical `people_records` ID for a `bitbucket_workspace_identities` row, switching
/// to `bitbucket_identity:sha256:<64-hex>` when the plain form exceeds [`MAX_RECORD_ID_LEN`] or
/// `user_uuid` starts with `"sha256:"`.
pub fn format_bitbucket_identity_record_id(user_uuid: &str) -> String {
    let plain = format!("bitbucket_identity:{user_uuid}");
    if plain.chars().count() <= MAX_RECORD_ID_LEN && !user_uuid.starts_with("sha256:") {
        plain
    } else {
        format!(
            "bitbucket_identity:sha256:{}",
            sha256_hex(user_uuid.as_bytes())
        )
    }
}

/// Formats the canonical `people_records` ID for a `gitlab_project_identities` row, switching to
/// `gitlab_identity:<project_id>:sha256:<64-hex>` when the plain form exceeds
/// [`MAX_RECORD_ID_LEN`] or `username_lower` starts with `"sha256:"`.
pub fn format_gitlab_identity_record_id(project_id: i64, username_lower: &str) -> String {
    let plain = format!("gitlab_identity:{project_id}:{username_lower}");
    if plain.chars().count() <= MAX_RECORD_ID_LEN && !username_lower.starts_with("sha256:") {
        plain
    } else {
        format!(
            "gitlab_identity:{project_id}:sha256:{}",
            sha256_hex(username_lower.as_bytes())
        )
    }
}

/// Canonical lock ordering key (`class_rank` -> `table_rank` -> ascending raw DB primary-key
/// tuple using Rust `String::cmp` == PostgreSQL `COLLATE "C" ASC` and numeric integer order).
///
/// Shared by `engine::execute_retention_run_in_tx` and `data_subject_requests::store::execute_erasure`
/// so multi-record deletions always acquire row locks in the exact global order documented in
/// `evidence_retention::engine`, even when a long `0162` key uses its compact `sha256:` record ID.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CanonicalLockKey {
    /// `CR.0`: `checks` — `(id COLLATE "C" ASC)`
    Check(String),
    /// `UD.0`: `evidence_document_versions` — `(document_id ASC, version ASC)`
    DocumentVersion(i64, i32),
    /// `PR.1`: `workspace_member_profiles` — `(member_id COLLATE "C" ASC)`
    MemberProfile(String),
    /// `PR.2`: `google_admin_accounts` — `(user_id COLLATE "C" ASC)`
    GoogleAdmin(String),
    /// `PR.3`: `hr_rosters` — `(provider COLLATE "C" ASC)`
    HrRoster(String),
    /// `PR.4`: `azure_devops_identities` — `(identity_key COLLATE "C" ASC)`
    AzureDevOpsIdentity(String),
    /// `PR.5`: `azure_devops_pr_authors` — `(repository_id COLLATE "C" ASC, pull_request_id ASC)`
    AzureDevOpsPrAuthor(String, i64),
    /// `PR.6`: `bitbucket_workspace_identities` — `(user_uuid COLLATE "C" ASC)`
    BitbucketIdentity(String),
    /// `PR.7`: `gitlab_project_identities` — `(project_id ASC, username_lower COLLATE "C" ASC)`
    GitLabIdentity(i64, String),
    /// `PR.8`: `gitlab_observed_mrs` — `(project_id ASC, merge_request_iid ASC)`
    GitLabMrAuthor(i64, i64),
    /// `PR.9`: `gitlab_retrospective_approvals` — `(project_id ASC, merge_request_iid ASC)`
    GitLabRetrospectiveApproval(i64, i64),
    /// `PR.10`: `training_completion_snapshots` — `(provider COLLATE "C" ASC)`
    TrainingSnapshot(String),
    /// `PR.11`: `people_joins_screening_imports` — `(id ASC)`
    PeopleJoinsScreeningImport(i64),
    /// `PR.12`: `people_joins_training_imports` — `(id ASC)`
    PeopleJoinsTrainingImport(i64),
    /// `PR.13`: `vendor_contacts` — `(id ASC)`
    VendorContact(i64),
    /// `PR.14`: `assets` of kind `account` — `(id ASC)`
    AccountAsset(i64),
    /// `PR.15`: `okta_admin_accounts` — `(user_id COLLATE "C" ASC)`
    OktaAdmin(String),
    /// `PR.16`: `entra_admin_accounts` — `(object_id COLLATE "C" ASC)`
    EntraAdmin(String),
    /// `PR.17`: `policy_directory_people` of people without a membership — `(id ASC)`
    Person(i64),
    /// `PR.18`: `custom_list_records` — `(id ASC)`
    CustomListRecord(i64),
    /// `AL.0`: `access_events` — `(id ASC)`
    ActivityLog(i64),
}

/// Parsed connector-receipt record identifier covering recorded checks (`checks`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectorReceiptRecordRef<'a> {
    Check(&'a str),
}

/// Parses a `connector_receipts` check record identifier. Returns `None` when the ID is empty,
/// contains NUL, or exceeds [`MAX_RECORD_ID_LEN`].
pub fn parse_connector_receipt_record_id(record_id: &str) -> Option<ConnectorReceiptRecordRef<'_>> {
    if record_id.is_empty()
        || record_id.contains('\0')
        || record_id.chars().count() > MAX_RECORD_ID_LEN
    {
        return None;
    }
    Some(ConnectorReceiptRecordRef::Check(record_id))
}

/// Parsed `people_records` identifier covering member profiles, Google Workspace admin accounts,
/// HR rosters, the six code-host identity tables (`0162`), training completion snapshots,
/// people-joins screening/training imports (`0191`), vendor contacts (`0299`), and accounts in
/// the asset inventory (`0307`):
/// - `member:<member_id>`
/// - `google_admin:<user_id>`
/// - `hr_roster:<provider>`
/// - `azure_devops_identity:<identity_key>` (or `azure_devops_identity:sha256:<64-hex>`)
/// - `azure_devops_pr_author:<repository_id>:<pull_request_id>` (or `azure_devops_pr_author:sha256:<64-hex>:<pull_request_id>`)
/// - `bitbucket_identity:<user_uuid>` (or `bitbucket_identity:sha256:<64-hex>`)
/// - `gitlab_identity:<project_id>:<username_lower>` (or `gitlab_identity:<project_id>:sha256:<64-hex>`)
/// - `gitlab_mr_author:<project_id>:<merge_request_iid>`
/// - `gitlab_retrospective_approval:<project_id>:<merge_request_iid>`
/// - `training_snapshot:<provider>`
/// - `people_joins_screening_import:<id>`
/// - `people_joins_training_import:<id>`
/// - `vendor_contact:<id>`
/// - `account_asset:<asset_id>`
/// - `okta_admin:<user_id>`
/// - `entra_admin:<object_id>`
/// - `person:<person_id>`
/// - `custom_list_record:<record_id>`
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeopleRecordRef<'a> {
    Member(&'a str),
    GoogleAdmin(&'a str),
    HrRoster(&'a str),
    AzureDevOpsIdentity(TextKeyRef<'a>),
    AzureDevOpsPrAuthor {
        repository_id: TextKeyRef<'a>,
        pull_request_id: i64,
    },
    BitbucketIdentity(TextKeyRef<'a>),
    GitLabIdentity {
        project_id: i64,
        username_lower: TextKeyRef<'a>,
    },
    GitLabMrAuthor {
        project_id: i64,
        merge_request_iid: i64,
    },
    GitLabRetrospectiveApproval {
        project_id: i64,
        merge_request_iid: i64,
    },
    TrainingSnapshot(&'a str),
    PeopleJoinsScreeningImport(i64),
    PeopleJoinsTrainingImport(i64),
    VendorContact(i64),
    AccountAsset(i64),
    OktaAdmin(&'a str),
    EntraAdmin(&'a str),
    Person(i64),
    CustomListRecord(i64),
}

/// Parses `<document_id>:v<version>` into canonical positive `(document_id, version)`.
pub fn parse_document_version_record_id(record_id: &str) -> Option<(i64, i32)> {
    let (doc_part, ver_part) = record_id.split_once(":v")?;
    let document_id = parse_positive_id(doc_part)?;
    let version_i64 = parse_positive_id(ver_part)?;
    let version = i32::try_from(version_i64).ok()?;
    Some((document_id, version))
}

/// Parses a `people_records` record identifier into its underlying table and key.
pub fn parse_people_record_id(record_id: &str) -> Option<PeopleRecordRef<'_>> {
    if record_id.is_empty()
        || record_id.contains('\0')
        || record_id.chars().count() > MAX_RECORD_ID_LEN
    {
        return None;
    }
    if let Some(id) = record_id.strip_prefix("vendor_contact:") {
        parse_positive_id(id).map(PeopleRecordRef::VendorContact)
    } else if let Some(member_id) = record_id.strip_prefix("member:") {
        (!member_id.is_empty()).then_some(PeopleRecordRef::Member(member_id))
    } else if let Some(user_id) = record_id.strip_prefix("google_admin:") {
        (!user_id.is_empty()).then_some(PeopleRecordRef::GoogleAdmin(user_id))
    } else if let Some(provider) = record_id.strip_prefix("hr_roster:") {
        (!provider.is_empty()).then_some(PeopleRecordRef::HrRoster(provider))
    } else if let Some(identity_key) = record_id.strip_prefix("azure_devops_identity:") {
        parse_text_key(identity_key).map(PeopleRecordRef::AzureDevOpsIdentity)
    } else if let Some(rest) = record_id.strip_prefix("azure_devops_pr_author:") {
        let (repo_part, pr_part) = rest.rsplit_once(':')?;
        let repository_id = parse_text_key(repo_part)?;
        let pull_request_id = parse_positive_id(pr_part)?;
        Some(PeopleRecordRef::AzureDevOpsPrAuthor {
            repository_id,
            pull_request_id,
        })
    } else if let Some(user_uuid) = record_id.strip_prefix("bitbucket_identity:") {
        parse_text_key(user_uuid).map(PeopleRecordRef::BitbucketIdentity)
    } else if let Some(rest) = record_id.strip_prefix("gitlab_identity:") {
        let (project_part, username_part) = rest.split_once(':')?;
        let project_id = parse_positive_id(project_part)?;
        let username_lower = parse_text_key(username_part)?;
        Some(PeopleRecordRef::GitLabIdentity {
            project_id,
            username_lower,
        })
    } else if let Some(rest) = record_id.strip_prefix("gitlab_mr_author:") {
        let (project_part, iid_part) = rest.split_once(':')?;
        let project_id = parse_positive_id(project_part)?;
        let merge_request_iid = parse_positive_id(iid_part)?;
        Some(PeopleRecordRef::GitLabMrAuthor {
            project_id,
            merge_request_iid,
        })
    } else if let Some(rest) = record_id.strip_prefix("gitlab_retrospective_approval:") {
        let (project_part, iid_part) = rest.split_once(':')?;
        let project_id = parse_positive_id(project_part)?;
        let merge_request_iid = parse_positive_id(iid_part)?;
        Some(PeopleRecordRef::GitLabRetrospectiveApproval {
            project_id,
            merge_request_iid,
        })
    } else if let Some(provider) = record_id.strip_prefix("training_snapshot:") {
        (!provider.is_empty()).then_some(PeopleRecordRef::TrainingSnapshot(provider))
    } else if let Some(id_part) = record_id.strip_prefix("people_joins_screening_import:") {
        parse_positive_id(id_part).map(PeopleRecordRef::PeopleJoinsScreeningImport)
    } else if let Some(id_part) = record_id.strip_prefix("people_joins_training_import:") {
        parse_positive_id(id_part).map(PeopleRecordRef::PeopleJoinsTrainingImport)
    } else if let Some(id_part) = record_id.strip_prefix("account_asset:") {
        parse_positive_id(id_part).map(PeopleRecordRef::AccountAsset)
    } else if let Some(id_part) = record_id.strip_prefix("custom_list_record:") {
        parse_positive_id(id_part).map(PeopleRecordRef::CustomListRecord)
    } else if let Some(user_id) = record_id.strip_prefix("okta_admin:") {
        (!user_id.is_empty()).then_some(PeopleRecordRef::OktaAdmin(user_id))
    } else if let Some(object_id) = record_id.strip_prefix("entra_admin:") {
        (!object_id.is_empty()).then_some(PeopleRecordRef::EntraAdmin(object_id))
    } else if let Some(id_part) = record_id.strip_prefix("person:") {
        parse_positive_id(id_part).map(PeopleRecordRef::Person)
    } else {
        None
    }
}

/// Validates that a mutation request's workspace and member match the signed-in session.
pub fn bind_actor(member: &Member, workspace_id: &str, member_id: &str) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(errors::not_found());
    }
    if member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

/// Computes a 32-byte domain-separated SHA-256 digest over canonical key-sorted JSON bytes for
/// `requestId` idempotency verification.
pub fn canonical_request_digest(domain: &str, value: &serde_json::Value) -> [u8; 32] {
    let mut sorted = value.clone();
    sorted.sort_all_objects();
    let bytes = serde_json::to_vec(&sorted).expect("JSON value serializes deterministically");
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    hasher.update(&bytes);
    hasher.finalize().into()
}

/// Configured retention schedule and summary metrics for one evidence class.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RetentionRuleSummary {
    pub evidence_class: EvidenceRetentionClass,
    /// Configured retention period in days, or `null` when not set (no default period).
    #[schema(required = true)]
    pub retention_days: Option<i32>,
    /// Number of non-tombstoned records currently tracked in this class.
    pub record_count: i64,
    /// Earliest scheduled deletion date among non-tombstoned records, or `null`.
    #[schema(required = true)]
    pub next_due_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub updated_by: Option<PersonRef>,
    #[schema(required = true)]
    pub updated_at: Option<DateTime<Utc>>,
}

/// Summary of a completed manual or scheduled retention run (counts only; no deleted content).
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RetentionRunSummary {
    pub id: String,
    pub trigger: DeletionTrigger,
    pub actor: PersonRef,
    #[schema(required = true)]
    pub reason: Option<String>,
    pub started_at: DateTime<Utc>,
    pub completed_at: DateTime<Utc>,
    pub deleted_count: i32,
    pub held_count: i32,
    pub summary: serde_json::Value,
}

/// Response for `GET /api/retention/overview`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RetentionOverviewResponse {
    pub access: Member,
    pub can_configure_retention: bool,
    pub can_manage_legal_holds: bool,
    pub rules: Vec<RetentionRuleSummary>,
    pub notices: KeptRecords,
    pub cookie_consents: KeptRecords,
    pub active_hold_count: i64,
    pub tombstone_count: i64,
    #[schema(required = true)]
    pub last_run: Option<RetentionRunSummary>,
    /// Whether due connector results and uploaded documents are kept for now, because the framework
    /// figure of an audit that is over cannot be stored. False where neither has a retention period, and
    /// while the installation is paused and so deletes nothing by itself.
    pub audit_figure_not_stored: bool,
}

/// How long the workspace keeps records that are not an evidence class: the notices of its members
/// (inbox items and mailed summary lines), or the cookie choices of its website visitors.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct KeptRecords {
    /// Days a record is kept, or `null` to keep all of them (the default).
    #[schema(required = true)]
    pub retention_days: Option<i32>,
    /// Records the workspace holds now: inbox items, or cookie choices.
    pub record_count: i64,
    #[schema(required = true)]
    pub updated_by: Option<PersonRef>,
    #[schema(required = true)]
    pub updated_at: Option<DateTime<Utc>>,
}

/// Response for `PUT /api/retention/notices`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NoticeRetentionResponse {
    pub access: Member,
    pub notices: KeptRecords,
}

/// Response for `PUT /api/retention/cookie-consents`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CookieConsentRetentionResponse {
    pub access: Member,
    pub cookie_consents: KeptRecords,
}

/// Request body for `PUT /api/retention/notices` and `PUT /api/retention/cookie-consents`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateKeptRecordsRequest {
    /// Days a record is kept (1 to 36,500), or `null` to keep all of them.
    #[schema(minimum = 1, maximum = 36500, required = true)]
    pub retention_days: Option<i32>,
    #[serde(default)]
    #[schema(max_length = 2000)]
    pub reason: Option<String>,
}

/// Request body for `PUT /api/retention/rules/{evidence_class}`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateRetentionRuleRequest {
    pub workspace_id: String,
    pub member_id: String,
    /// Positive whole-number retention period in days (`>= 1`, bounded by column type and timestamp
    /// representability), or `null` to clear the rule and keep indefinitely.
    #[schema(minimum = 1)]
    pub retention_days: Option<i32>,
    #[serde(default)]
    #[schema(max_length = 2000)]
    pub reason: Option<String>,
}

/// Response for `PUT /api/retention/rules/{evidence_class}`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RetentionRuleResponse {
    pub access: Member,
    pub rule: RetentionRuleSummary,
    pub updated_record_count: i64,
}

/// Query string for `GET /api/retention/preview`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetentionPreviewQuery {
    pub evidence_class: Option<EvidenceRetentionClass>,
    pub limit: Option<u16>,
}

/// One record past its retention date with no active holder blocking deletion.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RetentionPreviewItem {
    pub evidence_class: EvidenceRetentionClass,
    pub record_id: String,
    pub label: String,
    pub original_digest: String,
    pub recorded_at: DateTime<Utc>,
    pub retention_due_at: DateTime<Utc>,
}

/// One record past its retention date that will be skipped because at least one holder blocks it.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RetentionHeldItem {
    pub evidence_class: EvidenceRetentionClass,
    pub record_id: String,
    pub label: String,
    pub recorded_at: DateTime<Utc>,
    pub retention_due_at: DateTime<Utc>,
    pub blockers: Vec<RetentionBlocker>,
}

/// Response for `GET /api/retention/preview` (zero database writes).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RetentionPreviewResponse {
    pub access: Member,
    pub evaluated_at: DateTime<Utc>,
    pub eligible_count: i64,
    pub held_count: i64,
    pub eligible: Vec<RetentionPreviewItem>,
    pub held: Vec<RetentionHeldItem>,
}

/// Response for `GET /api/retention/records/{evidence_class}/{record_id}/status`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordRetentionStatusResponse {
    pub access: Member,
    pub evidence_class: EvidenceRetentionClass,
    pub record_id: String,
    #[schema(required = true)]
    pub retention_due_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub tombstoned_at: Option<DateTime<Utc>>,
    pub blockers: Vec<RetentionBlocker>,
}

/// Request body for `POST /api/retention/run`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunRetentionRequest {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[serde(default)]
    pub evidence_class: Option<EvidenceRetentionClass>,
    #[serde(default)]
    #[schema(max_length = 2000)]
    pub reason: Option<String>,
}

/// Immutable verifiable digest tombstone written when a record is deleted under retention or DSR erasure.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RetentionTombstone {
    pub id: String,
    pub evidence_class: EvidenceRetentionClass,
    pub record_id: String,
    pub original_digest: String,
    pub recorded_at: DateTime<Utc>,
    #[schema(required = true)]
    pub retention_due_at: Option<DateTime<Utc>>,
    pub deleted_at: DateTime<Utc>,
    pub deleted_by: PersonRef,
    pub deletion_trigger: DeletionTrigger,
    pub deletion_reason: String,
    #[schema(required = true)]
    pub dsr_request_id: Option<String>,
}

/// Response for `POST /api/retention/run`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RetentionRunResponse {
    pub access: Member,
    pub run: RetentionRunSummary,
    pub deleted_count: i32,
    pub held_count: i32,
    pub tombstones: Vec<RetentionTombstone>,
}

/// Query string for `GET /api/retention/tombstones`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TombstoneQuery {
    pub evidence_class: Option<EvidenceRetentionClass>,
    pub before: Option<String>,
}

/// Response for `GET /api/retention/tombstones`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RetentionTombstonePage {
    pub access: Member,
    pub tombstones: Vec<RetentionTombstone>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

/// One legal hold (active or released) overriding retention until explicitly released.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LegalHold {
    pub id: String,
    pub evidence_class: EvidenceRetentionClass,
    /// Target record ID, or `null` for a class-wide legal hold.
    #[schema(required = true)]
    pub record_id: Option<String>,
    /// Current title of the held document, or `null` when the record is no document, its version
    /// is deleted or the reader may not open it.
    #[schema(required = true)]
    pub document_title: Option<String>,
    pub title: String,
    pub reason: String,
    pub placed_by: PersonRef,
    pub placed_at: DateTime<Utc>,
    #[schema(required = true)]
    pub released_by: Option<PersonRef>,
    #[schema(required = true)]
    pub released_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub release_reason: Option<String>,
}

/// Query string for `GET /api/retention/legal-holds`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LegalHoldQuery {
    pub status: Option<LegalHoldStatusFilter>,
    pub evidence_class: Option<EvidenceRetentionClass>,
    pub before: Option<String>,
}

/// Response for `GET /api/retention/legal-holds`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LegalHoldPage {
    pub access: Member,
    pub can_manage_legal_holds: bool,
    pub holds: Vec<LegalHold>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

/// Request body for `POST /api/retention/legal-holds`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlaceLegalHoldRequest {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    pub evidence_class: EvidenceRetentionClass,
    /// Optional target record ID within `evidenceClass` (omit or `null` for a class-wide hold).
    /// Formats: check ID (`connector_receipts`), `<document_id>:v<version>` (`uploaded_documents`),
    /// `<event_id>` (`activity_log`), or for `people_records`: `member:<id>`, `google_admin:<uid>`,
    /// `hr_roster:<provider>`, `azure_devops_identity:<key>`,
    /// `azure_devops_pr_author:<repo>:<pr_id>`, `bitbucket_identity:<user_uuid>`,
    /// `gitlab_identity:<project_id>:<username>`, `gitlab_mr_author:<project_id>:<mr_iid>`,
    /// `gitlab_retrospective_approval:<project_id>:<mr_iid>`, `vendor_contact:<id>`, `training_snapshot:<provider>`,
    /// `people_joins_screening_import:<id>`, `people_joins_training_import:<id>`,
    /// `account_asset:<asset_id>`, `custom_list_record:<record_id>`, `okta_admin:<user_id>`,
    /// `entra_admin:<object_id>`, and
    /// `person:<person_id>` (using `:sha256:<64-hex>` for long code-host keys).
    #[serde(default)]
    #[schema(min_length = 1, max_length = 256)]
    pub record_id: Option<String>,
    #[schema(min_length = 1, max_length = 160)]
    pub title: String,
    #[schema(min_length = 1, max_length = 2000)]
    pub reason: String,
}

/// Request body for `POST /api/retention/legal-holds/{id}/release`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseLegalHoldRequest {
    pub workspace_id: String,
    pub member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    pub request_id: String,
    #[schema(min_length = 1, max_length = 2000)]
    pub reason: String,
}

/// Response for `POST /api/retention/legal-holds` and `POST /api/retention/legal-holds/{id}/release`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LegalHoldResponse {
    pub access: Member,
    pub hold: LegalHold,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn parses_document_version_and_people_record_ids_strictly() {
        assert_eq!(parse_document_version_record_id("42:v3"), Some((42, 3)));
        assert_eq!(parse_document_version_record_id("0:v1"), None);
        assert_eq!(parse_document_version_record_id("01:v1"), None);
        assert_eq!(parse_document_version_record_id("42:v0"), None);
        assert_eq!(parse_document_version_record_id("42:v01"), None);
        assert_eq!(parse_document_version_record_id("42"), None);

        assert_eq!(
            parse_people_record_id("member:alice"),
            Some(PeopleRecordRef::Member("alice"))
        );
        assert_eq!(
            parse_people_record_id("google_admin:u123"),
            Some(PeopleRecordRef::GoogleAdmin("u123"))
        );
        assert_eq!(
            parse_people_record_id("hr_roster:rippling"),
            Some(PeopleRecordRef::HrRoster("rippling"))
        );
        assert_eq!(parse_people_record_id("member:"), None);
        assert_eq!(parse_people_record_id("unknown:foo"), None);

        assert_eq!(
            parse_connector_receipt_record_id("chk-123"),
            Some(ConnectorReceiptRecordRef::Check("chk-123"))
        );
        assert_eq!(
            parse_people_record_id("azure_devops_identity:alice@contoso.com"),
            Some(PeopleRecordRef::AzureDevOpsIdentity(TextKeyRef::Exact(
                "alice@contoso.com"
            )))
        );
        assert_eq!(
            parse_people_record_id("azure_devops_pr_author:org:repo-1:42"),
            Some(PeopleRecordRef::AzureDevOpsPrAuthor {
                repository_id: TextKeyRef::Exact("org:repo-1"),
                pull_request_id: 42,
            })
        );
        assert_eq!(
            parse_people_record_id("bitbucket_identity:{abc-123}"),
            Some(PeopleRecordRef::BitbucketIdentity(TextKeyRef::Exact(
                "{abc-123}"
            )))
        );
        assert_eq!(
            parse_people_record_id("gitlab_identity:7:alice"),
            Some(PeopleRecordRef::GitLabIdentity {
                project_id: 7,
                username_lower: TextKeyRef::Exact("alice"),
            })
        );
        assert_eq!(
            parse_people_record_id("gitlab_mr_author:7:19"),
            Some(PeopleRecordRef::GitLabMrAuthor {
                project_id: 7,
                merge_request_iid: 19,
            })
        );
        assert_eq!(
            parse_people_record_id("gitlab_retrospective_approval:7:19"),
            Some(PeopleRecordRef::GitLabRetrospectiveApproval {
                project_id: 7,
                merge_request_iid: 19,
            })
        );
        assert_eq!(parse_people_record_id("gitlab_identity:0:alice"), None);
        assert_eq!(
            parse_people_record_id("azure_devops_pr_author:repo:bad"),
            None
        );
        assert_eq!(
            parse_people_record_id("training_snapshot:knowbe4"),
            Some(PeopleRecordRef::TrainingSnapshot("knowbe4"))
        );
        assert_eq!(parse_people_record_id("training_snapshot:"), None);
        assert_eq!(
            parse_people_record_id("people_joins_screening_import:42"),
            Some(PeopleRecordRef::PeopleJoinsScreeningImport(42))
        );
        assert_eq!(
            parse_people_record_id("people_joins_screening_import:0"),
            None
        );
        assert_eq!(
            parse_people_record_id("people_joins_screening_import:01"),
            None
        );
        assert_eq!(
            parse_people_record_id("people_joins_training_import:7"),
            Some(PeopleRecordRef::PeopleJoinsTrainingImport(7))
        );
        assert_eq!(
            parse_people_record_id("people_joins_training_import:0"),
            None
        );
        assert_eq!(
            parse_people_record_id("people_joins_training_import:bad"),
            None
        );
        assert_eq!(
            parse_people_record_id("account_asset:12"),
            Some(PeopleRecordRef::AccountAsset(12))
        );
        assert_eq!(
            parse_people_record_id("person:12"),
            Some(PeopleRecordRef::Person(12))
        );
        assert_eq!(parse_people_record_id("person:x"), None);
        assert_eq!(
            parse_people_record_id("okta_admin:u1"),
            Some(PeopleRecordRef::OktaAdmin("u1"))
        );
        assert_eq!(
            parse_people_record_id("custom_list_record:12"),
            Some(PeopleRecordRef::CustomListRecord(12))
        );
        assert_eq!(parse_people_record_id("custom_list_record:0"), None);
        assert_eq!(parse_people_record_id("account_asset:0"), None);
        assert_eq!(parse_people_record_id("account_asset:jane"), None);

        // Compact sha256 forms for keys exceeding MAX_RECORD_ID_LEN or starting with "sha256:".
        let long_email = format!(
            "{}@{}.{}.{}.ex01.com",
            "a".repeat(64),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(58)
        );
        assert_eq!(long_email.len(), 254);
        let compact_ado = format_azure_devops_identity_record_id(&long_email);
        let expected_hex = sha256_hex(long_email.as_bytes());
        assert_eq!(compact_ado.len(), 93);
        assert!(compact_ado.len() <= MAX_RECORD_ID_LEN);
        assert_eq!(
            parse_people_record_id(&compact_ado),
            Some(PeopleRecordRef::AzureDevOpsIdentity(TextKeyRef::Sha256(
                &expected_hex
            )))
        );
        assert_eq!(
            parse_people_record_id(&format!("azure_devops_identity:{long_email}")),
            None
        );

        let literal_sha_key = "sha256:not-a-hash";
        let compact_literal = format_azure_devops_identity_record_id(literal_sha_key);
        let literal_hex = sha256_hex(literal_sha_key.as_bytes());
        assert_eq!(
            parse_people_record_id(&compact_literal),
            Some(PeopleRecordRef::AzureDevOpsIdentity(TextKeyRef::Sha256(
                &literal_hex
            )))
        );
        assert_eq!(
            parse_people_record_id(&format!("azure_devops_identity:{literal_sha_key}")),
            None
        );
        assert_eq!(
            parse_people_record_id(&format!("azure_devops_identity:sha256:{}", "A".repeat(64))),
            None
        );

        let long_repo = "r".repeat(250);
        let compact_repo = format_azure_devops_pr_author_record_id(&long_repo, 42);
        let repo_hex = sha256_hex(long_repo.as_bytes());
        assert!(compact_repo.len() <= MAX_RECORD_ID_LEN);
        assert_eq!(
            parse_people_record_id(&compact_repo),
            Some(PeopleRecordRef::AzureDevOpsPrAuthor {
                repository_id: TextKeyRef::Sha256(&repo_hex),
                pull_request_id: 42,
            })
        );

        let long_bb = "u".repeat(250);
        let compact_bb = format_bitbucket_identity_record_id(&long_bb);
        let bb_hex = sha256_hex(long_bb.as_bytes());
        assert_eq!(compact_bb.len(), 90);
        assert_eq!(
            parse_people_record_id(&compact_bb),
            Some(PeopleRecordRef::BitbucketIdentity(TextKeyRef::Sha256(
                &bb_hex
            )))
        );

        let long_gl = "g".repeat(250);
        let compact_gl = format_gitlab_identity_record_id(10, &long_gl);
        let gl_hex = sha256_hex(long_gl.as_bytes());
        assert!(compact_gl.len() <= MAX_RECORD_ID_LEN);
        assert_eq!(
            parse_people_record_id(&compact_gl),
            Some(PeopleRecordRef::GitLabIdentity {
                project_id: 10,
                username_lower: TextKeyRef::Sha256(&gl_hex),
            })
        );
    }

    #[test]
    fn canonical_lock_key_follows_class_table_and_numeric_pk_order() {
        let mut keys = vec![
            CanonicalLockKey::ActivityLog(10),
            CanonicalLockKey::ActivityLog(2),
            CanonicalLockKey::Person(10),
            CanonicalLockKey::Person(2),
            CanonicalLockKey::EntraAdmin("e1".to_owned()),
            CanonicalLockKey::OktaAdmin("o1".to_owned()),
            CanonicalLockKey::AccountAsset(10),
            CanonicalLockKey::AccountAsset(2),
            CanonicalLockKey::VendorContact(10),
            CanonicalLockKey::VendorContact(2),
            CanonicalLockKey::PeopleJoinsTrainingImport(10),
            CanonicalLockKey::PeopleJoinsTrainingImport(2),
            CanonicalLockKey::PeopleJoinsScreeningImport(10),
            CanonicalLockKey::PeopleJoinsScreeningImport(2),
            CanonicalLockKey::TrainingSnapshot("z".to_owned()),
            CanonicalLockKey::TrainingSnapshot("knowbe4".to_owned()),
            CanonicalLockKey::GitLabRetrospectiveApproval(2, 1),
            CanonicalLockKey::GitLabMrAuthor(10, 1),
            CanonicalLockKey::GitLabMrAuthor(2, 5),
            CanonicalLockKey::GitLabIdentity(10, "a".to_owned()),
            CanonicalLockKey::GitLabIdentity(2, "z".to_owned()),
            CanonicalLockKey::BitbucketIdentity("b".to_owned()),
            CanonicalLockKey::BitbucketIdentity("a".to_owned()),
            CanonicalLockKey::AzureDevOpsPrAuthor("repo".to_owned(), 10),
            CanonicalLockKey::AzureDevOpsPrAuthor("repo".to_owned(), 2),
            CanonicalLockKey::AzureDevOpsIdentity("z".to_owned()),
            CanonicalLockKey::AzureDevOpsIdentity("a".to_owned()),
            CanonicalLockKey::HrRoster("rippling".to_owned()),
            CanonicalLockKey::GoogleAdmin("u1".to_owned()),
            CanonicalLockKey::MemberProfile("m1".to_owned()),
            CanonicalLockKey::DocumentVersion(10, 1),
            CanonicalLockKey::DocumentVersion(2, 10),
            CanonicalLockKey::DocumentVersion(2, 2),
            CanonicalLockKey::Check("chk-b".to_owned()),
            CanonicalLockKey::Check("chk-a".to_owned()),
        ];
        keys.sort();
        assert_eq!(
            keys,
            vec![
                CanonicalLockKey::Check("chk-a".to_owned()),
                CanonicalLockKey::Check("chk-b".to_owned()),
                CanonicalLockKey::DocumentVersion(2, 2),
                CanonicalLockKey::DocumentVersion(2, 10),
                CanonicalLockKey::DocumentVersion(10, 1),
                CanonicalLockKey::MemberProfile("m1".to_owned()),
                CanonicalLockKey::GoogleAdmin("u1".to_owned()),
                CanonicalLockKey::HrRoster("rippling".to_owned()),
                CanonicalLockKey::AzureDevOpsIdentity("a".to_owned()),
                CanonicalLockKey::AzureDevOpsIdentity("z".to_owned()),
                CanonicalLockKey::AzureDevOpsPrAuthor("repo".to_owned(), 2),
                CanonicalLockKey::AzureDevOpsPrAuthor("repo".to_owned(), 10),
                CanonicalLockKey::BitbucketIdentity("a".to_owned()),
                CanonicalLockKey::BitbucketIdentity("b".to_owned()),
                CanonicalLockKey::GitLabIdentity(2, "z".to_owned()),
                CanonicalLockKey::GitLabIdentity(10, "a".to_owned()),
                CanonicalLockKey::GitLabMrAuthor(2, 5),
                CanonicalLockKey::GitLabMrAuthor(10, 1),
                CanonicalLockKey::GitLabRetrospectiveApproval(2, 1),
                CanonicalLockKey::TrainingSnapshot("knowbe4".to_owned()),
                CanonicalLockKey::TrainingSnapshot("z".to_owned()),
                CanonicalLockKey::PeopleJoinsScreeningImport(2),
                CanonicalLockKey::PeopleJoinsScreeningImport(10),
                CanonicalLockKey::PeopleJoinsTrainingImport(2),
                CanonicalLockKey::PeopleJoinsTrainingImport(10),
                CanonicalLockKey::VendorContact(2),
                CanonicalLockKey::VendorContact(10),
                CanonicalLockKey::AccountAsset(2),
                CanonicalLockKey::AccountAsset(10),
                CanonicalLockKey::OktaAdmin("o1".to_owned()),
                CanonicalLockKey::EntraAdmin("e1".to_owned()),
                CanonicalLockKey::Person(2),
                CanonicalLockKey::Person(10),
                CanonicalLockKey::ActivityLog(2),
                CanonicalLockKey::ActivityLog(10),
            ]
        );
    }

    #[test]
    fn canonical_sha256_is_independent_of_object_key_order() {
        let a = json!({ "b": 1, "a": { "z": true, "y": "ok" } });
        let b = json!({ "a": { "y": "ok", "z": true }, "b": 1 });
        let da = canonical_sha256_prefixed(&a);
        let db = canonical_sha256_prefixed(&b);
        assert_eq!(da, db);
        assert!(da.starts_with("sha256:"));
        assert_eq!(da.len(), 7 + 64);
    }
}
