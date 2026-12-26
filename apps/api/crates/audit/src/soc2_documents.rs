//! The SOC 2 documents management writes: the system description, the management assertion and the
//! bridge letter.
//!
//! The first text comes from what the workspace has recorded ([`draft`]); whatever is not recorded,
//! and every conclusion that is management's to make, stays a marked gap. A save is a new revision,
//! an approval names one revision and is refused while a gap or a required detail is missing, while
//! the time the document speaks about is not over and while the records have changed since the text
//! was written, and the signed file is a stored evidence document version linked to the approved
//! revision, which retention then keeps. The app never judges the organisation or its controls: the
//! auditor's opinion stays with the auditor.

use std::collections::HashMap;

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
};
use chrono::{DateTime, Days, NaiveDate, Utc};
use open_compliance_controls::document_files::{self, Block, Document};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    capabilities::Capability,
    control_register::policies::pdf::{MissingCharacters, isolated},
    errors::{conflict, database_unavailable, forbidden, invalid, not_found},
    evidence_documents::{NamesDocuments, names_as_seen_by, require_nameable},
    limits::{PAGE_SIZE, TITLE_MAX},
    people::{PersonRef, person_sql},
    valid_id,
    validation::{optional_text, positive_id, text},
};

mod draft;
mod records;

/// Longest text of one section, in characters: room for every listed control of a large program.
const SECTION_MAX: usize = 40_000;
/// Most revisions the detail lists, newest first.
const HISTORY_MAX: i64 = 50;
const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = Soc2DocumentKind)]
pub enum DocumentKind {
    SystemDescription,
    ManagementAssertion,
    BridgeLetter,
}

impl DocumentKind {
    fn file_stem(self) -> &'static str {
        match self {
            Self::SystemDescription => "system-description",
            Self::ManagementAssertion => "management-assertion",
            Self::BridgeLetter => "bridge-letter",
        }
    }

    /// The assertion and the letter carry a signature; the description is part of the report.
    fn is_signed_by_name(self) -> bool {
        self != Self::SystemDescription
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "lowercase")]
#[sqlx(type_name = "text", rename_all = "lowercase")]
#[schema(as = Soc2ReportType)]
pub enum ReportType {
    Type1,
    Type2,
}

/// The facts a document names. Each is optional while the document is a draft.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = Soc2DocumentDetails)]
pub struct Details {
    #[schema(required = true)]
    company_name: Option<String>,
    /// The audit firm that issues or issued the report.
    #[schema(required = true)]
    auditor_firm: Option<String>,
    /// The date a type 1 report speaks about.
    #[schema(required = true)]
    as_of: Option<NaiveDate>,
    /// First day of the report's period, for a type 2 report.
    #[schema(required = true)]
    period_from: Option<NaiveDate>,
    /// Last day of the report's period, included.
    #[schema(required = true)]
    period_through: Option<NaiveDate>,
    /// Date of the issued report, on a bridge letter only.
    #[schema(required = true)]
    report_date: Option<NaiveDate>,
    /// Last day a bridge letter covers, not in the future.
    #[schema(required = true)]
    bridge_through: Option<NaiveDate>,
    /// Who signs for management, on an assertion or a letter.
    #[schema(required = true)]
    signatory_name: Option<String>,
    #[schema(required = true)]
    signatory_title: Option<String>,
}

/// A detail an approval needs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = Soc2MissingDetail)]
pub enum MissingDetail {
    CompanyName,
    AuditorFirm,
    AsOf,
    PeriodFrom,
    PeriodThrough,
    ReportDate,
    BridgeThrough,
    SignatoryName,
    SignatoryTitle,
}

impl Details {
    fn normalized(
        self,
        kind: DocumentKind,
        report_type: ReportType,
        today: NaiveDate,
    ) -> Result<Self, AppError> {
        let short = |value: Option<String>| optional_text(value.as_deref(), TITLE_MAX);
        let details = Self {
            company_name: short(self.company_name)?,
            auditor_firm: short(self.auditor_firm)?,
            signatory_name: short(self.signatory_name)?,
            signatory_title: short(self.signatory_title)?,
            ..self
        };
        let letter = kind == DocumentKind::BridgeLetter;
        let foreign = match report_type {
            ReportType::Type1 => details.period_from.is_some() || details.period_through.is_some(),
            ReportType::Type2 => details.as_of.is_some(),
        } || (!letter
            && (details.report_date.is_some() || details.bridge_through.is_some()))
            || (!kind.is_signed_by_name()
                && (details.signatory_name.is_some() || details.signatory_title.is_some()));
        let ordered = |first: Option<NaiveDate>, last: Option<NaiveDate>| match (first, last) {
            (Some(first), Some(last)) => first <= last,
            _ => true,
        };
        // Nobody can state today what will be true later. One day of room covers time zones.
        let latest = today + Days::new(1);
        if foreign
            || !ordered(details.period_from, details.period_through)
            || !ordered(
                details.period_through.and_then(|date| date.succ_opt()),
                details.bridge_through,
            )
            || !ordered(details.period_through, details.report_date)
            || details.bridge_through.is_some_and(|date| date > latest)
            || details.report_date.is_some_and(|date| date > latest)
        {
            return Err(invalid());
        }
        Ok(details)
    }

    /// The first day the document can be approved, while that is still ahead: nobody can state how
    /// a period went before it is over.
    fn approvable_from(&self, report_type: ReportType, today: NaiveDate) -> Option<NaiveDate> {
        let over = match report_type {
            ReportType::Type1 => self.as_of,
            ReportType::Type2 => self.period_through.and_then(|date| date.succ_opt()),
        };
        over.max(self.bridge_through).filter(|day| *day > today)
    }

    fn missing(&self, kind: DocumentKind, report_type: ReportType) -> Vec<MissingDetail> {
        let letter = kind == DocumentKind::BridgeLetter;
        let signed = kind.is_signed_by_name();
        let type1 = report_type == ReportType::Type1;
        [
            (
                true,
                self.company_name.is_none(),
                MissingDetail::CompanyName,
            ),
            (type1, self.as_of.is_none(), MissingDetail::AsOf),
            (
                !type1,
                self.period_from.is_none(),
                MissingDetail::PeriodFrom,
            ),
            (
                !type1,
                self.period_through.is_none(),
                MissingDetail::PeriodThrough,
            ),
            (
                letter,
                self.auditor_firm.is_none(),
                MissingDetail::AuditorFirm,
            ),
            (
                letter,
                self.report_date.is_none(),
                MissingDetail::ReportDate,
            ),
            (
                letter,
                self.bridge_through.is_none(),
                MissingDetail::BridgeThrough,
            ),
            (
                signed,
                self.signatory_name.is_none(),
                MissingDetail::SignatoryName,
            ),
            (
                signed,
                self.signatory_title.is_none(),
                MissingDetail::SignatoryTitle,
            ),
        ]
        .into_iter()
        .filter_map(|(needed, absent, detail)| (needed && absent).then_some(detail))
        .collect()
    }
}

/// A section as a revision stores it.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
struct StoredSection {
    key: String,
    body: String,
    /// The text the records gave when a person last compared the two. The section is untouched
    /// while it equals `body`.
    drafted: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Soc2DocumentState)]
pub enum DocumentState {
    Draft,
    Approved,
    Signed,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = Soc2DocumentApproval)]
pub struct Approval {
    approved_by: PersonRef,
    approved_at: DateTime<Utc>,
    /// True when the approver had edited the draft themselves.
    single_operator: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = Soc2DocumentAudit)]
pub struct AuditRef {
    id: String,
    title: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = Soc2DocumentSummary)]
pub struct Summary {
    id: String,
    kind: DocumentKind,
    report_type: ReportType,
    title: String,
    /// The audit the document was started from.
    #[schema(required = true)]
    engagement: Option<AuditRef>,
    details: Details,
    revision: i32,
    state: DocumentState,
    /// Marked gaps and missing details of the current revision.
    gap_count: usize,
    revised_by: PersonRef,
    revised_at: DateTime<Utc>,
    /// The approval of the current revision.
    #[schema(required = true)]
    approval: Option<Approval>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = Soc2DocumentSection)]
pub struct Section {
    key: String,
    /// The heading the document prints, in English like its text.
    heading: String,
    body: String,
    /// What the text still marks as missing.
    gaps: Vec<String>,
    /// True when the records now give other text than this section was last compared with. The
    /// document cannot be approved until someone compares them. Only on the current revision.
    records_changed: bool,
    /// What the records give now, when they changed. Only for members who manage the program: it
    /// names scope, which an approver does not read.
    #[schema(required = true)]
    recorded: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = Soc2DocumentSignedCopy)]
pub struct SignedCopy {
    id: String,
    revision: i32,
    document_id: String,
    document_version: i32,
    /// Absent when the member may not open the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    title: Option<String>,
    /// Absent when the member may not open the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    file_name: Option<String>,
    added_by: PersonRef,
    added_at: DateTime<Utc>,
}

impl NamesDocuments for SignedCopy {
    const APPROVAL_OPENS: bool = true;

    fn document_names(&mut self) -> Vec<&mut Option<String>> {
        vec![&mut self.title, &mut self.file_name]
    }
}

#[derive(Clone, Debug, Deserialize, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = Soc2DocumentRevision)]
pub struct Revision {
    revision: i32,
    #[sqlx(json)]
    revised_by: PersonRef,
    revised_at: DateTime<Utc>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    approval: Option<Approval>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = Soc2DocumentDetail)]
pub struct Detail {
    #[serde(flatten)]
    summary: Summary,
    /// The newest revision, which an edit or an approval must name.
    current_revision: i32,
    sections: Vec<Section>,
    missing_details: Vec<MissingDetail>,
    /// The first day the document can be approved, while its period or date is not over yet.
    #[schema(required = true)]
    approvable_from: Option<NaiveDate>,
    /// True when you edited the text since its last independent approval, so your approval is not independent.
    edited_by_you: bool,
    signed_copies: Vec<SignedCopy>,
    /// The newest 50 revisions, newest first.
    revisions: Vec<Revision>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = Soc2DocumentPage)]
pub struct DocumentPage {
    access: Member,
    documents: Vec<Summary>,
    total: i64,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[schema(as = Soc2DocumentResponse)]
pub struct DocumentResponse {
    access: Member,
    document: Detail,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListQuery {
    before: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadQuery {
    revision: Option<i32>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSoc2Document {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    kind: DocumentKind,
    report_type: ReportType,
    /// A SOC 2 audit of the same report type. Its scope and vendors narrow the draft.
    engagement_id: Option<String>,
    details: Details,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Soc2SectionInput {
    key: String,
    #[schema(min_length = 1, max_length = 40000)]
    body: String,
    /// The `recorded` text the writer compared this section with. It settles that difference only:
    /// when the records changed again since, the section still says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    compared: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviseSoc2Document {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    expected_revision: i32,
    #[schema(min_length = 1, max_length = 160)]
    title: String,
    /// A section nobody edited is written again from the records when a detail changes.
    details: Details,
    /// Only the sections this save changes; the others stay as they are.
    #[serde(default)]
    sections: Vec<Soc2SectionInput>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApproveSoc2Document {
    workspace_id: String,
    member_id: String,
    expected_revision: i32,
    /// Required when you edited the text since its last independent approval; rejected when the approver is independent.
    #[serde(default)]
    single_operator: bool,
}

#[derive(Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Soc2DocumentFormat {
    Docx,
    Pdf,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportSoc2Document {
    workspace_id: String,
    member_id: String,
    revision: i32,
    format: Soc2DocumentFormat,
    /// Take a PDF with a mark in the place of each character it cannot show. Without it such a file
    /// is refused with those characters named.
    #[serde(default)]
    allow_missing_characters: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddSoc2SignedCopy {
    workspace_id: String,
    member_id: String,
    /// The approved revision that was signed.
    revision: i32,
    document_id: String,
    document_version: i32,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WithdrawSoc2SignedCopy {
    workspace_id: String,
    member_id: String,
}

/// Why a document cannot be approved yet.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Soc2DocumentIncomplete {
    error: ErrorCode,
    gaps: Vec<String>,
    missing_details: Vec<MissingDetail>,
}

#[derive(FromRow)]
struct Row {
    id: i64,
    kind: DocumentKind,
    report_type: ReportType,
    engagement_id: Option<String>,
    engagement_title: Option<String>,
    title: String,
    details: DbJson<Details>,
    sections: DbJson<Vec<StoredSection>>,
    revision: i32,
    current_revision: i32,
    revised_by: DbJson<PersonRef>,
    revised_at: DateTime<Utc>,
    approval: Option<DbJson<Approval>>,
    has_signed_copy: bool,
}

impl Row {
    fn gaps(&self) -> Vec<String> {
        self.sections
            .0
            .iter()
            .flat_map(|section| draft::gaps(&section.body))
            .collect()
    }

    fn missing(&self) -> Vec<MissingDetail> {
        self.details.0.missing(self.kind, self.report_type)
    }

    /// What is left to fill: each missing detail once, however often the text names it, and every
    /// other gap.
    fn gap_count(&self) -> usize {
        let missing = self.missing();
        let others = self
            .gaps()
            .iter()
            .filter(|gap| !draft::is_detail_gap(gap, &missing))
            .count();
        missing.len() + others
    }

    fn summary(&self) -> Summary {
        Summary {
            id: self.id.to_string(),
            kind: self.kind,
            report_type: self.report_type,
            title: self.title.clone(),
            engagement: self
                .engagement_id
                .clone()
                .zip(self.engagement_title.clone())
                .map(|(id, title)| AuditRef { id, title }),
            details: self.details.0.clone(),
            revision: self.revision,
            state: match (&self.approval, self.has_signed_copy) {
                (None, _) => DocumentState::Draft,
                (Some(_), false) => DocumentState::Approved,
                (Some(_), true) => DocumentState::Signed,
            },
            gap_count: self.gap_count(),
            revised_by: self.revised_by.0.clone(),
            revised_at: self.revised_at,
            approval: self.approval.as_ref().map(|approval| approval.0.clone()),
        }
    }
}

const APPROVAL_SQL: &str = concat!(
    "(SELECT jsonb_build_object('approvedBy', ",
    person_sql!("approval.workspace_id", "approval.approved_by_member_id"),
    ", 'approvedAt', approval.approved_at, 'singleOperator', approval.single_operator)
      FROM soc2_document_approvals approval
      WHERE (approval.workspace_id, approval.document_id, approval.revision)
          = (written.workspace_id, written.document_id, written.revision)) AS approval"
);

/// Documents of workspace `$1`, each at the revision `picked` selects.
fn select(picked: &str, filter: &str) -> String {
    format!(
        "SELECT document.id, document.kind, document.report_type, document.engagement_id,
                engagement.title AS engagement_title, written.title, written.details,
                written.sections, written.revision, latest.revision AS current_revision,
                {} AS revised_by, written.revised_at, {APPROVAL_SQL},
                EXISTS (SELECT 1 FROM soc2_document_signed_copies signed
                        WHERE (signed.workspace_id, signed.document_id, signed.revision)
                            = (written.workspace_id, written.document_id, written.revision)
                          AND signed.withdrawn_at IS NULL)
                    AS has_signed_copy
         FROM soc2_documents document
         CROSS JOIN LATERAL (
             SELECT max(revision) AS revision FROM soc2_document_revisions every
             WHERE (every.workspace_id, every.document_id) = (document.workspace_id, document.id)
         ) latest
         JOIN soc2_document_revisions written
           ON (written.workspace_id, written.document_id) = (document.workspace_id, document.id)
          AND written.revision = {picked}
         LEFT JOIN audit_engagements engagement
           ON (engagement.workspace_id, engagement.id) = (document.workspace_id, document.engagement_id)
         WHERE document.workspace_id = $1 AND {filter}",
        crate::people::person_json("written.workspace_id", "written.revised_by_member_id"),
    )
}

async fn row(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
    revision: Option<i32>,
) -> Result<Row, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(select(
        "COALESCE($3, latest.revision)",
        "document.id = $2",
    )))
    .bind(workspace)
    .bind(id)
    .bind(revision)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)
}

/// Holds the document until the transaction ends, so a save, an approval and a signed copy of the
/// same document take turns.
async fn lock(connection: &mut PgConnection, workspace: &str, id: i64) -> Result<(), AppError> {
    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM soc2_documents WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?
    .map(|_| ())
    .ok_or_else(not_found)
}

impl Row {
    /// What the records give for each section now, where that differs from what the section was
    /// last compared with. The caller reads the current revision.
    async fn changes(
        &self,
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<HashMap<String, String>, AppError> {
        let details = &self.details.0;
        let window = records::window(self.kind, self.report_type, details);
        let records = records::read(
            connection,
            workspace,
            self.engagement_id.as_deref(),
            details,
            window,
        )
        .await?;
        Ok(self
            .sections
            .0
            .iter()
            .filter_map(|section| {
                let now = draft::body(
                    self.kind,
                    self.report_type,
                    &section.key,
                    details,
                    &records,
                    window,
                );
                (now != section.drafted && now != section.body).then(|| (section.key.clone(), now))
            })
            .collect())
    }
}

/// Whether `member` saved any revision of the text that ended in `revision`: everything since the
/// independent approval before it. Whoever wrote part of a text does not approve it independently,
/// and an approval by its own author does not change that.
async fn edited_draft(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM soc2_document_revisions written
             WHERE written.workspace_id = $1 AND written.document_id = $2
               AND written.revised_by_member_id = $4 AND written.revision <= $3
               AND written.revision > COALESCE((
                   SELECT max(approval.revision) FROM soc2_document_approvals approval
                   WHERE approval.workspace_id = $1 AND approval.document_id = $2
                     AND approval.revision < $3 AND NOT approval.single_operator), 0))",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(revision)
    .bind(&member.member_id)
    .fetch_one(connection)
    .await
    .map_err(database_unavailable)
}

async fn detail(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: Option<i32>,
) -> Result<Detail, AppError> {
    let workspace = &member.workspace_id;
    let row = row(connection, workspace, id, revision).await?;
    let is_current = row.revision == row.current_revision;
    let mut changes = if is_current {
        row.changes(connection, workspace).await?
    } else {
        HashMap::new()
    };
    let reads_records = member.reach(Capability::ProgramManagement).is_some();
    let headings = draft::sections(row.kind, row.report_type);
    let sections = row
        .sections
        .0
        .iter()
        .map(|section| Section {
            key: section.key.clone(),
            heading: headings
                .iter()
                .find(|(key, _)| *key == section.key)
                .map_or_else(|| section.key.clone(), |(_, heading)| (*heading).to_owned()),
            body: section.body.clone(),
            gaps: draft::gaps(&section.body),
            records_changed: changes.contains_key(&section.key),
            recorded: changes.remove(&section.key).filter(|_| reads_records),
        })
        .collect();
    let mut signed_copies: Vec<SignedCopy> = sqlx::query_scalar::<_, DbJson<SignedCopy>>(concat!(
        "SELECT jsonb_build_object(
                    'id', signed.id::text, 'revision', signed.revision, 'documentId', signed.evidence_document_id::text,
                    'documentVersion', signed.evidence_document_version, 'title', evidence.title,
                    'fileName', version.file_name, 'addedAt', signed.added_at, 'addedBy', ",
        person_sql!("signed.workspace_id", "signed.added_by_member_id"),
        ") FROM soc2_document_signed_copies signed
         JOIN evidence_documents evidence
           ON (evidence.workspace_id, evidence.id) = (signed.workspace_id, signed.evidence_document_id)
         JOIN evidence_document_versions version
           ON (version.workspace_id, version.document_id, version.version)
            = (signed.workspace_id, signed.evidence_document_id, signed.evidence_document_version)
         WHERE signed.workspace_id = $1 AND signed.document_id = $2 AND signed.withdrawn_at IS NULL
         ORDER BY signed.revision DESC, signed.added_at DESC"
    ))
    .bind(workspace)
    .bind(id)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?
    .into_iter()
    .map(|DbJson(copy)| copy)
    .collect();
    names_as_seen_by(member, &mut signed_copies);
    let revisions = sqlx::query_as::<_, Revision>(sqlx::AssertSqlSafe(format!(
        "SELECT written.revision, {} AS revised_by, written.revised_at, {APPROVAL_SQL}
         FROM soc2_document_revisions written
         WHERE written.workspace_id = $1 AND written.document_id = $2
         ORDER BY written.revision DESC LIMIT $3",
        crate::people::person_json("written.workspace_id", "written.revised_by_member_id"),
    )))
    .bind(workspace)
    .bind(id)
    .bind(HISTORY_MAX)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    let approvable_from = row
        .details
        .0
        .approvable_from(row.report_type, today(connection).await?)
        .filter(|_| row.approval.is_none());
    Ok(Detail {
        summary: row.summary(),
        current_revision: row.current_revision,
        sections,
        missing_details: row.missing(),
        approvable_from,
        edited_by_you: edited_draft(connection, member, id, row.revision).await?,
        signed_copies,
        revisions,
    })
}

fn bind(member: &Member, workspace_id: &str, member_id: &str) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

async fn record_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(id.to_string())
    .execute(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

async fn today(connection: &mut PgConnection) -> Result<NaiveDate, AppError> {
    sqlx::query_scalar("SELECT program_scope_today()")
        .fetch_one(connection)
        .await
        .map_err(database_unavailable)
}

/// The document a request ID already saved, when the request is the same one sent again.
async fn replayed(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
    digest: &[u8],
) -> Result<Option<i64>, AppError> {
    let saved: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT document_id, request_digest FROM soc2_document_revisions
         WHERE workspace_id = $1 AND revised_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?;
    match saved {
        Some((id, original)) if original == digest => Ok(Some(id)),
        Some(_) => Err(conflict(ErrorCode::RequestIdReused)),
        None => Ok(None),
    }
}

struct NewRevision<'a> {
    id: i64,
    revision: i32,
    title: &'a str,
    details: &'a Details,
    sections: &'a [StoredSection],
    request_id: &'a str,
    digest: &'a [u8],
}

async fn insert_revision(
    connection: &mut PgConnection,
    member: &Member,
    new: NewRevision<'_>,
) -> Result<(), AppError> {
    let inserted = sqlx::query(
        "INSERT INTO soc2_document_revisions (workspace_id, document_id, revision, title, details,
             sections, revised_by_member_id, request_id, request_digest)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(new.id)
    .bind(new.revision)
    .bind(new.title)
    .bind(DbJson(new.details))
    .bind(DbJson(new.sections))
    .bind(&member.member_id)
    .bind(new.request_id)
    .bind(new.digest)
    .execute(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    if inserted.rows_affected() == 0 {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    record_event(connection, member, "soc2_document_saved", new.id).await
}

#[utoipa::path(
    get, path = "/api/soc2-documents", operation_id = "listSoc2Documents",
    params(("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 SOC 2 documents, newest first, each at its current revision", body = DocumentPage),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 500, description = "Documents could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<DocumentPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let total = sqlx::query_scalar("SELECT count(*) FROM soc2_documents WHERE workspace_id = $1")
        .bind(&member.workspace_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(database_unavailable)?;
    let mut rows = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
        "{} ORDER BY document.id DESC LIMIT $3",
        select(
            "latest.revision",
            "($2::bigint IS NULL OR document.id < $2)"
        )
    )))
    .bind(&member.workspace_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    let next_before = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.id.to_string())
    } else {
        None
    };
    Ok(Json(DocumentPage {
        access: member,
        documents: rows.iter().map(Row::summary).collect(),
        total,
        next_before,
    }))
}

#[utoipa::path(
    get, path = "/api/soc2-documents/{id}", operation_id = "getSoc2Document",
    params(
        ("id" = String, Path, description = "Document ID"),
        ("revision" = Option<i32>, Query, description = "A revision to read; the current one when left out")
    ),
    responses(
        (status = 200, description = "The document at the revision asked for, with its gaps, approvals, signed copies and revisions", body = DocumentResponse),
        (status = 400, description = "Invalid document ID or revision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Document or revision not found in this workspace", body = ApiError),
        (status = 500, description = "Document could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ReadQuery>, QueryRejection>,
) -> Result<Json<DocumentResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    if query.revision.is_some_and(|revision| revision < 1) {
        return Err(invalid());
    }
    let document = detail(&mut tx, &member, id, query.revision).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(DocumentResponse {
        access: member,
        document,
    }))
}

#[utoipa::path(
    post, path = "/api/soc2-documents", operation_id = "createSoc2Document",
    request_body = CreateSoc2Document,
    responses(
        (status = 200, description = "Request replayed", body = DocumentResponse),
        (status = 201, description = "Draft written from the records, with a marked gap for whatever is not recorded", body = DocumentResponse),
        (status = 400, description = "Invalid details, or an audit of another report type", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Audit not found in this workspace", body = ApiError),
        (status = 409, description = "The request ID was used for another request", body = ApiError),
        (status = 500, description = "Document could not be saved", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateSoc2Document>, JsonRejection>,
) -> Result<(StatusCode, Json<DocumentResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id)
        || input
            .engagement_id
            .as_deref()
            .is_some_and(|engagement| !valid_id(engagement))
        || (input.kind == DocumentKind::BridgeLetter && input.report_type != ReportType::Type2)
    {
        return Err(invalid());
    }
    let digest = Sha256::digest(serde_json::to_vec(&input).map_err(|_| invalid())?).to_vec();
    if let Some(id) = replayed(&mut tx, &member, &input.request_id, &digest).await? {
        let document = detail(&mut tx, &member, id, None).await?;
        tx.commit().await.map_err(database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(DocumentResponse {
                access: member,
                document,
            }),
        ));
    }
    if let Some(engagement) = &input.engagement_id {
        let assurance: String = sqlx::query_scalar(
            "SELECT assurance_type FROM audit_engagements WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(engagement)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_unavailable)?
        .ok_or_else(not_found)?;
        let expected = match input.report_type {
            ReportType::Type1 => "soc2_type1",
            ReportType::Type2 => "soc2_type2",
        };
        if assurance != expected {
            return Err(invalid());
        }
    }
    let details = input
        .details
        .normalized(input.kind, input.report_type, today(&mut tx).await?)?;
    let window = records::window(input.kind, input.report_type, &details);
    let records = records::read(
        &mut tx,
        &member.workspace_id,
        input.engagement_id.as_deref(),
        &details,
        window,
    )
    .await?;
    let sections: Vec<StoredSection> = draft::sections(input.kind, input.report_type)
        .into_iter()
        .map(|(key, _)| {
            let body = draft::body(
                input.kind,
                input.report_type,
                key,
                &details,
                &records,
                window,
            );
            StoredSection {
                key: key.to_owned(),
                drafted: body.clone(),
                body,
            }
        })
        .collect();
    let id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO soc2_documents (workspace_id, kind, report_type, engagement_id,
             created_by_member_id, request_id)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(input.kind)
    .bind(input.report_type)
    .bind(&input.engagement_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    // Only the same request sent twice at once can lose here; the second send replays.
    let id = id.ok_or_else(|| conflict(ErrorCode::RevisionChanged))?;
    insert_revision(
        &mut tx,
        &member,
        NewRevision {
            id,
            revision: 1,
            title: &draft::title(input.kind, &details),
            details: &details,
            sections: &sections,
            request_id: &input.request_id,
            digest: &digest,
        },
    )
    .await?;
    let document = detail(&mut tx, &member, id, None).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(DocumentResponse {
            access: member,
            document,
        }),
    ))
}

#[utoipa::path(
    put, path = "/api/soc2-documents/{id}", operation_id = "reviseSoc2Document",
    params(("id" = String, Path, description = "Document ID")),
    request_body = ReviseSoc2Document,
    responses(
        (status = 200, description = "Saved as a new revision, which is a draft until it is approved", body = DocumentResponse),
        (status = 400, description = "Invalid details or section", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Document not found in this workspace", body = ApiError),
        (status = 409, description = "Someone saved in between (revision_changed), or the request ID was reused", body = ApiError),
        (status = 500, description = "Document could not be saved", body = ApiError)
    )
)]
pub async fn revise(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReviseSoc2Document>, JsonRejection>,
) -> Result<Json<DocumentResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let digest = Sha256::digest(serde_json::to_vec(&(id, &input)).map_err(|_| invalid())?).to_vec();
    lock(&mut tx, &member.workspace_id, id).await?;
    if replayed(&mut tx, &member, &input.request_id, &digest)
        .await?
        .is_none()
    {
        let current = row(&mut tx, &member.workspace_id, id, None).await?;
        if current.revision != input.expected_revision {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        let (kind, report_type) = (current.kind, current.report_type);
        let title = text(&input.title, TITLE_MAX)?;
        let details = input
            .details
            .normalized(kind, report_type, today(&mut tx).await?)?;
        let details_changed = details != current.details.0;
        let window = records::window(kind, report_type, &details);
        let records = records::read(
            &mut tx,
            &member.workspace_id,
            current.engagement_id.as_deref(),
            &details,
            window,
        )
        .await?;
        let mut sections = current.sections.0;
        for section in &mut sections {
            let untouched = section.body == section.drafted;
            if details_changed && untouched {
                let now = draft::body(kind, report_type, &section.key, &details, &records, window);
                section.body.clone_from(&now);
                section.drafted = now;
            }
        }
        for (index, change) in input.sections.iter().enumerate() {
            if input.sections[..index]
                .iter()
                .any(|earlier| earlier.key == change.key)
            {
                return Err(invalid());
            }
            let section = sections
                .iter_mut()
                .find(|section| section.key == change.key)
                .ok_or_else(invalid)?;
            section.body = text(&change.body, SECTION_MAX)?;
            if let Some(compared) = &change.compared {
                let now = draft::body(kind, report_type, &section.key, &details, &records, window);
                if *compared == now {
                    section.drafted = now;
                }
            }
        }
        insert_revision(
            &mut tx,
            &member,
            NewRevision {
                id,
                revision: current.revision + 1,
                title: &title,
                details: &details,
                sections: &sections,
                request_id: &input.request_id,
                digest: &digest,
            },
        )
        .await?;
    }
    let document = detail(&mut tx, &member, id, None).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(DocumentResponse {
        access: member,
        document,
    }))
}

#[utoipa::path(
    post, path = "/api/soc2-documents/{id}/approval", operation_id = "approveSoc2Document",
    params(("id" = String, Path, description = "Document ID")),
    request_body = ApproveSoc2Document,
    responses(
        (status = 200, description = "The current revision is approved", body = DocumentResponse),
        (status = 400, description = "Invalid approval, or a singleOperator mark from an independent approver", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied, or someone who edited the draft without singleOperator (independent_approver_required)", body = ApiError),
        (status = 404, description = "Document not found in this workspace", body = ApiError),
        (status = 409, description = "Someone saved in between (revision_changed), the records changed since the text was written (soc2_document_records_changed), or the period or date is not over yet (soc2_document_period_open)", body = ApiError),
        (status = 422, description = "The document still has gaps or missing details; nothing was approved", body = Soc2DocumentIncomplete),
        (status = 500, description = "Approval could not be saved", body = ApiError)
    )
)]
pub async fn approve(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ApproveSoc2Document>, JsonRejection>,
) -> Result<Json<DocumentResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind(&member, &input.workspace_id, &input.member_id)?;
    lock(&mut tx, &member.workspace_id, id).await?;
    let current = row(&mut tx, &member.workspace_id, id, None).await?;
    if current.revision != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    // An approval sent twice stays the first one.
    if current.approval.is_none() {
        let (gaps, missing_details) = (current.gaps(), current.missing());
        if !gaps.is_empty() || !missing_details.is_empty() {
            return Err(AppError::with_payload(
                StatusCode::UNPROCESSABLE_ENTITY,
                ErrorCode::Soc2DocumentIncomplete,
                Soc2DocumentIncomplete {
                    error: ErrorCode::Soc2DocumentIncomplete,
                    gaps,
                    missing_details,
                },
            ));
        }
        if current
            .details
            .0
            .approvable_from(current.report_type, today(&mut tx).await?)
            .is_some()
        {
            return Err(conflict(ErrorCode::Soc2DocumentPeriodOpen));
        }
        if !current
            .changes(&mut tx, &member.workspace_id)
            .await?
            .is_empty()
        {
            return Err(conflict(ErrorCode::Soc2DocumentRecordsChanged));
        }
        let own = edited_draft(&mut tx, &member, id, current.revision).await?;
        if own && !input.single_operator {
            return Err(forbidden(ErrorCode::IndependentApproverRequired));
        }
        if !own && input.single_operator {
            return Err(invalid());
        }
        sqlx::query(
            "INSERT INTO soc2_document_approvals (workspace_id, document_id, revision,
                 approved_by_member_id, single_operator)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(current.revision)
        .bind(&member.member_id)
        .bind(own)
        .execute(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        record_event(&mut tx, &member, "soc2_document_approved", id).await?;
    }
    let document = detail(&mut tx, &member, id, None).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(DocumentResponse {
        access: member,
        document,
    }))
}

#[utoipa::path(
    post, path = "/api/soc2-documents/{id}/signed-copies", operation_id = "addSoc2DocumentSignedCopy",
    params(("id" = String, Path, description = "Document ID")),
    request_body = AddSoc2SignedCopy,
    responses(
        (status = 200, description = "The stored evidence document is linked as the signed copy of the approved revision", body = DocumentResponse),
        (status = 400, description = "Invalid link", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Document, or stored evidence document version, not found in this workspace", body = ApiError),
        (status = 409, description = "The revision is not approved (soc2_document_not_approved)", body = ApiError),
        (status = 500, description = "Link could not be saved", body = ApiError)
    )
)]
pub async fn add_signed_copy(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AddSoc2SignedCopy>, JsonRejection>,
) -> Result<Json<DocumentResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind(&member, &input.workspace_id, &input.member_id)?;
    let evidence = positive_id(&input.document_id)?;
    lock(&mut tx, &member.workspace_id, id).await?;
    if row(&mut tx, &member.workspace_id, id, Some(input.revision))
        .await?
        .approval
        .is_none()
    {
        return Err(conflict(ErrorCode::Soc2DocumentNotApproved));
    }
    require_nameable(&mut tx, &member, evidence).await?;
    let stored: Option<i32> = sqlx::query_scalar(
        "SELECT version FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = $3 AND tombstoned_at IS NULL
         FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(evidence)
    .bind(input.document_version)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let version = stored.ok_or_else(not_found)?;
    let added = sqlx::query(
        "INSERT INTO soc2_document_signed_copies (workspace_id, document_id, revision,
             evidence_document_id, evidence_document_version, added_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(input.revision)
    .bind(evidence)
    .bind(version)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if added.rows_affected() > 0 {
        record_event(&mut tx, &member, "soc2_document_signed_copy_added", id).await?;
    }
    let document = detail(&mut tx, &member, id, None).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(DocumentResponse {
        access: member,
        document,
    }))
}

#[utoipa::path(
    post, path = "/api/soc2-documents/{id}/signed-copies/{copy_id}/withdraw", operation_id = "withdrawSoc2DocumentSignedCopy",
    params(
        ("id" = String, Path, description = "Document ID"),
        ("copy_id" = String, Path, description = "Signed copy ID")
    ),
    request_body = WithdrawSoc2SignedCopy,
    responses(
        (status = 200, description = "The file no longer counts as a signed copy; it stays in Evidence documents", body = DocumentResponse),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Document or signed copy not found in this workspace", body = ApiError),
        (status = 500, description = "Withdrawal could not be saved", body = ApiError)
    )
)]
pub async fn withdraw_signed_copy(
    State(state): State<AppState>,
    Path((id, copy)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<WithdrawSoc2SignedCopy>, JsonRejection>,
) -> Result<Json<DocumentResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let (id, copy) = (positive_id(&id)?, positive_id(&copy)?);
    let Json(input) = payload.map_err(|_| invalid())?;
    bind(&member, &input.workspace_id, &input.member_id)?;
    lock(&mut tx, &member.workspace_id, id).await?;
    let withdrawn: bool = sqlx::query_scalar(
        "SELECT withdrawn_at IS NOT NULL FROM soc2_document_signed_copies
         WHERE workspace_id = $1 AND document_id = $2 AND id = $3",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(copy)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;
    // A withdrawal sent twice stays the first one.
    if !withdrawn {
        sqlx::query(
            "UPDATE soc2_document_signed_copies
             SET withdrawn_at = statement_timestamp(), withdrawn_by_member_id = $3
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(copy)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        record_event(&mut tx, &member, "soc2_document_signed_copy_withdrawn", id).await?;
    }
    let document = detail(&mut tx, &member, id, None).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(DocumentResponse {
        access: member,
        document,
    }))
}

/// The document as a file: its sections, a place to sign when a person signs it, and on a draft a
/// line that says it is one. An approved revision names its approval at the top and beside the
/// signature, so a signed scan can be told from any other revision.
fn printed(row: &Row) -> Document {
    let details = &row.details.0;
    let approval = row.approval.as_ref().map(|approval| {
        format!(
            "Revision {}, approved by {} on {}{}",
            row.revision,
            match approval.0.approved_by.display_name.trim() {
                "" => "Name not set".to_owned(),
                name => isolated(name),
            },
            draft::day(approval.0.approved_at.date_naive()),
            if approval.0.single_operator {
                ". No independent approver: the approver wrote part of this text"
            } else {
                ""
            }
        )
    });
    let mut blocks = vec![Block::Note(match &approval {
        Some(approval) => format!("{approval}."),
        None => format!(
            "Draft, revision {}. Management has not approved this document.",
            row.revision
        ),
    })];
    let headings = draft::sections(row.kind, row.report_type);
    for section in &row.sections.0 {
        if let Some((_, heading)) = headings.iter().find(|(key, _)| *key == section.key) {
            blocks.push(Block::Heading((*heading).to_owned()));
        }
        blocks.push(Block::Markdown(section.body.clone()));
    }
    if row.kind.is_signed_by_name() {
        // Empty lines are left to be filled by hand.
        const BLANK: &str = "______________________________";
        blocks.push(Block::Heading("Signed for management".to_owned()));
        for (label, value) in [
            ("Name", details.signatory_name.as_deref()),
            ("Title", details.signatory_title.as_deref()),
            ("Company", details.company_name.as_deref()),
            ("Signature", None),
            ("Date", None),
        ] {
            blocks.push(Block::Field {
                label: label.to_owned(),
                value: value.unwrap_or(BLANK).to_owned(),
            });
        }
        if let Some(approval) = approval {
            blocks.push(Block::Field {
                label: "Document signed".to_owned(),
                value: approval,
            });
        }
    }
    Document {
        title: row.title.clone(),
        blocks,
        footer: None,
        language: document_files::words::ENGLISH,
    }
}

#[utoipa::path(
    post, path = "/api/soc2-documents/{id}/exports", operation_id = "exportSoc2Document",
    params(("id" = String, Path, description = "Document ID")),
    request_body = ExportSoc2Document,
    responses(
        (status = 200, description = "The revision as an editable Word document or a PDF; its first line names the approval, or says that it is a draft",
         content(
             (Vec<u8> = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
             (Vec<u8> = "application/pdf")
         ),
         headers(("Content-Disposition" = String, description = "Attachment filename naming the document, its revision and whether it is a draft"))),
        (status = 400, description = "Invalid export", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Access denied", body = ApiError),
        (status = 404, description = "Document or revision not found in this workspace", body = ApiError),
        (status = 422, description = "The PDF cannot show some characters of the text", body = MissingCharacters),
        (status = 500, description = "Export unavailable", body = ApiError),
        (status = 503, description = "Other documents are being written (`server_busy`); try again shortly", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ExportSoc2Document>, JsonRejection>,
) -> Result<Response, AppError> {
    let turn = open_compliance_core::file_turns::document(&state, &headers).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind(&member, &input.workspace_id, &input.member_id)?;
    let row = row(&mut tx, &member.workspace_id, id, Some(input.revision)).await?;
    let logo = open_compliance_core::workspace_logo::load(&mut tx, &member.workspace_id)
        .await
        .map_err(database_unavailable)?;
    // The file is written with no transaction open: the sign-in policy row is held again only to
    // record the export once the file exists.
    tx.commit().await.map_err(database_unavailable)?;
    let document = printed(&row);
    let format = input.format;
    let allow_missing_characters = input.allow_missing_characters;
    let bytes = tokio::task::spawn_blocking(move || {
        let _turn = turn;
        let logo = logo.and_then(open_compliance_core::workspace_logo::StoredLogo::decode);
        match format {
            Soc2DocumentFormat::Docx => {
                document_files::docx::render(&document, logo.as_ref()).map(Ok)
            }
            Soc2DocumentFormat::Pdf => document_files::pdf::render(&document, logo.as_ref())
                .map(|file| file.accepted(allow_missing_characters)),
        }
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?
    .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))??;
    let (content_type, extension) = match format {
        Soc2DocumentFormat::Docx => (DOCX, "docx"),
        Soc2DocumentFormat::Pdf => ("application/pdf", "pdf"),
    };
    let file_name = format!(
        "soc2-{}-r{}{}.{extension}",
        row.kind.file_stem(),
        row.revision,
        if row.approval.is_none() { "-draft" } else { "" }
    );
    let mut tx = open_compliance_core::connection_wait::begin(&state.pool)
        .await
        .map_err(database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    record_event(&mut tx, &member, "soc2_document_exported", id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(open_compliance_core::attachment::response(
        content_type,
        &file_name,
        bytes,
    ))
}
