//! Requests the audit team makes of the organization during an engagement.
//!
//! A member of the audit team asks for something (an operator may record a request the auditor
//! sent another way, or import a whole list). The organization's side is internal: an owner, an
//! internal due date and an internal thread the audit team never reads. An operator prepares an
//! answer; another operator sends it, or the preparer sends it themselves when they say they are
//! the only operator. The audit team sees an answer and its attachment only once it is sent, and
//! accepts it or returns it with a reason. Messages and answers are kept; see migration
//! `0267_audit_requests.sql`.

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    AuditEngagement, AuditTarget,
    document_versions::{self, DownloadVariantQuery, DownloadableDocument},
    engagement_in_scope, event, team,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    checks::reviewer_guard::deny_audit_record_access,
    config::DueSoonWindow,
    errors::{self, conflict, forbidden, invalid, not_found},
    evidence_documents::require_nameable,
    limits,
    people::{self, NamesPeople, PersonRef, person_sql},
    route_guard::MANAGE_PROGRAM,
    validation::{multiline_text, positive_id, single_line_text},
};

pub(super) mod notices;

use notices::About;

/// Requests one engagement may hold.
pub(super) const MAX_REQUESTS: i64 = 2_000;
/// Requests one import may carry.
const MAX_IMPORT: usize = 200;
const TITLE_MAX: usize = 200;
const KEY_MAX: usize = 100;
const REFERENCE_MAX: usize = 512;

/// Where a request stands. The audit team reads `in_review` as `open`: it never learns that an
/// answer is being prepared.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditRequestState {
    /// Waiting for the organization.
    Open,
    /// An answer is prepared and waits to be sent (organization only).
    InReview,
    /// An answer was sent and waits for the audit team.
    Submitted,
    /// The audit team returned the last answer.
    Returned,
    /// The audit team accepted an answer.
    Accepted,
    /// The audit team withdrew the request.
    Withdrawn,
}

impl AuditRequestState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InReview => "in_review",
            Self::Submitted => "submitted",
            Self::Returned => "returned",
            Self::Accepted => "accepted",
            Self::Withdrawn => "withdrawn",
        }
    }

    const fn closed(self) -> bool {
        matches!(self, Self::Accepted | Self::Withdrawn)
    }
}

impl TryFrom<String> for AuditRequestState {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "open" => Ok(Self::Open),
            "in_review" => Ok(Self::InReview),
            "submitted" => Ok(Self::Submitted),
            "returned" => Ok(Self::Returned),
            "accepted" => Ok(Self::Accepted),
            "withdrawn" => Ok(Self::Withdrawn),
            _ => Err(value),
        }
    }
}

/// Who can read a message of a request.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditRequestThread {
    /// The organization only.
    Internal,
    /// The organization and the audit team.
    Shared,
}

impl TryFrom<String> for AuditRequestThread {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "internal" => Ok(Self::Internal),
            "shared" => Ok(Self::Shared),
            _ => Err(value),
        }
    }
}

/// A due date against the server's UTC date, while the request waits on the organization.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditRequestDueState {
    /// No date, or the request does not wait on the organization.
    None,
    /// Due within seven days.
    DueSoon,
    DueToday,
    Overdue,
}

impl TryFrom<String> for AuditRequestDueState {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "none" => Ok(Self::None),
            "due_soon" => Ok(Self::DueSoon),
            "due_today" => Ok(Self::DueToday),
            "overdue" => Ok(Self::Overdue),
            _ => Err(value),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditAnswerDecision {
    Accepted,
    Returned,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditRequest {
    id: String,
    /// Position within the engagement, shown as R-<number>.
    number: i32,
    title: String,
    detail: String,
    #[schema(required = true)]
    control_id: Option<String>,
    #[schema(required = true)]
    control_title: Option<String>,
    /// The population sample the request is about, if any.
    #[schema(required = true)]
    population_id: Option<String>,
    #[schema(required = true)]
    sample_ordinal: Option<i32>,
    #[schema(required = true)]
    sample_label: Option<String>,
    /// When the audit team needs it.
    #[schema(required = true)]
    auditor_due_on: Option<NaiveDate>,
    /// `auditorDueOn` against the server's UTC date while the request waits on the organization.
    #[sqlx(try_from = "String")]
    due_state: AuditRequestDueState,
    /// Who prepares the answer (organization only).
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    owner: Option<PersonRef>,
    /// The organization's own due date (organization only).
    #[schema(required = true)]
    internal_due_on: Option<NaiveDate>,
    /// `internalDueOn` against the server's UTC date (organization only; `none` for the audit team).
    #[sqlx(try_from = "String")]
    internal_due_state: AuditRequestDueState,
    #[sqlx(try_from = "String")]
    state: AuditRequestState,
    /// The key of the row in an imported list (organization only).
    #[schema(required = true)]
    import_key: Option<String>,
    #[sqlx(json)]
    requested_by: PersonRef,
    requested_by_role: Role,
    requested_at: DateTime<Utc>,
    state_changed_at: DateTime<Utc>,
    /// Messages this member can read.
    message_count: i64,
    /// Answers sent to the audit team.
    sent_answers: i64,
}

impl NamesPeople for AuditRequest {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.requested_by];
        people.extend(self.owner.as_mut());
        people
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditAnswerAttachment {
    document_id: String,
    version: i32,
    title: String,
    file_name: String,
    content_type: String,
    size_bytes: i64,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditRequestAnswer {
    id: String,
    note: String,
    #[schema(required = true)]
    source_reference: Option<String>,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    attachment: Option<AuditAnswerAttachment>,
    #[sqlx(json)]
    prepared_by: PersonRef,
    prepared_at: DateTime<Utc>,
    /// Set when an operator discarded it unsent (organization only).
    #[schema(required = true)]
    discarded_at: Option<DateTime<Utc>>,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    sent_by: Option<PersonRef>,
    #[schema(required = true)]
    sent_at: Option<DateTime<Utc>>,
    /// The preparer sent it themselves, as the only operator.
    single_operator: bool,
    /// `accepted` or `returned`, once the audit team decided.
    #[schema(required = true, value_type = Option<AuditAnswerDecision>)]
    decision: Option<String>,
    #[schema(required = true)]
    decision_reason: Option<String>,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    decided_by: Option<PersonRef>,
    #[schema(required = true)]
    decided_at: Option<DateTime<Utc>>,
}

impl NamesPeople for AuditRequestAnswer {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.prepared_by];
        people.extend(self.sent_by.as_mut());
        people.extend(self.decided_by.as_mut());
        people
    }
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditRequestMessage {
    id: String,
    #[sqlx(try_from = "String")]
    thread: AuditRequestThread,
    body: String,
    #[sqlx(json)]
    author: PersonRef,
    author_role: Role,
    posted_at: DateTime<Utc>,
}

impl NamesPeople for AuditRequestMessage {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.author]
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EngagementAuditRequests {
    access: Member,
    /// In request number order.
    requests: Vec<AuditRequest>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditRequestDetail {
    access: Member,
    request: AuditRequest,
    /// Oldest first. The audit team sees sent answers only.
    answers: Vec<AuditRequestAnswer>,
    /// Oldest first. The audit team sees the shared thread only.
    messages: Vec<AuditRequestMessage>,
    /// Operators only: whether another member may send an answer the reader prepared, so the
    /// reader may not send it themselves.
    #[serde(skip_serializing_if = "Option::is_none")]
    another_sender: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportedAuditRequests {
    access: Member,
    /// Requests the import added.
    created: usize,
    /// Rows whose key the engagement already had.
    skipped: usize,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewAuditRequest {
    workspace_id: String,
    member_id: String,
    title: String,
    #[serde(default)]
    detail: Option<String>,
    /// An engagement control the request is about.
    #[serde(default)]
    control_id: Option<String>,
    /// A released population of the engagement, with `sampleOrdinal`.
    #[serde(default)]
    population_id: Option<String>,
    /// A sampled row of `populationId`.
    #[serde(default)]
    sample_ordinal: Option<i32>,
    #[serde(default)]
    auditor_due_on: Option<NaiveDate>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditRequestImportRow {
    /// The row's key in the list, unique within the engagement.
    key: String,
    title: String,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    auditor_due_on: Option<NaiveDate>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportAuditRequests {
    workspace_id: String,
    member_id: String,
    #[schema(max_items = 200)]
    rows: Vec<AuditRequestImportRow>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssignAuditRequest {
    workspace_id: String,
    member_id: String,
    /// An operator of the workspace, or null for nobody.
    #[serde(default)]
    owner_member_id: Option<String>,
    #[serde(default)]
    internal_due_on: Option<NaiveDate>,
    /// The owner and internal due date as the member read them. If someone changed either since, the assignment is
    /// refused with `revision_changed`.
    #[serde(default)]
    expected: Option<ReadAssignment>,
}

/// An audit request's assignment as it was read, null where nothing was set.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadAssignment {
    #[serde(default)]
    owner_member_id: Option<String>,
    #[serde(default)]
    internal_due_on: Option<NaiveDate>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PostAuditRequestMessage {
    workspace_id: String,
    member_id: String,
    thread: AuditRequestThread,
    body: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditRequestAttachmentInput {
    document_id: String,
    version: i32,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrepareAuditRequestAnswer {
    workspace_id: String,
    member_id: String,
    note: String,
    /// An HTTPS URL or a reference the audit team can look up.
    #[serde(default)]
    source_reference: Option<String>,
    /// An evidence document version.
    #[serde(default)]
    attachment: Option<AuditRequestAttachmentInput>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SendAuditRequestAnswer {
    workspace_id: String,
    member_id: String,
    /// The preparer sends it themselves, as the only member who may answer audit requests.
    #[serde(default)]
    single_operator: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditRequestActor {
    workspace_id: String,
    member_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecideAuditRequestAnswer {
    workspace_id: String,
    member_id: String,
    decision: AuditAnswerDecision,
    /// Required to return an answer.
    #[serde(default)]
    reason: Option<String>,
}

fn actor(workspace_id: &str, member_id: &str, member: &Member) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

fn title(value: &str) -> Result<String, AppError> {
    single_line_text(value, TITLE_MAX).ok_or_else(invalid)
}

fn optional_detail(value: Option<&str>) -> Result<String, AppError> {
    match value.map(str::trim) {
        None | Some("") => Ok(String::new()),
        Some(text) => multiline_text(text, limits::TEXT_MAX, ErrorCode::InvalidRequest),
    }
}

fn message(value: &str) -> Result<String, AppError> {
    multiline_text(value, limits::TEXT_MAX, ErrorCode::InvalidRequest)
}

/// Days before its date a request is due soon when neither the workspace nor the server sets a
/// window.
const DEFAULT_DUE_SOON_DAYS: i32 = 7;

pub(super) fn due_soon_days(window: Option<Extension<DueSoonWindow>>) -> i32 {
    window.map_or(DEFAULT_DUE_SOON_DAYS, |Extension(window)| {
        i32::from(window.days())
    })
}

/// Request columns aliased `r`; `$1` is the workspace and `$2` whether the reader is an operator.
fn request_sql(where_clause: &str, due_soon_days: i32) -> String {
    let owner = person_sql!("r.workspace_id", "r.owner_member_id");
    let requested_by = person_sql!("r.workspace_id", "r.requested_by_member_id");
    let due = |date: &str| {
        format!(
            "CASE WHEN {date} IS NULL OR r.state NOT IN ('open', 'in_review', 'returned') THEN 'none'
                  WHEN {date} < (statement_timestamp() AT TIME ZONE 'UTC')::date THEN 'overdue'
                  WHEN {date} = (statement_timestamp() AT TIME ZONE 'UTC')::date THEN 'due_today'
                  WHEN {date} <= (statement_timestamp() AT TIME ZONE 'UTC')::date
                       + {due_soon_days} THEN 'due_soon'
                  ELSE 'none' END"
        )
    };
    let due_state = due("r.auditor_due_on");
    let internal_due_state = due("r.internal_due_on");
    format!(
        "SELECT r.id::text AS id, r.number, r.title, r.detail,
                r.control_id::text AS control_id,
                (SELECT COALESCE(rev.definition->>'title', c.title)
                 FROM audit_engagement_controls s
                 JOIN program_controls c ON (c.workspace_id, c.id) = (s.workspace_id, s.control_id)
                 LEFT JOIN program_control_revisions rev
                   ON (rev.workspace_id, rev.control_id, rev.revision)
                    = (s.workspace_id, s.control_id, s.control_revision)
                 WHERE (s.workspace_id, s.engagement_id, s.control_id)
                     = (r.workspace_id, r.engagement_id, r.control_id)) AS control_title,
                r.population_id::text AS population_id, r.sample_ordinal,
                (SELECT row.label FROM audit_engagement_population_rows row
                 WHERE (row.workspace_id, row.population_id, row.ordinal)
                     = (r.workspace_id, r.population_id, r.sample_ordinal)) AS sample_label,
                r.auditor_due_on, {due_state} AS due_state,
                CASE WHEN $2 THEN {owner} END AS owner,
                CASE WHEN $2 THEN r.internal_due_on END AS internal_due_on,
                CASE WHEN $2 THEN {internal_due_state} ELSE 'none' END AS internal_due_state,
                CASE WHEN $2 OR r.state <> 'in_review' THEN r.state ELSE 'open' END AS state,
                CASE WHEN $2 THEN r.import_key END AS import_key,
                {requested_by} AS requested_by, r.requested_by_role, r.requested_at,
                r.state_changed_at,
                (SELECT count(*) FROM audit_engagement_request_messages m
                 WHERE (m.workspace_id, m.request_id) = (r.workspace_id, r.id)
                   AND ($2 OR m.thread = 'shared')) AS message_count,
                (SELECT count(*) FROM audit_engagement_request_answers a
                 WHERE (a.workspace_id, a.request_id) = (r.workspace_id, r.id)
                   AND a.sent_at IS NOT NULL) AS sent_answers
         FROM audit_engagement_requests r
         WHERE r.workspace_id = $1 AND {where_clause}"
    )
}

async fn request_in_scope(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    request_id: &str,
    due_soon_days: i32,
) -> Result<AuditRequest, AppError> {
    let id = positive_id(request_id).map_err(|_| not_found())?;
    let query = request_sql("r.engagement_id = $3 AND r.id = $4", due_soon_days);
    let mut request = sqlx::query_as::<_, AuditRequest>(sqlx::AssertSqlSafe(query))
        .bind(&member.workspace_id)
        .bind(member.is_operator())
        .bind(&engagement.id)
        .bind(id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    people::as_seen_by(member.role, [&mut request]);
    Ok(request)
}

/// A request locked for a change, as stored (unmasked).
struct Locked {
    id: i64,
    state: AuditRequestState,
    /// What its notices call it, see [`sent_title`].
    title: String,
    owner: Option<String>,
    internal_due_on: Option<NaiveDate>,
    /// Whether the owner may still answer; one who no longer manages the program may not.
    owner_answers: bool,
}

impl Locked {
    fn about<'a>(&'a self, engagement: &'a AuditEngagement) -> About<'a> {
        About {
            engagement,
            request: self.id,
            title: &self.title,
            owner: self.owner.as_deref().filter(|_| self.owner_answers),
        }
    }
}

/// Locks the request for a change.
async fn lock_request(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    request_id: &str,
) -> Result<Locked, AppError> {
    let id = positive_id(request_id).map_err(|_| not_found())?;
    let (state, title, owner, internal_due_on, owner_answers): (String, String, Option<String>, Option<NaiveDate>, bool) =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT state, {}, owner_member_id, internal_due_on, {} FROM audit_engagement_requests request
         WHERE workspace_id = $1 AND engagement_id = $2 AND id = $3 FOR UPDATE",
            sent_title("request"),
            may_answer("owner_member_id")
        )))
        .bind(&member.workspace_id)
        .bind(&engagement.id)
        .bind(id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    let state = AuditRequestState::try_from(state)
        .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    Ok(Locked {
        id,
        state,
        title,
        owner,
        internal_due_on,
        owner_answers,
    })
}

/// SQL: what a message that leaves the app calls the request row `alias`. A sampled request's title
/// holds what was sampled, often a person's name, so it goes by its number alone.
pub fn sent_title(alias: &str) -> String {
    format!(
        "CASE WHEN {alias}.population_id IS NULL THEN {alias}.title
              ELSE 'Sample ' || {alias}.sample_ordinal END"
    )
}

/// SQL: whether the member `member` of workspace `$1` may open audit requests and answer them now.
pub fn may_answer(member: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members member
                 WHERE member.workspace_id=$1 AND member.member_id={member} AND {})",
        MANAGE_PROGRAM.member_sql("member")
    )
}

async fn set_state(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    state: AuditRequestState,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE audit_engagement_requests
         SET state = $3, state_changed_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2 AND state <> $3",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(state.as_str())
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

async fn answers(
    connection: &mut PgConnection,
    member: &Member,
    request: i64,
) -> Result<Vec<AuditRequestAnswer>, AppError> {
    answers_as(connection, &member.workspace_id, member.role, request).await
}

/// A request's answers as a reader in `role` sees them: the audit team only sent ones.
async fn answers_as(
    connection: &mut PgConnection,
    workspace_id: &str,
    role: Role,
    request: i64,
) -> Result<Vec<AuditRequestAnswer>, AppError> {
    let prepared_by = person_sql!("a.workspace_id", "a.prepared_by_member_id");
    let sent_by = person_sql!("a.workspace_id", "a.sent_by_member_id");
    let decided_by = person_sql!("a.workspace_id", "a.decided_by_member_id");
    let query = format!(
        "SELECT a.id::text AS id, a.note, a.source_reference,
                CASE WHEN a.attachment_document_id IS NULL THEN NULL ELSE jsonb_build_object(
                    'documentId', a.attachment_document_id::text,
                    'version', a.attachment_document_version,
                    'title', d.title, 'fileName', v.file_name, 'contentType', v.content_type,
                    'sizeBytes', v.size_bytes) END AS attachment,
                {prepared_by} AS prepared_by, a.prepared_at, a.discarded_at,
                {sent_by} AS sent_by, a.sent_at, a.single_operator, a.decision,
                a.decision_reason, {decided_by} AS decided_by, a.decided_at
         FROM audit_engagement_request_answers a
         LEFT JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version)
            = (a.workspace_id, a.attachment_document_id, a.attachment_document_version)
         LEFT JOIN evidence_documents d
           ON (d.workspace_id, d.id) = (a.workspace_id, a.attachment_document_id)
         WHERE a.workspace_id = $1 AND a.request_id = $2 AND ($3 OR a.sent_at IS NOT NULL)
         ORDER BY a.id"
    );
    let mut answers = sqlx::query_as::<_, AuditRequestAnswer>(sqlx::AssertSqlSafe(query))
        .bind(workspace_id)
        .bind(request)
        .bind(role == Role::Operator)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;
    people::as_seen_by(role, &mut answers);
    Ok(answers)
}

async fn messages(
    connection: &mut PgConnection,
    member: &Member,
    request: i64,
) -> Result<Vec<AuditRequestMessage>, AppError> {
    messages_as(connection, &member.workspace_id, member.role, request).await
}

/// A request's messages as a reader in `role` sees them: the audit team only the shared thread.
async fn messages_as(
    connection: &mut PgConnection,
    workspace_id: &str,
    role: Role,
    request: i64,
) -> Result<Vec<AuditRequestMessage>, AppError> {
    let author = person_sql!("m.workspace_id", "m.author_member_id");
    let query = format!(
        "SELECT m.id::text AS id, m.thread, m.body, {author} AS author, m.author_role, m.posted_at
         FROM audit_engagement_request_messages m
         WHERE m.workspace_id = $1 AND m.request_id = $2 AND ($3 OR m.thread = 'shared')
         ORDER BY m.id"
    );
    let mut messages = sqlx::query_as::<_, AuditRequestMessage>(sqlx::AssertSqlSafe(query))
        .bind(workspace_id)
        .bind(request)
        .bind(role == Role::Operator)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;
    people::as_seen_by(role, &mut messages);
    Ok(messages)
}

/// One request as the audit team sees it, for the handoff package: its sent answers with their
/// decisions, and the shared thread. Owners, internal dates, unsent answers and the internal
/// thread stay out.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HandoffAuditRequest {
    #[serde(flatten)]
    request: AuditRequest,
    answers: Vec<AuditRequestAnswer>,
    messages: Vec<AuditRequestMessage>,
}

/// The engagement's request list as the audit team sees it, in request order.
pub(super) async fn for_handoff(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    due_soon_days: i32,
) -> Result<Vec<HandoffAuditRequest>, AppError> {
    let query = request_sql("r.engagement_id = $3 ORDER BY r.number", due_soon_days);
    let mut requests = sqlx::query_as::<_, AuditRequest>(sqlx::AssertSqlSafe(query))
        .bind(&engagement.workspace_id)
        .bind(false)
        .bind(&engagement.id)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    people::as_seen_by(Role::Reviewer, &mut requests);
    let mut listed = Vec::with_capacity(requests.len());
    for request in requests {
        let id = positive_id(&request.id)?;
        let answers = answers_as(connection, &engagement.workspace_id, Role::Reviewer, id).await?;
        let messages =
            messages_as(connection, &engagement.workspace_id, Role::Reviewer, id).await?;
        listed.push(HandoffAuditRequest {
            request,
            answers,
            messages,
        });
    }
    Ok(listed)
}

async fn load_detail(
    connection: &mut PgConnection,
    member: Member,
    engagement: &AuditEngagement,
    request_id: &str,
    due_soon_days: i32,
) -> Result<AuditRequestDetail, AppError> {
    let request =
        request_in_scope(connection, &member, engagement, request_id, due_soon_days).await?;
    let id = positive_id(&request.id)?;
    let answers = answers(connection, &member, id).await?;
    let messages = messages(connection, &member, id).await?;
    let another_sender = if member.is_operator() {
        Some(has_another_sender(connection, &member).await?)
    } else {
        None
    };
    Ok(AuditRequestDetail {
        access: member,
        request,
        answers,
        messages,
        another_sender,
    })
}

/// Whether anybody but `member` may answer audit requests now. A member who was invited and never signed in cannot yet.
async fn has_another_sender(
    connection: &mut PgConnection,
    member: &Member,
) -> Result<bool, AppError> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM workspace_members member
                        WHERE member.workspace_id = $1 AND member.member_id <> $2 AND {} AND {})",
        MANAGE_PROGRAM.member_sql("member"),
        super::team::has_signed_in_sql!("member")
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn require_room(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    adding: i64,
) -> Result<i32, AppError> {
    let (count, last): (i64, i32) = sqlx::query_as(
        "SELECT count(*), COALESCE(max(number), 0) FROM audit_engagement_requests
         WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if count + adding > MAX_REQUESTS {
        return Err(conflict(ErrorCode::AuditRequestLimitReached));
    }
    Ok(last)
}

/// Opens one evidence request for each sampled row of a population whose rows are not their own
/// evidence, in the draw's transaction: the sample and its request are recorded together or not
/// at all. The request names the sample, so the operator answers it like any other.
pub(super) async fn open_for_samples(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    population_id: &str,
    control_id: Option<&str>,
    ordinals: &[i32],
) -> Result<(), AppError> {
    team::require_changeable(engagement)?;
    let adding = i64::try_from(ordinals.len()).unwrap_or(i64::MAX);
    let last = require_room(&mut *connection, member, engagement, adding).await?;
    sqlx::query(
        "INSERT INTO audit_engagement_requests
             (workspace_id, engagement_id, number, title, detail, control_id, population_id,
              sample_ordinal, requested_by_member_id, requested_by_role)
         SELECT r.workspace_id, $2, $3 + row_number() OVER (ORDER BY r.ordinal)::integer,
                left('Sample ' || r.ordinal || ': ' || regexp_replace(r.label, '[[:cntrl:]]', ' ', 'g'), $4), '', $5::bigint,
                r.population_id, r.ordinal, $6, $7
         FROM audit_engagement_population_rows r
         WHERE r.workspace_id = $1 AND r.population_id = $8::bigint AND r.ordinal = ANY($9)",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(last)
    .bind(i32::try_from(TITLE_MAX).unwrap_or(200))
    .bind(control_id)
    .bind(&member.member_id)
    .bind(member.role)
    .bind(population_id)
    .bind(ordinals)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    notices::added(connection, member, engagement, last + 1).await
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/requests", operation_id = "listAuditEngagementRequests",
    params(("id" = String, Path, description = "Audit engagement ID")),
    responses(
        (status = 200, description = "Every request of the engagement, as this member may read it", body = EngagementAuditRequests),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
) -> Result<Json<EngagementAuditRequests>, AppError> {
    let due_soon_days = due_soon_days(window);
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let query = request_sql("r.engagement_id = $3 ORDER BY r.number", due_soon_days);
    let mut requests = sqlx::query_as::<_, AuditRequest>(sqlx::AssertSqlSafe(query))
        .bind(&member.workspace_id)
        .bind(member.is_operator())
        .bind(&engagement.id)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut requests);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(EngagementAuditRequests {
        access: member,
        requests,
    }))
}

/// Refuses a day that has passed when the audit team asks for something by it. An operator also
/// records requests that arrived another way, whose day may have passed.
async fn require_date_to_come(
    connection: &mut PgConnection,
    member: &Member,
    due_on: Option<NaiveDate>,
) -> Result<(), AppError> {
    let Some(due_on) = due_on.filter(|_| member.is_reviewer()) else {
        return Ok(());
    };
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(connection)
            .await
            .map_err(errors::database_unavailable)?;
    if due_on < today {
        return Err(invalid());
    }
    Ok(())
}

/// The same request, or the same message right after itself, from the same person within this many
/// seconds is one sent twice.
const RESEND_SECONDS: f64 = 120.0;

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/requests", operation_id = "createAuditEngagementRequest",
    params(("id" = String, Path, description = "Audit engagement ID")), request_body = NewAuditRequest,
    responses(
        (status = 200, description = "The same request sent again within two minutes: the first is returned and nothing is recorded", body = AuditRequestDetail),
        (status = 201, description = "Request recorded", body = AuditRequestDetail),
        (status = 400, description = "Invalid title, detail, control, sample or date", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Actor binding refused", body = ApiError),
        (status = 404, description = "Engagement or sample unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is completed or revoked, the control is not in it, or it holds the most requests it may", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<NewAuditRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AuditRequestDetail>), AppError> {
    let due_soon_days = due_soon_days(window);
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    actor(&input.workspace_id, &input.member_id, &member)?;
    let title = title(&input.title)?;
    let request_detail = optional_detail(input.detail.as_deref())?;
    let control_id = input.control_id.as_deref().map(positive_id).transpose()?;
    let sample = match (input.population_id.as_deref(), input.sample_ordinal) {
        (Some(population), Some(ordinal)) if ordinal > 0 => {
            Some((positive_id(population)?, ordinal))
        }
        (None, None) => None,
        _ => return Err(invalid()),
    };
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    require_date_to_come(&mut tx, &member, input.auditor_due_on).await?;
    if let Some(control) = control_id {
        let pinned: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM audit_engagement_controls
                            WHERE workspace_id = $1 AND engagement_id = $2 AND control_id = $3)",
        )
        .bind(&member.workspace_id)
        .bind(&engagement.id)
        .bind(control)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if !pinned {
            return Err(conflict(ErrorCode::ControlNotInEngagement));
        }
    }
    if let Some((population, ordinal)) = sample {
        let sampled: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM audit_engagement_population_samples s
                 JOIN audit_engagement_populations p
                   ON (p.workspace_id, p.id) = (s.workspace_id, s.population_id)
                 WHERE s.workspace_id = $1 AND p.engagement_id = $2 AND s.population_id = $3
                   AND s.ordinal = $4 AND p.released_at IS NOT NULL)",
        )
        .bind(&member.workspace_id)
        .bind(&engagement.id)
        .bind(population)
        .bind(ordinal)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if !sampled {
            return Err(not_found());
        }
    }
    // The engagement row is locked, so a repeat of a send whose answer got lost finds the first one.
    let repeated: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM audit_engagement_requests
         WHERE workspace_id = $1 AND engagement_id = $2
           AND requested_by_member_id = $3 AND title = $4 AND detail = $5
           AND control_id IS NOT DISTINCT FROM $6
           AND population_id IS NOT DISTINCT FROM $7
           AND sample_ordinal IS NOT DISTINCT FROM $8
           AND auditor_due_on IS NOT DISTINCT FROM $9
           AND import_key IS NULL AND state <> 'withdrawn'
           AND requested_at > statement_timestamp() - make_interval(secs => $10)
         ORDER BY number DESC LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(&member.member_id)
    .bind(&title)
    .bind(&request_detail)
    .bind(control_id)
    .bind(sample.map(|(population, _)| population))
    .bind(sample.map(|(_, ordinal)| ordinal))
    .bind(input.auditor_due_on)
    .bind(RESEND_SECONDS)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some(first) = repeated {
        let detail = load_detail(
            &mut tx,
            member,
            &engagement,
            &first.to_string(),
            due_soon_days,
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, Json(detail)));
    }
    let last = require_room(&mut tx, &member, &engagement, 1).await?;
    let (request_id, sent_as): (i64, String) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO audit_engagement_requests AS request
             (workspace_id, engagement_id, number, title, detail, control_id, population_id,
              sample_ordinal, auditor_due_on, requested_by_member_id, requested_by_role)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id, {}",
        sent_title("request")
    )))
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(last + 1)
    .bind(&title)
    .bind(&request_detail)
    .bind(control_id)
    .bind(sample.map(|(population, _)| population))
    .bind(sample.map(|(_, ordinal)| ordinal))
    .bind(input.auditor_due_on)
    .bind(&member.member_id)
    .bind(member.role)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let request_key = request_id.to_string();
    event(
        &mut tx,
        &member,
        "audit_request_created",
        AuditTarget::Request(&id, &request_key),
    )
    .await?;
    notices::asked(
        &mut tx,
        &member,
        &About {
            engagement: &engagement,
            request: request_id,
            title: &sent_as,
            owner: None,
        },
    )
    .await?;
    let detail = load_detail(&mut tx, member, &engagement, &request_key, due_soon_days).await?;
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, Json(detail)))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/requests/import", operation_id = "importAuditEngagementRequests",
    params(("id" = String, Path, description = "Audit engagement ID")), request_body = ImportAuditRequests,
    responses(
        (status = 200, description = "Rows with a new key added; rows with a known key skipped", body = ImportedAuditRequests),
        (status = 400, description = "No rows, too many rows, a repeated key, or an invalid row", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Actor binding refused", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is completed or revoked, or would hold more requests than it may", body = ApiError)
    )
)]
pub async fn import(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ImportAuditRequests>, JsonRejection>,
) -> Result<Json<ImportedAuditRequests>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    actor(&input.workspace_id, &input.member_id, &member)?;
    if input.rows.is_empty() || input.rows.len() > MAX_IMPORT {
        return Err(invalid());
    }
    let mut keys = Vec::with_capacity(input.rows.len());
    let mut titles = Vec::with_capacity(input.rows.len());
    let mut details = Vec::with_capacity(input.rows.len());
    let mut dues = Vec::with_capacity(input.rows.len());
    for row in &input.rows {
        let key = single_line_text(&row.key, KEY_MAX).ok_or_else(invalid)?;
        if keys.contains(&key) {
            return Err(invalid());
        }
        keys.push(key);
        titles.push(title(&row.title)?);
        details.push(optional_detail(row.detail.as_deref())?);
        dues.push(row.auditor_due_on);
    }
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    let known: Vec<String> = sqlx::query_scalar(
        "SELECT import_key FROM audit_engagement_requests
         WHERE workspace_id = $1 AND engagement_id = $2 AND import_key = ANY($3)",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(&keys)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let fresh: Vec<usize> = (0..keys.len())
        .filter(|index| !known.contains(&keys[*index]))
        .collect();
    let adding = i64::try_from(fresh.len()).unwrap_or(i64::MAX);
    let earliest = fresh.iter().filter_map(|index| dues[*index]).min();
    require_date_to_come(&mut tx, &member, earliest).await?;
    let last = require_room(&mut tx, &member, &engagement, adding).await?;
    for (offset, index) in fresh.iter().enumerate() {
        let number = last + 1 + i32::try_from(offset).unwrap_or(i32::MAX - last - 1);
        sqlx::query(
            "INSERT INTO audit_engagement_requests
                 (workspace_id, engagement_id, number, title, detail, auditor_due_on, import_key,
                  requested_by_member_id, requested_by_role)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&member.workspace_id)
        .bind(&engagement.id)
        .bind(number)
        .bind(&titles[*index])
        .bind(&details[*index])
        .bind(dues[*index])
        .bind(&keys[*index])
        .bind(&member.member_id)
        .bind(member.role)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }
    if !fresh.is_empty() {
        event(
            &mut tx,
            &member,
            "audit_requests_imported",
            AuditTarget::Engagement(&id),
        )
        .await?;
        notices::added(&mut tx, &member, &engagement, last + 1).await?;
    }
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ImportedAuditRequests {
        access: member,
        created: fresh.len(),
        skipped: keys.len() - fresh.len(),
    }))
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/requests/{request_id}", operation_id = "readAuditEngagementRequest",
    params(("id" = String, Path, description = "Audit engagement ID"), ("request_id" = String, Path, description = "Request ID")),
    responses(
        (status = 200, description = "The request with the answers and messages this member may read", body = AuditRequestDetail),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Engagement or request unavailable in this scope", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path((id, request_id)): Path<(String, String)>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
) -> Result<Json<AuditRequestDetail>, AppError> {
    let due_soon_days = due_soon_days(window);
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let detail = load_detail(&mut tx, member, &engagement, &request_id, due_soon_days).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/requests/{request_id}/assign", operation_id = "assignAuditEngagementRequest",
    params(("id" = String, Path, description = "Audit engagement ID"), ("request_id" = String, Path, description = "Request ID")),
    request_body = AssignAuditRequest,
    responses(
        (status = 200, description = "Owner and internal due date recorded", body = AuditRequestDetail),
        (status = 400, description = "Invalid owner or date", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Actor binding refused", body = ApiError),
        (status = 404, description = "Engagement, request or owner unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement or the request is closed, or revision_changed when the assignment is no longer the expected one", body = ApiError)
    )
)]
pub async fn assign(
    State(state): State<AppState>,
    Path((id, request_id)): Path<(String, String)>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<AssignAuditRequest>, JsonRejection>,
) -> Result<Json<AuditRequestDetail>, AppError> {
    let due_soon_days = due_soon_days(window);
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    actor(&input.workspace_id, &input.member_id, &member)?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    let mut locked = lock_request(&mut tx, &member, &engagement, &request_id).await?;
    let (request, current) = (locked.id, locked.state);
    if current.closed() {
        return Err(conflict(ErrorCode::AuditRequestClosed));
    }
    // A repeat of a save whose answer got lost finds its own values, not a colleague's.
    let saved =
        locked.owner == input.owner_member_id && locked.internal_due_on == input.internal_due_on;
    if !saved
        && input.expected.as_ref().is_some_and(|read| {
            read.owner_member_id != locked.owner || read.internal_due_on != locked.internal_due_on
        })
    {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    // Naming an owner needs one who may answer; keeping the present one does not.
    let reassigned = locked.owner != input.owner_member_id;
    if let Some(owner) = input.owner_member_id.as_deref().filter(|_| reassigned) {
        access::require_admitted_member(&mut tx, &member.workspace_id, owner, &MANAGE_PROGRAM)
            .await?;
    }
    sqlx::query(
        "UPDATE audit_engagement_requests SET owner_member_id = $3, internal_due_on = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(request)
    .bind(&input.owner_member_id)
    .bind(input.internal_due_on)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let request_key = request.to_string();
    event(
        &mut tx,
        &member,
        "audit_request_assigned",
        AuditTarget::Request(&id, &request_key),
    )
    .await?;
    if reassigned {
        locked.owner = input.owner_member_id;
        locked.owner_answers = true;
        notices::assigned(&mut tx, &member, &locked.about(&engagement)).await?;
    }
    let detail = load_detail(&mut tx, member, &engagement, &request_key, due_soon_days).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/requests/{request_id}/messages", operation_id = "postAuditEngagementRequestMessage",
    params(("id" = String, Path, description = "Audit engagement ID"), ("request_id" = String, Path, description = "Request ID")),
    request_body = PostAuditRequestMessage,
    responses(
        (status = 200, description = "The same message sent again within two minutes; nothing was added", body = AuditRequestDetail),
        (status = 201, description = "Message posted", body = AuditRequestDetail),
        (status = 400, description = "Invalid message", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Actor binding refused, or the audit team writing to the internal thread", body = ApiError),
        (status = 404, description = "Engagement or request unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is completed or revoked", body = ApiError)
    )
)]
pub async fn post_message(
    State(state): State<AppState>,
    Path((id, request_id)): Path<(String, String)>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<PostAuditRequestMessage>, JsonRejection>,
) -> Result<(StatusCode, Json<AuditRequestDetail>), AppError> {
    let due_soon_days = due_soon_days(window);
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    actor(&input.workspace_id, &input.member_id, &member)?;
    let body = message(&input.body)?;
    if input.thread == AuditRequestThread::Internal {
        member.require_role(Role::Operator)?;
    }
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    let locked = lock_request(&mut tx, &member, &engagement, &request_id).await?;
    let request = locked.id;
    let thread = match input.thread {
        AuditRequestThread::Internal => "internal",
        AuditRequestThread::Shared => "shared",
    };
    // The request row is locked, so a repeat of a send whose answer got lost finds the first one.
    let repeated: bool = sqlx::query_scalar(
        "SELECT COALESCE((
             SELECT last.author_member_id = $4 AND last.body = $5
                    AND last.posted_at > statement_timestamp() - make_interval(secs => $6)
             FROM audit_engagement_request_messages last
             WHERE (last.workspace_id, last.request_id, last.thread) = ($1, $2, $3)
             ORDER BY last.id DESC LIMIT 1), FALSE)",
    )
    .bind(&member.workspace_id)
    .bind(request)
    .bind(thread)
    .bind(&member.member_id)
    .bind(&body)
    .bind(RESEND_SECONDS)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if repeated {
        let detail = load_detail(
            &mut tx,
            member,
            &engagement,
            &request.to_string(),
            due_soon_days,
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, Json(detail)));
    }
    let message_id: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_request_messages
             (workspace_id, request_id, thread, body, author_member_id, author_role)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(request)
    .bind(thread)
    .bind(&body)
    .bind(&member.member_id)
    .bind(member.role)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let request_key = request.to_string();
    event(
        &mut tx,
        &member,
        "audit_request_message_posted",
        AuditTarget::Request(&id, &request_key),
    )
    .await?;
    notices::message(
        &mut tx,
        &member,
        &locked.about(&engagement),
        message_id,
        input.thread == AuditRequestThread::Internal,
    )
    .await?;
    let detail = load_detail(&mut tx, member, &engagement, &request_key, due_soon_days).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, Json(detail)))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/requests/{request_id}/answers", operation_id = "prepareAuditEngagementRequestAnswer",
    params(("id" = String, Path, description = "Audit engagement ID"), ("request_id" = String, Path, description = "Request ID")),
    request_body = PrepareAuditRequestAnswer,
    responses(
        (status = 201, description = "Answer prepared; the audit team does not see it until it is sent", body = AuditRequestDetail),
        (status = 400, description = "Invalid note, reference or attachment", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Actor binding refused", body = ApiError),
        (status = 404, description = "Engagement, request or document unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement or request is closed, an answer already waits, or the document was tombstoned", body = ApiError)
    )
)]
pub async fn prepare_answer(
    State(state): State<AppState>,
    Path((id, request_id)): Path<(String, String)>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<PrepareAuditRequestAnswer>, JsonRejection>,
) -> Result<(StatusCode, Json<AuditRequestDetail>), AppError> {
    let due_soon_days = due_soon_days(window);
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    actor(&input.workspace_id, &input.member_id, &member)?;
    let note = message(&input.note)?;
    let reference = match input.source_reference.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(reference) => Some(
            single_line_text(reference, REFERENCE_MAX)
                .ok_or_else(|| errors::invalid_code(ErrorCode::InvalidSourceReference))?,
        ),
    };
    let attachment = match input.attachment {
        Some(attachment) if attachment.version > 0 => {
            Some((positive_id(&attachment.document_id)?, attachment.version))
        }
        Some(_) => return Err(invalid()),
        None => None,
    };
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    let locked = lock_request(&mut tx, &member, &engagement, &request_id).await?;
    let (request, current) = (locked.id, locked.state);
    if !matches!(
        current,
        AuditRequestState::Open | AuditRequestState::Returned
    ) {
        return Err(conflict(ErrorCode::AuditRequestClosed));
    }
    if let Some((document, version)) = attachment {
        require_nameable(&mut tx, &member, document).await?;
        let tombstoned: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
            "SELECT tombstoned_at FROM evidence_document_versions
             WHERE workspace_id = $1 AND document_id = $2 AND version = $3",
        )
        .bind(&member.workspace_id)
        .bind(document)
        .bind(version)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        match tombstoned {
            None => return Err(not_found()),
            Some(Some(_)) => return Err(conflict(ErrorCode::EvidenceTombstoned)),
            Some(None) => {}
        }
    }
    sqlx::query(
        "INSERT INTO audit_engagement_request_answers
             (workspace_id, request_id, note, source_reference, attachment_document_id,
              attachment_document_version, prepared_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&member.workspace_id)
    .bind(request)
    .bind(&note)
    .bind(&reference)
    .bind(attachment.map(|(document, _)| document))
    .bind(attachment.map(|(_, version)| version))
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    set_state(&mut tx, &member, request, AuditRequestState::InReview).await?;
    let request_key = request.to_string();
    event(
        &mut tx,
        &member,
        "audit_request_answer_prepared",
        AuditTarget::Request(&id, &request_key),
    )
    .await?;
    let detail = load_detail(&mut tx, member, &engagement, &request_key, due_soon_days).await?;
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, Json(detail)))
}

/// The request's answer that waits to be sent, locked.
async fn waiting_answer(
    connection: &mut PgConnection,
    member: &Member,
    request: i64,
    answer_id: &str,
) -> Result<(i64, String), AppError> {
    let answer = positive_id(answer_id).map_err(|_| not_found())?;
    let row: Option<(String, bool)> = sqlx::query_as(
        "SELECT prepared_by_member_id, sent_at IS NULL AND discarded_at IS NULL
         FROM audit_engagement_request_answers
         WHERE workspace_id = $1 AND request_id = $2 AND id = $3 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(request)
    .bind(answer)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    match row {
        None => Err(not_found()),
        Some((preparer, true)) => Ok((answer, preparer)),
        Some(_) => Err(conflict(ErrorCode::AuditRequestClosed)),
    }
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/requests/{request_id}/answers/{answer_id}/send", operation_id = "sendAuditEngagementRequestAnswer",
    params(("id" = String, Path, description = "Audit engagement ID"), ("request_id" = String, Path, description = "Request ID"), ("answer_id" = String, Path, description = "Answer ID")),
    request_body = SendAuditRequestAnswer,
    responses(
        (status = 200, description = "Answer sent to the audit team", body = AuditRequestDetail),
        (status = 400, description = "singleOperator set by someone other than the preparer", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Actor binding refused, or the preparer sending without saying they are the only operator, or while another member may send it", body = ApiError),
        (status = 404, description = "Engagement, request or answer unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement or request is closed, or the answer was sent or discarded", body = ApiError)
    )
)]
pub async fn send_answer(
    State(state): State<AppState>,
    Path((id, request_id, answer_id)): Path<(String, String, String)>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<SendAuditRequestAnswer>, JsonRejection>,
) -> Result<Json<AuditRequestDetail>, AppError> {
    let due_soon_days = due_soon_days(window);
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    actor(&input.workspace_id, &input.member_id, &member)?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    let locked = lock_request(&mut tx, &member, &engagement, &request_id).await?;
    let (request, current) = (locked.id, locked.state);
    if current != AuditRequestState::InReview {
        return Err(conflict(ErrorCode::AuditRequestClosed));
    }
    let (answer, preparer) = waiting_answer(&mut tx, &member, request, &answer_id).await?;
    match (preparer == member.member_id, input.single_operator) {
        (true, false) => return Err(forbidden(ErrorCode::AnswerSenderIsPreparer)),
        (false, true) => return Err(invalid()),
        (true, true) if has_another_sender(&mut tx, &member).await? => {
            return Err(forbidden(ErrorCode::AnswerSenderIsPreparer));
        }
        _ => {}
    }
    sqlx::query(
        "UPDATE audit_engagement_request_answers
         SET sent_by_member_id = $3, sent_at = statement_timestamp(), single_operator = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(answer)
    .bind(&member.member_id)
    .bind(input.single_operator)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    set_state(&mut tx, &member, request, AuditRequestState::Submitted).await?;
    let request_key = request.to_string();
    event(
        &mut tx,
        &member,
        "audit_request_answer_sent",
        AuditTarget::Request(&id, &request_key),
    )
    .await?;
    notices::answered(&mut tx, &member, &locked.about(&engagement), answer).await?;
    let detail = load_detail(&mut tx, member, &engagement, &request_key, due_soon_days).await?;
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/requests/{request_id}/answers/{answer_id}/discard", operation_id = "discardAuditEngagementRequestAnswer",
    params(("id" = String, Path, description = "Audit engagement ID"), ("request_id" = String, Path, description = "Request ID"), ("answer_id" = String, Path, description = "Answer ID")),
    request_body = AuditRequestActor,
    responses(
        (status = 200, description = "Unsent answer discarded; it stays in the organization's history", body = AuditRequestDetail),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Actor binding refused", body = ApiError),
        (status = 404, description = "Engagement, request or answer unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement is closed, or the answer was sent or discarded", body = ApiError)
    )
)]
pub async fn discard_answer(
    State(state): State<AppState>,
    Path((id, request_id, answer_id)): Path<(String, String, String)>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<AuditRequestActor>, JsonRejection>,
) -> Result<Json<AuditRequestDetail>, AppError> {
    let due_soon_days = due_soon_days(window);
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    actor(&input.workspace_id, &input.member_id, &member)?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    let locked = lock_request(&mut tx, &member, &engagement, &request_id).await?;
    let (request, current) = (locked.id, locked.state);
    let (answer, _) = waiting_answer(&mut tx, &member, request, &answer_id).await?;
    sqlx::query(
        "UPDATE audit_engagement_request_answers SET discarded_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(answer)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if current == AuditRequestState::InReview {
        let returned: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM audit_engagement_request_answers
                            WHERE workspace_id = $1 AND request_id = $2 AND decision = 'returned')",
        )
        .bind(&member.workspace_id)
        .bind(request)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        let state = if returned {
            AuditRequestState::Returned
        } else {
            AuditRequestState::Open
        };
        set_state(&mut tx, &member, request, state).await?;
    }
    let request_key = request.to_string();
    let detail = load_detail(&mut tx, member, &engagement, &request_key, due_soon_days).await?;
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/requests/{request_id}/answers/{answer_id}/decision", operation_id = "decideAuditEngagementRequestAnswer",
    params(("id" = String, Path, description = "Audit engagement ID"), ("request_id" = String, Path, description = "Request ID"), ("answer_id" = String, Path, description = "Answer ID")),
    request_body = DecideAuditRequestAnswer,
    responses(
        (status = 200, description = "Answer accepted or returned", body = AuditRequestDetail),
        (status = 400, description = "A return without a reason, or an invalid reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Actor binding refused", body = ApiError),
        (status = 404, description = "Engagement, request or sent answer unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement or request is closed, or the answer was already decided", body = ApiError)
    )
)]
pub async fn decide_answer(
    State(state): State<AppState>,
    Path((id, request_id, answer_id)): Path<(String, String, String)>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<DecideAuditRequestAnswer>, JsonRejection>,
) -> Result<Json<AuditRequestDetail>, AppError> {
    let due_soon_days = due_soon_days(window);
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    actor(&input.workspace_id, &input.member_id, &member)?;
    let reason = match (input.decision, input.reason.as_deref().map(str::trim)) {
        (AuditAnswerDecision::Returned, None | Some("")) => return Err(invalid()),
        (_, None | Some("")) => None,
        (_, Some(reason)) => Some(message(reason)?),
    };
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    let locked = lock_request(&mut tx, &member, &engagement, &request_id).await?;
    let (request, current) = (locked.id, locked.state);
    let answer = positive_id(&answer_id).map_err(|_| not_found())?;
    let row: Option<(Option<DateTime<Utc>>, Option<String>)> = sqlx::query_as(
        "SELECT sent_at, decision FROM audit_engagement_request_answers
         WHERE workspace_id = $1 AND request_id = $2 AND id = $3 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(request)
    .bind(answer)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    match row {
        Some((Some(_), None)) if current == AuditRequestState::Submitted => {}
        Some((Some(_), _)) => return Err(conflict(ErrorCode::AuditRequestClosed)),
        _ => return Err(not_found()),
    }
    sqlx::query(
        "UPDATE audit_engagement_request_answers
         SET decision = $3, decision_reason = $4, decided_by_member_id = $5,
             decided_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(answer)
    .bind(match input.decision {
        AuditAnswerDecision::Accepted => "accepted",
        AuditAnswerDecision::Returned => "returned",
    })
    .bind(&reason)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let (state, kind) = match input.decision {
        AuditAnswerDecision::Accepted => (AuditRequestState::Accepted, "audit_request_accepted"),
        AuditAnswerDecision::Returned => (AuditRequestState::Returned, "audit_request_returned"),
    };
    set_state(&mut tx, &member, request, state).await?;
    let request_key = request.to_string();
    event(
        &mut tx,
        &member,
        kind,
        AuditTarget::Request(&id, &request_key),
    )
    .await?;
    if input.decision == AuditAnswerDecision::Returned {
        notices::returned(&mut tx, &member, &locked.about(&engagement), answer).await?;
    }
    let detail = load_detail(&mut tx, member, &engagement, &request_key, due_soon_days).await?;
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/requests/{request_id}/withdraw", operation_id = "withdrawAuditEngagementRequest",
    params(("id" = String, Path, description = "Audit engagement ID"), ("request_id" = String, Path, description = "Request ID")),
    request_body = AuditRequestActor,
    responses(
        (status = 200, description = "Request withdrawn", body = AuditRequestDetail),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Actor binding refused", body = ApiError),
        (status = 404, description = "Engagement or request unavailable in this scope", body = ApiError),
        (status = 409, description = "The engagement or request is closed", body = ApiError)
    )
)]
pub async fn withdraw(
    State(state): State<AppState>,
    Path((id, request_id)): Path<(String, String)>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<AuditRequestActor>, JsonRejection>,
) -> Result<Json<AuditRequestDetail>, AppError> {
    let due_soon_days = due_soon_days(window);
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    actor(&input.workspace_id, &input.member_id, &member)?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    let locked = lock_request(&mut tx, &member, &engagement, &request_id).await?;
    let (request, current) = (locked.id, locked.state);
    if current.closed() {
        return Err(conflict(ErrorCode::AuditRequestClosed));
    }
    // An answer still being prepared goes with the request; a sent one stays in the history.
    sqlx::query(
        "UPDATE audit_engagement_request_answers SET discarded_at = statement_timestamp()
         WHERE workspace_id = $1 AND request_id = $2 AND sent_at IS NULL AND discarded_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(request)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    set_state(&mut tx, &member, request, AuditRequestState::Withdrawn).await?;
    let request_key = request.to_string();
    event(
        &mut tx,
        &member,
        "audit_request_withdrawn",
        AuditTarget::Request(&id, &request_key),
    )
    .await?;
    let detail = load_detail(&mut tx, member, &engagement, &request_key, due_soon_days).await?;
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[derive(FromRow)]
struct AttachmentRow {
    document_id: i64,
    version: i32,
    content_digest: String,
    content_type: String,
    file_name: String,
    tombstoned_at: Option<DateTime<Utc>>,
    pin_withdrawn_at: Option<DateTime<Utc>>,
    pin_redaction_id: Option<i64>,
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/requests/{request_id}/answers/{answer_id}/attachment", operation_id = "downloadAuditEngagementRequestAttachment",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("request_id" = String, Path, description = "Request ID"),
        ("answer_id" = String, Path, description = "Answer ID"),
        ("variant" = Option<String>, Query, description = "original or redacted")
    ),
    responses(
        (status = 200, description = "The attached evidence document version's bytes (or its redacted derivative when restricted)", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 400, description = "Invalid variant", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "The document was withdrawn from the engagement, or unredacted export is restricted", body = ApiError),
        (status = 404, description = "Engagement, request, answer or attachment unavailable in this scope", body = ApiError),
        (status = 409, description = "Original bytes were tombstoned, or a redacted derivative is not prepared", body = ApiError),
        (status = 500, description = "Stored bytes are missing or no longer match the digest", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn download_attachment(
    State(state): State<AppState>,
    Path((id, request_id, answer_id)): Path<(String, String, String)>,
    headers: HeaderMap,
    query: Result<Query<DownloadVariantQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let Query(query) = query.map_err(|_| invalid())?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let request = positive_id(&request_id).map_err(|_| not_found())?;
    let answer = positive_id(&answer_id).map_err(|_| not_found())?;
    let attached = sqlx::query_as::<_, AttachmentRow>(
        "SELECT a.attachment_document_id AS document_id,
                a.attachment_document_version AS version,
                v.content_digest, v.content_type, v.file_name, v.tombstoned_at,
                s.withdrawn_at AS pin_withdrawn_at, s.redaction_id AS pin_redaction_id
         FROM audit_engagement_request_answers a
         JOIN audit_engagement_requests r ON (r.workspace_id, r.id) = (a.workspace_id, a.request_id)
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version)
            = (a.workspace_id, a.attachment_document_id, a.attachment_document_version)
         LEFT JOIN audit_engagement_document_versions s
           ON (s.workspace_id, s.engagement_id, s.document_id, s.document_version)
            = (a.workspace_id, r.engagement_id, a.attachment_document_id, a.attachment_document_version)
         WHERE a.workspace_id = $1 AND r.engagement_id = $2 AND r.id = $3 AND a.id = $4
           AND ($5 OR a.sent_at IS NOT NULL)",
    )
    .bind(&member.workspace_id)
    .bind(&engagement.id)
    .bind(request)
    .bind(answer)
    .bind(member.is_operator())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if attached.pin_withdrawn_at.is_some() {
        let target_ref = format!("{}:v{}", attached.document_id, attached.version);
        return Err(deny_audit_record_access(
            tx,
            &member,
            Some(&engagement.id),
            "document_version",
            &target_ref,
            "withdrawn",
            ErrorCode::AuditRecordWithdrawn,
        )
        .await);
    }
    let request_key = request.to_string();
    event(
        &mut tx,
        &member,
        "audit_request_attachment_read",
        AuditTarget::Request(&id, &request_key),
    )
    .await?;
    document_versions::serve_engagement_document(
        &state,
        tx,
        member,
        &engagement,
        DownloadableDocument {
            document_id: attached.document_id,
            version: attached.version,
            content_digest: attached.content_digest,
            content_type: attached.content_type,
            file_name: attached.file_name,
            tombstoned_at: attached.tombstoned_at,
            redaction_id: attached.pin_redaction_id,
        },
        query.variant,
    )
    .await
}
