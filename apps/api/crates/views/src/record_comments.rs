//! Comments on records (IAN-233): a conversation on a control, policy, risk, evidence request or
//! vendor. Every member who may read the record reads its comments and may add one; a comment
//! can mention members who may read the record, and each open mention is work in the mentioned
//! member's My work until they reply on the record or mark it done. A mention is also sent to
//! the mentioned member through the per-member notification channels, without the comment.
//!
//! Who may read a record is one SQL predicate per kind ([`readable_by`]), built from the same
//! permission matrix the record's own routes use, so the caller's check, the mentionable members,
//! the mention check and My work all answer the same.

use std::{collections::BTreeSet, sync::Arc};

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    control_register::{LATEST_CONTROL_REVISION, evidence_requests::PINNED_REQUEST_JOINS},
    errors::{self, conflict, forbidden, invalid, not_found, unprocessable},
    notifications::{
        config::Config,
        message::Message,
        worker::{self, BeforeSetup},
    },
    people::{self, NamesPeople, PersonRef, person_json, profile_display_name_sql},
    route_guard::{
        APPROVE, ASSIGNED_WORK, Admits, Internal, MANAGE_PROGRAM, OWN_CONTROLS, READ_POLICIES,
    },
    valid_id,
    validation::{positive_id, text},
};

/// Longest comment, in Unicode scalar values.
pub const BODY_MAX: usize = 4000;
/// Most members one comment may mention.
pub const MENTIONS_MAX: usize = 10;
/// Comments in one page, newest first.
const PAGE_SIZE: usize = 30;
/// Characters of a comment My work shows as what is asked.
const EXCERPT_CHARS: i32 = 140;

/// Who may open the comment routes at all: every internal member, and participants (who read the
/// evidence requests assigned to them). Each record is then checked by [`readable_by`].
pub const COMMENTERS: Admits = Admits {
    internal: Internal::Anyone,
    external: &[Role::Participant],
};

/// The kinds of record that carry comments.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    Control,
    Policy,
    Risk,
    EvidenceRequest,
    Vendor,
}

impl RecordKind {
    pub const ALL: [Self; 5] = [
        Self::Control,
        Self::Policy,
        Self::Risk,
        Self::EvidenceRequest,
        Self::Vendor,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Policy => "policy",
            Self::Risk => "risk",
            Self::EvidenceRequest => "evidence_request",
            Self::Vendor => "vendor",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == value)
    }
}

/// SQL: the record of `kind` whose ID is the SQL expression `id`, in workspace `$1`, as one row of
/// `record_id`, `title`, `control_id` (the control of an evidence request), `owner_member_id` and
/// `accepted` (a risk's current owner and whether an acceptance names it) and
/// `assignee_member_id` (an evidence request's assignee). No row when there is no such record.
pub fn record_sql(kind: RecordKind, id: &str) -> String {
    match kind {
        RecordKind::Control => format!(
            "SELECT c.id AS record_id,COALESCE(latest.definition->>'title',c.title) AS title,
                    NULL::bigint AS control_id,NULL::text AS owner_member_id,FALSE AS accepted,
                    NULL::text AS assignee_member_id
             FROM program_controls c {LATEST_CONTROL_REVISION}
             WHERE c.workspace_id=$1 AND c.id={id}"
        ),
        RecordKind::Policy => format!(
            "SELECT policy.id AS record_id,head.title AS title,NULL::bigint AS control_id,
                    NULL::text AS owner_member_id,FALSE AS accepted,NULL::text AS assignee_member_id
             FROM program_policies policy
             JOIN LATERAL (
                 SELECT title FROM program_policy_revisions revision
                 WHERE (revision.workspace_id,revision.policy_id)=(policy.workspace_id,policy.id)
                 ORDER BY revision.revision DESC LIMIT 1
             ) head ON TRUE
             WHERE policy.workspace_id=$1 AND policy.id={id}"
        ),
        RecordKind::Risk => format!(
            "SELECT risk.id AS record_id,snapshot.title AS title,NULL::bigint AS control_id,
                    snapshot.owner_member_id AS owner_member_id,
                    EXISTS (SELECT 1 FROM program_risk_acceptances acceptance
                            WHERE (acceptance.workspace_id,acceptance.risk_id)
                                =(risk.workspace_id,risk.id)) AS accepted,
                    NULL::text AS assignee_member_id
             FROM program_risks risk
             JOIN LATERAL (
                 SELECT title,owner_member_id FROM program_risk_snapshots snapshot
                 WHERE (snapshot.workspace_id,snapshot.risk_id)=(risk.workspace_id,risk.id)
                 ORDER BY snapshot.revision DESC LIMIT 1
             ) snapshot ON TRUE
             WHERE risk.workspace_id=$1 AND risk.id={id}"
        ),
        RecordKind::EvidenceRequest => format!(
            "SELECT request.id AS record_id,
                    CASE WHEN request.control_revision=1 THEN control.title
                         ELSE revision.definition->>'title' END AS title,
                    request.control_id AS control_id,NULL::text AS owner_member_id,
                    FALSE AS accepted,request.assignee_member_id AS assignee_member_id
             FROM control_evidence_requests request
             {PINNED_REQUEST_JOINS}
             WHERE request.workspace_id=$1 AND request.id={id}"
        ),
        RecordKind::Vendor => format!(
            "SELECT v.vendor_id AS record_id,v.name AS title,NULL::bigint AS control_id,
                    NULL::text AS owner_member_id,FALSE AS accepted,NULL::text AS assignee_member_id
             FROM vendor_current v
             WHERE v.workspace_id=$1 AND v.vendor_id={id}"
        ),
    }
}

/// SQL predicate: the `workspace_members` row `m` may read the row `record` of [`record_sql`] for
/// `kind`, by the rules of the record's own routes.
///
/// - A control: every member whose contribution reaches the controls they own reads every control.
/// - A policy or a vendor: program management or approval (external reviewers, who read vendors
///   their engagements select, have their own follow-ups and take no part in comments).
/// - A risk: program management reads every risk; any other internal member the risks they own,
///   and with approval also the risks an acceptance names.
/// - An evidence request: a member who answers assigned work or a participant, when they read
///   every request (an operator) or the request is assigned to them.
pub fn readable_by(kind: RecordKind, m: &str) -> String {
    match kind {
        RecordKind::Control => OWN_CONTROLS.member_sql(m),
        RecordKind::Policy | RecordKind::Vendor => READ_POLICIES.member_sql(m),
        RecordKind::Risk => format!(
            "({manage} OR ({m}.role='operator' AND record.owner_member_id={m}.member_id)
              OR ({approve} AND record.accepted))",
            manage = MANAGE_PROGRAM.member_sql(m),
            approve = APPROVE.member_sql(m),
        ),
        RecordKind::EvidenceRequest => format!(
            "({answers} AND ({own_controls} OR {manage} OR record.assignee_member_id={m}.member_id))",
            answers = ASSIGNED_WORK.or(&[Role::Participant]).member_sql(m),
            own_controls = OWN_CONTROLS.member_sql(m),
            manage = MANAGE_PROGRAM.member_sql(m),
        ),
    }
}

/// SQL predicate: the `workspace_members` row `m` is not a deactivated member.
const NOT_DEACTIVATED: &str = "NOT EXISTS (SELECT 1 FROM workspace_member_profiles profile
    WHERE (profile.workspace_id,profile.member_id)=(m.workspace_id,m.member_id)
      AND profile.deactivated_at IS NOT NULL)";

/// The path of the signed-in page where a record's comments are read.
pub fn link_path(kind: RecordKind, id: i64, control_id: Option<i64>) -> String {
    match (kind, control_id) {
        (RecordKind::Control, _) => format!("/controls/{id}?tab=comments"),
        (RecordKind::Policy, _) => format!("/policies/{id}?tab=comments"),
        (RecordKind::Risk, _) => format!("/risk-register?risk={id}&tab=comments"),
        (RecordKind::Vendor, _) => format!("/vendors?vendor={id}&tab=comments"),
        (RecordKind::EvidenceRequest, Some(control)) => {
            format!("/controls?control={control}&request={id}")
        }
        (RecordKind::EvidenceRequest, None) => "/my-work".to_owned(),
    }
}

/// SQL for My work: the open mentions of the member `$2` in workspace `$1` on records they may
/// still read, as work items. `id` is the comment; `parent_id` names the record as
/// `<kind>:<record ID>`, or for an evidence request `evidence_request:<control ID>:<request ID>`;
/// `detail` is who wrote the comment and its beginning; the member was asked when it was written.
pub fn open_mentions_sql() -> String {
    let branches = RecordKind::ALL
        .into_iter()
        .map(|kind| {
            let parent = match kind {
                RecordKind::EvidenceRequest => {
                    "'evidence_request:'||record.control_id||':'||record.record_id".to_owned()
                }
                _ => format!("'{}:'||record.record_id", kind.as_str()),
            };
            format!(
                "SELECT record.title,{parent} AS parent_id
                 FROM ({record}) record
                 WHERE comment.record_kind='{kind}' AND {readable}",
                kind = kind.as_str(),
                record = record_sql(kind, "comment.record_id"),
                readable = readable_by(kind, "m"),
            )
        })
        .collect::<Vec<_>>()
        .join(" UNION ALL ");
    format!(
        "SELECT comment.id::text AS id,record.parent_id,NULL::int AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,record.title AS title,
                COALESCE(NULLIF((SELECT {name} FROM workspace_member_profiles author
                                 WHERE (author.workspace_id,author.member_id)
                                     =(comment.workspace_id,comment.author_member_id)),'')||': ','')
                    ||CASE WHEN char_length(comment.body)>{EXCERPT_CHARS}
                           THEN left(comment.body,{EXCERPT_CHARS})||'…' ELSE comment.body END AS detail,
                NULL::date AS due_on,(comment.created_at AT TIME ZONE 'UTC')::date AS waiting_since,
                NULL::text AS owner_member_id,NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         FROM record_comment_mentions mention
         JOIN record_comments comment
           ON (comment.workspace_id,comment.id)=(mention.workspace_id,mention.comment_id)
         JOIN workspace_members m ON (m.workspace_id,m.member_id)=(mention.workspace_id,mention.member_id)
         JOIN LATERAL ({branches}) record ON TRUE
         WHERE mention.workspace_id=$1 AND mention.member_id=$2 AND mention.done_at IS NULL",
        name = profile_display_name_sql!("author"),
    )
}

/// The record a comment belongs to, as the member who may read it sees it.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CommentedRecord {
    kind: RecordKind,
    id: String,
    title: String,
    /// The control of an evidence request; null for every other kind.
    #[schema(required = true)]
    control_id: Option<String>,
}

#[derive(FromRow)]
struct RecordRow {
    title: String,
    control_id: Option<i64>,
}

/// The record when `member` may read it; a record they may not read, of another workspace or
/// missing, reads as not found.
async fn readable_record(
    connection: &mut PgConnection,
    member: &Member,
    kind: RecordKind,
    id: i64,
) -> Result<CommentedRecord, AppError> {
    let row = sqlx::query_as::<_, RecordRow>(&format!(
        "SELECT record.title,record.control_id
         FROM ({record}) record
         JOIN workspace_members m ON (m.workspace_id,m.member_id)=($1,$3)
         WHERE {readable}",
        record = record_sql(kind, "$2"),
        readable = readable_by(kind, "m"),
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(CommentedRecord {
        kind,
        id: id.to_string(),
        title: row.title,
        control_id: row.control_id.map(|control| control.to_string()),
    })
}

/// One comment on a record.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Comment {
    id: String,
    author: PersonRef,
    body: String,
    created_at: DateTime<Utc>,
    /// Members the comment mentions, in the order they were named.
    mentions: Vec<PersonRef>,
    /// True when the comment mentions the signed-in member and they have not replied on the
    /// record or marked the mention done since.
    mention_open: bool,
}

impl NamesPeople for Comment {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        std::iter::once(&mut self.author)
            .chain(self.mentions.iter_mut())
            .collect()
    }
}

#[derive(FromRow)]
struct CommentRow {
    id: String,
    author: DbJson<PersonRef>,
    body: String,
    created_at: DateTime<Utc>,
    mentions: DbJson<Vec<PersonRef>>,
    mention_open: bool,
}

impl From<CommentRow> for Comment {
    fn from(row: CommentRow) -> Self {
        Self {
            id: row.id,
            author: row.author.0,
            body: row.body,
            created_at: row.created_at,
            mentions: row.mentions.0,
            mention_open: row.mention_open,
        }
    }
}

/// SQL: the comments of workspace `$1` matching `filter`, as [`CommentRow`]s, with whether each
/// mentions member `$2` openly.
fn comments_sql(filter: &str) -> String {
    format!(
        "SELECT comment.id::text AS id,{author} AS author,comment.body,comment.created_at,
                COALESCE((SELECT jsonb_agg({mentioned} ORDER BY mention.position)
                          FROM record_comment_mentions mention
                          WHERE (mention.workspace_id,mention.comment_id)=(comment.workspace_id,comment.id)),
                         '[]'::jsonb) AS mentions,
                EXISTS (SELECT 1 FROM record_comment_mentions mine
                        WHERE (mine.workspace_id,mine.comment_id,mine.member_id)
                            =(comment.workspace_id,comment.id,$2)
                          AND mine.done_at IS NULL) AS mention_open
         FROM record_comments comment
         WHERE comment.workspace_id=$1 AND {filter}",
        author = person_json("$1", "comment.author_member_id"),
        mentioned = person_json("$1", "mention.member_id"),
    )
}

async fn comment_by_id(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<Comment, AppError> {
    sqlx::query_as::<_, CommentRow>(&comments_sql("comment.id=$3"))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(id)
        .fetch_one(connection)
        .await
        .map(Comment::from)
        .map_err(errors::database_unavailable)
}

/// The members, other than `member`, who may read the record and so may be mentioned, by name.
async fn mentionable(
    connection: &mut PgConnection,
    member: &Member,
    kind: RecordKind,
    id: i64,
) -> Result<Vec<PersonRef>, AppError> {
    let people = sqlx::query_scalar::<_, DbJson<PersonRef>>(&format!(
        "SELECT {person}
         FROM ({record}) record
         JOIN workspace_members m ON m.workspace_id=$1
         WHERE m.member_id<>$3 AND {NOT_DEACTIVATED} AND {readable}
         ORDER BY lower(COALESCE((SELECT {name} FROM workspace_member_profiles p
                                  WHERE (p.workspace_id,p.member_id)=(m.workspace_id,m.member_id)),
                                 m.member_id)),m.member_id",
        person = person_json("$1", "m.member_id"),
        record = record_sql(kind, "$2"),
        readable = readable_by(kind, "m"),
        name = profile_display_name_sql!("p"),
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(people.into_iter().map(|person| person.0).collect())
}

struct Mentionable(Vec<PersonRef>);

impl NamesPeople for Mentionable {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.0.iter_mut().collect()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ThreadQuery {
    record_kind: String,
    record_id: String,
    before: Option<String>,
}

/// The comments on one record, newest first, and who may be mentioned there.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CommentThread {
    access: Member,
    record: CommentedRecord,
    /// Comments on the record, at asOf.
    total: i64,
    /// Up to 30 comments, newest first.
    comments: Vec<Comment>,
    /// Pass as `before` for the next, older page; null on the last page.
    #[schema(required = true)]
    next_before: Option<String>,
    /// Members other than the signed-in member who may read the record, by name: the members a
    /// comment may mention.
    mentionable: Vec<PersonRef>,
}

fn parse_record(kind: &str, id: &str) -> Result<(RecordKind, i64), AppError> {
    Ok((
        RecordKind::parse(kind).ok_or_else(invalid)?,
        positive_id(id)?,
    ))
}

#[utoipa::path(
    get, path = "/api/comments", operation_id = "listRecordComments",
    params(
        ("recordKind" = RecordKind, Query, description = "Kind of the record"),
        ("recordId" = String, Query, description = "ID of the record"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 comments on the record, newest first, and the members who may be mentioned", body = CommentThread),
        (status = 400, description = "Invalid record kind, record ID, or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role refused", body = ApiError),
        (status = 404, description = "Record unavailable in this scope", body = ApiError),
        (status = 500, description = "Comments could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ThreadQuery>, QueryRejection>,
) -> Result<Json<CommentThread>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let (kind, id) = parse_record(&query.record_kind, &query.record_id)?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let record = readable_record(&mut tx, &member, kind, id).await?;
    let mut comments = sqlx::query_as::<_, CommentRow>(&format!(
        "{} ORDER BY comment.id DESC LIMIT $6",
        comments_sql(
            "comment.record_kind=$3 AND comment.record_id=$4 AND ($5::bigint IS NULL OR comment.id<$5)"
        )
    ))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind.as_str())
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(Comment::from)
    .collect::<Vec<_>>();
    let next_before = if comments.len() > PAGE_SIZE {
        comments.truncate(PAGE_SIZE);
        comments.last().map(|comment| comment.id.clone())
    } else {
        None
    };
    let total = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM record_comments
         WHERE workspace_id=$1 AND record_kind=$2 AND record_id=$3",
    )
    .bind(&member.workspace_id)
    .bind(kind.as_str())
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mut mentionable = Mentionable(mentionable(&mut tx, &member, kind, id).await?);
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut comments);
    people::as_seen_by(member.role, std::iter::once(&mut mentionable));
    let Mentionable(mentionable) = mentionable;
    Ok(Json(CommentThread {
        access: member,
        record,
        total,
        comments,
        next_before,
        mentionable,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewComment {
    workspace_id: String,
    member_id: String,
    /// Names this comment: a retry with the same ID and the same content answers the saved
    /// comment instead of adding another.
    request_id: String,
    record_kind: RecordKind,
    record_id: String,
    /// The comment, up to 4,000 characters.
    body: String,
    /// Members the comment mentions, up to 10, each of whom may read the record. The signed-in
    /// member is left out.
    #[serde(default)]
    mention_member_ids: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MentionDone {
    workspace_id: String,
    member_id: String,
}

fn bind_member(member: &Member, workspace_id: &str, member_id: &str) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

/// The mentioned members, each once in the order named, without the author; refuses a malformed
/// ID or more than [`MENTIONS_MAX`].
fn mentioned_ids(member: &Member, ids: &[String]) -> Result<Vec<String>, AppError> {
    let mut seen = BTreeSet::new();
    let mut mentioned = Vec::new();
    for id in ids {
        if !valid_id(id) {
            return Err(invalid());
        }
        if *id != member.member_id && seen.insert(id.as_str()) {
            mentioned.push(id.clone());
        }
    }
    if mentioned.len() > MENTIONS_MAX {
        return Err(invalid());
    }
    Ok(mentioned)
}

#[derive(FromRow)]
struct SavedComment {
    id: i64,
    record_kind: String,
    record_id: i64,
    body: String,
    mentions: Vec<String>,
}

#[utoipa::path(
    post, path = "/api/comments", operation_id = "addRecordComment",
    request_body = NewComment,
    responses(
        (status = 200, description = "The saved comment, for an exact retry", body = Comment),
        (status = 201, description = "Comment added; each mentioned member is asked in My work and notified, and the author's open mentions on the record are done", body = Comment),
        (status = 400, description = "Invalid record, comment, mention, or request ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or role refused", body = ApiError),
        (status = 404, description = "Record unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID already used for another comment (request_id_reused)", body = ApiError),
        (status = 422, description = "A mentioned member may not read the record (mention_not_readable)", body = ApiError),
        (status = 500, description = "The comment could not be saved", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    config: Option<Extension<Arc<Config>>>,
    payload: Result<Json<NewComment>, JsonRejection>,
) -> Result<(StatusCode, Json<Comment>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_member(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let kind = input.record_kind;
    let id = positive_id(&input.record_id)?;
    let body = text(&input.body, BODY_MAX)?;
    let mentions = mentioned_ids(&member, &input.mention_member_ids)?;
    let record = readable_record(&mut tx, &member, kind, id).await?;

    let saved = sqlx::query_as::<_, SavedComment>(
        "SELECT comment.id,comment.record_kind,comment.record_id,comment.body,
                COALESCE(ARRAY(SELECT mention.member_id FROM record_comment_mentions mention
                               WHERE (mention.workspace_id,mention.comment_id)=(comment.workspace_id,comment.id)
                               ORDER BY mention.position),'{}') AS mentions
         FROM record_comments comment
         WHERE comment.workspace_id=$1 AND comment.author_member_id=$2 AND comment.request_id=$3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some(saved) = saved {
        if saved.record_kind != kind.as_str()
            || saved.record_id != id
            || saved.body != body
            || saved.mentions != mentions
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let mut comment = comment_by_id(&mut tx, &member, saved.id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        people::as_seen_by(member.role, std::iter::once(&mut comment));
        return Ok((StatusCode::OK, Json(comment)));
    }

    if !mentions.is_empty() {
        let readers = sqlx::query_scalar::<_, i64>(&format!(
            "SELECT count(*) FROM ({record}) record
             JOIN workspace_members m ON m.workspace_id=$1
             WHERE m.member_id=ANY($3) AND {NOT_DEACTIVATED} AND {readable}",
            record = record_sql(kind, "$2"),
            readable = readable_by(kind, "m"),
        ))
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&mentions)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if readers != mentions.len() as i64 {
            return Err(unprocessable(ErrorCode::MentionNotReadable));
        }
    }

    let comment_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO record_comments
             (workspace_id,record_kind,record_id,author_member_id,request_id,body)
         VALUES ($1,$2,$3,$4,$5,$6)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(kind.as_str())
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(&body)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    // The author answered: their own open mentions on this record are done.
    sqlx::query(
        "UPDATE record_comment_mentions mention SET done_at=statement_timestamp()
         FROM record_comments comment
         WHERE (comment.workspace_id,comment.id)=(mention.workspace_id,mention.comment_id)
           AND mention.workspace_id=$1 AND mention.member_id=$2 AND mention.done_at IS NULL
           AND comment.record_kind=$3 AND comment.record_id=$4",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind.as_str())
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    for (position, mentioned) in mentions.iter().enumerate() {
        sqlx::query(
            "INSERT INTO record_comment_mentions (workspace_id,comment_id,member_id,position)
             VALUES ($1,$2,$3,$4)",
        )
        .bind(&member.workspace_id)
        .bind(comment_id)
        .bind(mentioned)
        .bind(position as i16)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }

    let mut comment = comment_by_id(&mut tx, &member, comment_id).await?;
    if let Some(Extension(config)) = config.as_ref() {
        let control_id = record
            .control_id
            .as_deref()
            .and_then(|control| control.parse().ok());
        let message = Message::Mention {
            comment_id,
            record_kind: kind.as_str().to_owned(),
            record_title: record.title.clone(),
            author_name: Some(comment.author.display_name.clone())
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| "A member".to_owned()),
            link_path: link_path(kind, id, control_id),
        };
        let key = format!("mention:{comment_id}");
        for mentioned in &mentions {
            worker::queue_for(
                &mut tx,
                config,
                &member.workspace_id,
                mentioned,
                &key,
                &message,
                BeforeSetup::default(),
            )
            .await
            .map_err(errors::database_unavailable)?;
        }
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, std::iter::once(&mut comment));
    Ok((StatusCode::CREATED, Json(comment)))
}

#[derive(FromRow)]
struct CommentPlace {
    record_kind: String,
    record_id: i64,
}

#[utoipa::path(
    post, path = "/api/comments/{id}/done", operation_id = "markRecordCommentMentionDone",
    params(("id" = String, Path, description = "Comment ID")),
    request_body = MentionDone,
    responses(
        (status = 200, description = "The signed-in member's mention in the comment is done; the comment as they now see it", body = Comment),
        (status = 400, description = "Invalid comment ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or role refused", body = ApiError),
        (status = 404, description = "Comment unavailable in this scope, or it does not mention the signed-in member", body = ApiError),
        (status = 500, description = "The mention could not be marked done", body = ApiError)
    )
)]
pub async fn done(
    State(state): State<AppState>,
    headers: HeaderMap,
    id: Result<Path<String>, PathRejection>,
    payload: Result<Json<MentionDone>, JsonRejection>,
) -> Result<Json<Comment>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(id) = id.map_err(|_| invalid())?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_member(&member, &input.workspace_id, &input.member_id)?;
    let place = sqlx::query_as::<_, CommentPlace>(
        "SELECT record_kind,record_id FROM record_comments WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let kind = RecordKind::parse(&place.record_kind).ok_or_else(not_found)?;
    readable_record(&mut tx, &member, kind, place.record_id).await?;
    let mentioned = sqlx::query_scalar::<_, bool>(
        "UPDATE record_comment_mentions
         SET done_at=COALESCE(done_at,statement_timestamp())
         WHERE workspace_id=$1 AND comment_id=$2 AND member_id=$3
         RETURNING true",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if mentioned.is_none() {
        return Err(not_found());
    }
    let mut comment = comment_by_id(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, std::iter::once(&mut comment));
    Ok(Json(comment))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::Preset;

    fn member(id: &str) -> Member {
        Member::new("ws", id, Role::Operator, &[Preset::ComplianceManager])
    }

    #[test]
    fn mentions_are_unique_and_leave_out_the_author() {
        let author = member("ayse");
        let ids = ["ali", "ayse", "ali", "zeynep"].map(str::to_owned);
        assert_eq!(
            mentioned_ids(&author, &ids).unwrap(),
            vec!["ali".to_owned(), "zeynep".to_owned()]
        );
    }

    #[test]
    fn mentions_refuse_a_malformed_id_or_too_many_members() {
        let author = member("ayse");
        assert!(mentioned_ids(&author, &["".to_owned()]).is_err());
        let many: Vec<String> = (0..=MENTIONS_MAX).map(|n| format!("m{n}")).collect();
        assert!(mentioned_ids(&author, &many).is_err());
        assert!(mentioned_ids(&author, &many[..MENTIONS_MAX]).is_ok());
    }

    #[test]
    fn every_kind_parses_from_its_wire_name() {
        for kind in RecordKind::ALL {
            assert_eq!(RecordKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(RecordKind::parse("check"), None);
    }

    #[test]
    fn links_open_the_comments_of_each_kind() {
        assert_eq!(
            link_path(RecordKind::Control, 7, None),
            "/controls/7?tab=comments"
        );
        assert_eq!(
            link_path(RecordKind::EvidenceRequest, 9, Some(7)),
            "/controls?control=7&request=9"
        );
        assert_eq!(
            link_path(RecordKind::Risk, 3, None),
            "/risk-register?risk=3&tab=comments"
        );
    }
}
