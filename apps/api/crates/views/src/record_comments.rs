//! Comments on records (IAN-233): a discussion on a control, policy, risk, evidence request,
//! vendor or test. Every internal member or participant who may read the record reads its
//! comments and may add one; a reviewer reads them, without taking part, on a vendor their open
//! engagement selects, and that read is recorded like their read of the vendor. A reviewer does not
//! read a test's comments: they cover the whole rule, while a reviewer reads its results one shared
//! result at a time. A top-level comment opens a thread and replies answer it; a thread is
//! resolved and reopened as a whole, stays readable when resolved, and records who resolved it and
//! when. A comment can mention members who may take part, and each open mention is work in the
//! mentioned member's My work until they reply on the record, mark it done, or the thread is
//! resolved. A mention is also sent to the mentioned member through the per-member notification
//! channels, without the comment. Its author can edit a comment while its thread is open, and
//! delete it: a deleted comment keeps its place while replies stand under it, without its text, and
//! its mentions no longer ask anyone. Its author can attach files to a comment while its thread is
//! open; they are kept in private document storage like evidence files, read by whoever reads the
//! comment, and go with the comment when it is deleted. Adding, editing and deleting a comment,
//! resolving and reopening a thread are workspace activity, recorded without the comment.
//!
//! Who may read a record is one SQL predicate per kind ([`readable_by`]), built from the same
//! permission matrix the record's own routes use, so the caller's check, the mentionable members,
//! the mention check, the open thread counts and My work all answer the same.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, LazyLock},
};

use axum::{
    Extension, Json,
    body::Body,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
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
    evidence_documents::{self, Received, settings::DocumentLimits},
    notifications::{
        config::Config,
        message::Message,
        worker::{self, BeforeSetup},
    },
    people::{self, NamesPeople, PersonRef, person_json, profile_display_name_sql},
    route_guard::{
        APPROVE, ASSIGNED_WORK, Admits, Internal, MANAGE_PROGRAM, OWN_CONTROLS, READ_POLICIES,
        READ_TESTS,
    },
    test_catalog::SHIPPED,
    valid_id,
    validation::{positive_id, text},
    vendors::{self, selected_for},
};

/// Longest comment, in Unicode scalar values.
pub const BODY_MAX: usize = 4000;
/// Most members one comment may mention.
pub const MENTIONS_MAX: usize = 10;
/// Comments in one page, newest first.
const PAGE_SIZE: usize = 30;
/// Characters of a comment My work shows as what is asked.
const EXCERPT_CHARS: i32 = 140;

/// Who may write comments at all: every internal member, and participants (who read the evidence
/// requests assigned to them). Each record is then checked by [`readable_by`].
pub const COMMENTERS: Admits = Admits {
    internal: Internal::Anyone,
    external: &[Role::Participant],
};

/// Who may read comments at all: the members who may write them, and reviewers, who read the
/// comments on the vendors their open engagements select and take no part.
pub const COMMENT_READERS: Admits = Admits {
    internal: Internal::Anyone,
    external: &[Role::Participant, Role::Reviewer],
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
    Test,
}

impl RecordKind {
    pub const ALL: [Self; 6] = [
        Self::Control,
        Self::Policy,
        Self::Risk,
        Self::EvidenceRequest,
        Self::Vendor,
        Self::Test,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Policy => "policy",
            Self::Risk => "risk",
            Self::EvidenceRequest => "evidence_request",
            Self::Vendor => "vendor",
            Self::Test => "test",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == value)
    }

    /// The record's ID as stored: the decimal ID of a register record, the rule ID of a test.
    /// Refuses a malformed ID; whether the record exists is [`record_sql`]'s answer.
    fn record_id(self, id: &str) -> Result<String, AppError> {
        match self {
            Self::Test if valid_rule_id(id) => Ok(id.to_owned()),
            Self::Test => Err(invalid()),
            _ => positive_id(id).map(|id| id.to_string()),
        }
    }
}

/// A test's rule ID as the catalogue writes one, such as `github.change-approval`.
fn valid_rule_id(id: &str) -> bool {
    id.len() <= 128
        && id.starts_with(|first: char| first.is_ascii_alphanumeric())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
}

/// SQL: the shipped test catalogue as rows of `test_rule(rule_id,title)`, the catalogue every
/// workspace reads.
static TEST_RULES: LazyLock<String> = LazyLock::new(|| {
    let literal = |value: &str| format!("'{}'", value.replace('\'', "''"));
    let rows = SHIPPED
        .iter()
        .map(|entry| format!("({},{})", literal(entry.rule.id), literal(entry.rule.title)))
        .collect::<Vec<_>>()
        .join(",");
    format!("(VALUES {rows}) test_rule(rule_id,title)")
});

/// SQL: the text record ID `id` (a SQL expression) as the bigint ID of a register record, or NULL
/// when it is not one.
fn numeric(id: &str) -> String {
    format!("(CASE WHEN {id} ~ '^[1-9][0-9]{{0,17}}$' THEN {id}::bigint END)")
}

/// SQL: the record of `kind` whose text ID is the SQL expression `id`, in workspace `$1`, as one
/// row of `record_id`, `title`, `control_id` (the control of an evidence request),
/// `owner_member_id` and `accepted` (a risk's current owner and whether an acceptance names it) and
/// `assignee_member_id` (an evidence request's assignee). No row when there is no such record.
pub fn record_sql(kind: RecordKind, id: &str) -> String {
    let number = numeric(id);
    match kind {
        RecordKind::Control => format!(
            "SELECT c.id AS record_id,COALESCE(latest.definition->>'title',c.title) AS title,
                    NULL::bigint AS control_id,NULL::text AS owner_member_id,FALSE AS accepted,
                    NULL::text AS assignee_member_id
             FROM program_controls c {LATEST_CONTROL_REVISION}
             WHERE c.workspace_id=$1 AND c.id={number}"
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
             WHERE policy.workspace_id=$1 AND policy.id={number}"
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
             WHERE risk.workspace_id=$1 AND risk.id={number}"
        ),
        RecordKind::EvidenceRequest => format!(
            "SELECT request.id AS record_id,
                    CASE WHEN request.control_revision=1 THEN control.title
                         ELSE revision.definition->>'title' END AS title,
                    request.control_id AS control_id,NULL::text AS owner_member_id,
                    FALSE AS accepted,request.assignee_member_id AS assignee_member_id
             FROM control_evidence_requests request
             {PINNED_REQUEST_JOINS}
             WHERE request.workspace_id=$1 AND request.id={number}"
        ),
        RecordKind::Vendor => format!(
            "SELECT v.vendor_id AS record_id,v.name AS title,NULL::bigint AS control_id,
                    NULL::text AS owner_member_id,FALSE AS accepted,NULL::text AS assignee_member_id
             FROM vendor_current v
             WHERE v.workspace_id=$1 AND v.vendor_id={number}"
        ),
        RecordKind::Test => format!(
            "SELECT test_rule.rule_id AS record_id,test_rule.title AS title,NULL::bigint AS control_id,
                    NULL::text AS owner_member_id,FALSE AS accepted,NULL::text AS assignee_member_id
             FROM {rules}
             WHERE test_rule.rule_id={id}",
            rules = *TEST_RULES,
        ),
    }
}

/// SQL predicate: the `workspace_members` row `m` may read the row `record` of [`record_sql`] for
/// `kind`, by the rules of the record's own routes.
///
/// - A control: every member whose contribution reaches the controls they own reads every control.
/// - A policy: program management or approval.
/// - A vendor: program management or approval, and a reviewer when an open engagement of theirs
///   selects the vendor.
/// - A risk: program management reads every risk; any other internal member the risks they own,
///   and with approval also the risks an acceptance names.
/// - An evidence request: a member who answers assigned work or a participant, when they read
///   every request (an operator) or the request is assigned to them.
/// - A test: contribution that reads every control or test settings. A reviewer reads none: a
///   test's comments cover the whole rule, and a reviewer reads one shared result at a time.
pub fn readable_by(kind: RecordKind, m: &str) -> String {
    match kind {
        RecordKind::Control => OWN_CONTROLS.member_sql(m),
        RecordKind::Policy => READ_POLICIES.member_sql(m),
        RecordKind::Vendor => format!(
            "({internal} OR ({m}.role='reviewer' AND EXISTS (
                 SELECT 1 FROM (SELECT {m}.workspace_id AS workspace_id,record.record_id AS vendor_id) v
                 WHERE {selected})))",
            internal = READ_POLICIES.member_sql(m),
            selected = selected_for(&format!("{m}.member_id")),
        ),
        RecordKind::Test => Admits {
            internal: READ_TESTS.internal,
            external: &[],
        }
        .member_sql(m),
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

/// SQL predicate: the `workspace_members` row `m` may read the row `record` of [`record_sql`] for
/// `kind` and take part in its discussion: write, be mentioned, resolve and reopen.
pub fn takes_part(kind: RecordKind, m: &str) -> String {
    format!(
        "({} AND {})",
        readable_by(kind, m),
        COMMENTERS.member_sql(m)
    )
}

/// SQL predicate: the thread the `record_comments` row `comment` belongs to is resolved.
const THREAD_RESOLVED: &str = "EXISTS (SELECT 1 FROM record_comments root
    WHERE (root.workspace_id,root.id)=(comment.workspace_id,COALESCE(comment.reply_to_id,comment.id))
      AND root.resolved_at IS NOT NULL)";

/// SQL predicate: the `record_comments` row `comment` still shows: it is not deleted, or it opens a
/// thread that has a reply that is not deleted.
const SHOWN: &str = "(comment.deleted_at IS NULL OR (comment.reply_to_id IS NULL AND EXISTS (
    SELECT 1 FROM record_comments reply
    WHERE (reply.workspace_id,reply.reply_to_id)=(comment.workspace_id,comment.id)
      AND reply.deleted_at IS NULL)))";

/// SQL predicate: the `workspace_members` row `m` is not a deactivated member.
const NOT_DEACTIVATED: &str = "NOT EXISTS (SELECT 1 FROM workspace_member_profiles profile
    WHERE (profile.workspace_id,profile.member_id)=(m.workspace_id,m.member_id)
      AND profile.deactivated_at IS NOT NULL)";

/// The path of the signed-in page where a record's comments are read.
pub fn link_path(kind: RecordKind, id: &str, control_id: Option<i64>) -> String {
    match (kind, control_id) {
        (RecordKind::Control, _) => format!("/controls/{id}?tab=comments"),
        (RecordKind::Policy, _) => format!("/policies/{id}?tab=comments"),
        (RecordKind::Risk, _) => format!("/risk-register?risk={id}&tab=comments"),
        (RecordKind::Vendor, _) => format!("/vendors?vendor={id}&tab=comments"),
        (RecordKind::Test, _) => format!("/tests?rule={id}&tab=comments"),
        (RecordKind::EvidenceRequest, Some(control)) => {
            format!("/controls?control={control}&request={id}")
        }
        (RecordKind::EvidenceRequest, None) => "/my-work".to_owned(),
    }
}

/// SQL for My work: the open mentions of the member `$2` in workspace `$1`, in threads that are not
/// resolved, on records they may still take part in, as work items. `id` is the comment;
/// `parent_id` names the record as `<kind>:<record ID>`, or for an evidence request
/// `evidence_request:<control ID>:<request ID>`; `detail` is who wrote the comment and its
/// beginning; the member was asked when it was written.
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
                 WHERE comment.record_kind='{kind}' AND {takes_part}",
                kind = kind.as_str(),
                record = record_sql(kind, "comment.record_id"),
                takes_part = takes_part(kind, "m"),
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
         WHERE mention.workspace_id=$1 AND mention.member_id=$2 AND mention.done_at IS NULL
           AND NOT {THREAD_RESOLVED}",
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
    id: &str,
) -> Result<CommentedRecord, AppError> {
    let row = sqlx::query_as::<_, RecordRow>(sqlx::AssertSqlSafe(format!(
        "SELECT record.title,record.control_id
         FROM ({record}) record
         JOIN workspace_members m ON (m.workspace_id,m.member_id)=($1,$3)
         WHERE {readable}",
        record = record_sql(kind, "$2"),
        readable = readable_by(kind, "m"),
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok(CommentedRecord {
        kind,
        id: id.to_owned(),
        title: row.title,
        control_id: row.control_id.map(|control| control.to_string()),
    })
}

/// One comment on a record.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Comment {
    id: String,
    /// The comment that opened the thread this comment replies to; null for a comment that opens a
    /// thread.
    #[schema(required = true)]
    reply_to_id: Option<String>,
    author: PersonRef,
    body: String,
    created_at: DateTime<Utc>,
    /// When its author last edited it; null when it was never edited.
    #[schema(required = true)]
    edited_at: Option<DateTime<Utc>>,
    /// True when its author deleted it: it stays only to hold the replies under it, and its body is
    /// empty.
    deleted: bool,
    /// Members the comment mentions, in the order they were named.
    mentions: Vec<PersonRef>,
    /// True when the comment mentions the signed-in member, its thread is not resolved, and they
    /// have not replied on the record or marked the mention done since.
    mention_open: bool,
    /// Files its author attached, in the order they were added.
    files: Vec<CommentFile>,
}

/// A file attached to a comment, kept in private document storage.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct CommentFile {
    id: String,
    file_name: String,
    content_type: String,
    size_bytes: i64,
}

impl NamesPeople for Comment {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        std::iter::once(&mut self.author)
            .chain(self.mentions.iter_mut())
            .collect()
    }
}

/// Who resolved a thread, and when.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Resolution {
    by: PersonRef,
    at: DateTime<Utc>,
}

/// A thread: the comment that opened it and its replies. A resolved thread stays readable.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CommentThread {
    comment: Comment,
    /// Replies, oldest first.
    replies: Vec<Comment>,
    /// Who resolved the thread and when; null while it is open.
    #[schema(required = true)]
    resolution: Option<Resolution>,
}

impl NamesPeople for CommentThread {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = self.comment.people();
        for reply in &mut self.replies {
            people.extend(reply.people());
        }
        if let Some(resolution) = &mut self.resolution {
            people.push(&mut resolution.by);
        }
        people
    }
}

#[derive(FromRow)]
struct CommentRow {
    id: String,
    reply_to_id: Option<String>,
    author: DbJson<PersonRef>,
    body: String,
    created_at: DateTime<Utc>,
    edited_at: Option<DateTime<Utc>>,
    deleted: bool,
    mentions: DbJson<Vec<PersonRef>>,
    mention_open: bool,
    files: DbJson<Vec<CommentFile>>,
    resolved_at: Option<DateTime<Utc>>,
    resolved_by: Option<DbJson<PersonRef>>,
}

impl CommentRow {
    fn resolution(&self) -> Option<Resolution> {
        match (&self.resolved_by, self.resolved_at) {
            (Some(by), Some(at)) => Some(Resolution {
                by: by.0.clone(),
                at,
            }),
            _ => None,
        }
    }
}

impl From<CommentRow> for Comment {
    fn from(row: CommentRow) -> Self {
        Self {
            id: row.id,
            reply_to_id: row.reply_to_id,
            author: row.author.0,
            body: row.body,
            created_at: row.created_at,
            edited_at: row.edited_at,
            deleted: row.deleted,
            mentions: row.mentions.0,
            mention_open: row.mention_open,
            files: row.files.0,
        }
    }
}

/// SQL: the comments of workspace `$1` matching `filter`, as [`CommentRow`]s, with whether each
/// mentions member `$2` openly.
fn comments_sql(filter: &str) -> String {
    format!(
        "SELECT comment.id::text AS id,comment.reply_to_id::text AS reply_to_id,{author} AS author,
                comment.body,comment.created_at,comment.edited_at,
                comment.deleted_at IS NOT NULL AS deleted,
                COALESCE((SELECT jsonb_agg({mentioned} ORDER BY mention.position)
                          FROM record_comment_mentions mention
                          WHERE (mention.workspace_id,mention.comment_id)=(comment.workspace_id,comment.id)),
                         '[]'::jsonb) AS mentions,
                EXISTS (SELECT 1 FROM record_comment_mentions mine
                        WHERE (mine.workspace_id,mine.comment_id,mine.member_id)
                            =(comment.workspace_id,comment.id,$2)
                          AND mine.done_at IS NULL)
                    AND NOT {THREAD_RESOLVED} AS mention_open,
                COALESCE((SELECT jsonb_agg(jsonb_build_object('id',file.id::text,'fileName',file.file_name,
                                                              'contentType',file.content_type,
                                                              'sizeBytes',file.size_bytes)
                                           ORDER BY file.id)
                          FROM record_comment_files file
                          WHERE (file.workspace_id,file.comment_id)=(comment.workspace_id,comment.id)),
                         '[]'::jsonb) AS files,
                comment.resolved_at,{resolver} AS resolved_by
         FROM record_comments comment
         WHERE comment.workspace_id=$1 AND {filter}",
        author = person_json("$1", "comment.author_member_id"),
        mentioned = person_json("$1", "mention.member_id"),
        resolver = person_json("$1", "comment.resolved_by_member_id"),
    )
}

async fn comment_by_id(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<Comment, AppError> {
    sqlx::query_as::<_, CommentRow>(sqlx::AssertSqlSafe(&(comments_sql("comment.id=$3"))[..]))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(id)
        .fetch_one(connection)
        .await
        .map(Comment::from)
        .map_err(errors::database_unavailable)
}

/// The threads opened by the comments `roots` (newest first), each with its replies, oldest first.
async fn threads_of(
    connection: &mut PgConnection,
    member: &Member,
    roots: Vec<CommentRow>,
) -> Result<Vec<CommentThread>, AppError> {
    let ids: Vec<i64> = roots
        .iter()
        .filter_map(|root| root.id.parse().ok())
        .collect();
    let mut replies: BTreeMap<String, Vec<Comment>> = BTreeMap::new();
    if !ids.is_empty() {
        let rows = sqlx::query_as::<_, CommentRow>(sqlx::AssertSqlSafe(format!(
            "{} ORDER BY comment.id",
            comments_sql("comment.reply_to_id=ANY($3) AND comment.deleted_at IS NULL")
        )))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&ids)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;
        for row in rows {
            if let Some(root) = row.reply_to_id.clone() {
                replies.entry(root).or_default().push(Comment::from(row));
            }
        }
    }
    Ok(roots
        .into_iter()
        .map(|root| {
            let resolution = root.resolution();
            let replies = replies.remove(&root.id).unwrap_or_default();
            CommentThread {
                comment: Comment::from(root),
                replies,
                resolution,
            }
        })
        .collect())
}

/// The thread the top-level comment `id` opened.
async fn thread_by_id(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<CommentThread, AppError> {
    let root =
        sqlx::query_as::<_, CommentRow>(sqlx::AssertSqlSafe(&(comments_sql("comment.id=$3"))[..]))
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .bind(id)
            .fetch_one(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
    threads_of(connection, member, vec![root])
        .await?
        .pop()
        .ok_or_else(not_found)
}

/// The members, other than `member`, who may take part in the record's discussion and so may be
/// mentioned, by name.
async fn mentionable(
    connection: &mut PgConnection,
    member: &Member,
    kind: RecordKind,
    id: &str,
) -> Result<Vec<PersonRef>, AppError> {
    let people = sqlx::query_scalar::<_, DbJson<PersonRef>>(sqlx::AssertSqlSafe(format!(
        "SELECT {person}
         FROM ({record}) record
         JOIN workspace_members m ON m.workspace_id=$1
         WHERE m.member_id<>$3 AND {NOT_DEACTIVATED} AND {takes_part}
         ORDER BY lower(COALESCE((SELECT {name} FROM workspace_member_profiles p
                                  WHERE (p.workspace_id,p.member_id)=(m.workspace_id,m.member_id)),
                                 m.member_id)),m.member_id",
        person = person_json("$1", "m.member_id"),
        record = record_sql(kind, "$2"),
        takes_part = takes_part(kind, "m"),
        name = profile_display_name_sql!("p"),
    )))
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

/// The threads on one record, newest first, and who may be mentioned there.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordComments {
    access: Member,
    record: CommentedRecord,
    /// Comments on the record, replies included, at asOf.
    total: i64,
    /// Threads on the record that are not resolved.
    open_threads: i64,
    /// Up to 30 threads, newest first, each with every reply.
    threads: Vec<CommentThread>,
    /// Pass as `before` for the next, older page; null on the last page.
    #[schema(required = true)]
    next_before: Option<String>,
    /// Members other than the signed-in member who may take part in the record's discussion, by
    /// name: the members a comment may mention.
    mentionable: Vec<PersonRef>,
    /// Whether the signed-in member may comment, reply, resolve and reopen here; a reviewer reads
    /// only.
    can_comment: bool,
    /// What a comment's file may be; null when private document storage is not set up, so no file
    /// can be attached.
    #[schema(required = true)]
    file_limits: Option<DocumentLimits>,
}

fn parse_record(kind: &str, id: &str) -> Result<(RecordKind, String), AppError> {
    let kind = RecordKind::parse(kind).ok_or_else(invalid)?;
    Ok((kind, kind.record_id(id)?))
}

#[utoipa::path(
    get, path = "/api/comments", operation_id = "listRecordComments",
    params(
        ("recordKind" = RecordKind, Query, description = "Kind of the record"),
        ("recordId" = String, Query, description = "ID of the record: the rule ID of a test"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 threads on the record, newest first, each with its replies, and the members who may be mentioned", body = RecordComments),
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
    limits: Option<Extension<DocumentLimits>>,
) -> Result<Json<RecordComments>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let (kind, id) = parse_record(&query.record_kind, &query.record_id)?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let record = readable_record(&mut tx, &member, kind, &id).await?;
    if kind == RecordKind::Vendor {
        let vendor = id.parse().map_err(|_| invalid())?;
        vendors::record_reviewer_comments_read(&mut tx, &member, vendor).await?;
    }
    let mut roots = sqlx::query_as::<_, CommentRow>(sqlx::AssertSqlSafe(format!(
        "{} ORDER BY comment.id DESC LIMIT $6",
        comments_sql(&format!(
            "comment.record_kind=$3 AND comment.record_id=$4 AND comment.reply_to_id IS NULL
                 AND {SHOWN} AND ($5::bigint IS NULL OR comment.id<$5)"
        ))
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind.as_str())
    .bind(&id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if roots.len() > PAGE_SIZE {
        roots.truncate(PAGE_SIZE);
        roots.last().map(|root| root.id.clone())
    } else {
        None
    };
    let mut threads = threads_of(&mut tx, &member, roots).await?;
    let (total, open_threads) = sqlx::query_as::<_, (i64, i64)>(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FILTER (WHERE comment.deleted_at IS NULL),
                count(*) FILTER (WHERE comment.reply_to_id IS NULL AND comment.resolved_at IS NULL
                                   AND {SHOWN})
         FROM record_comments comment
         WHERE comment.workspace_id=$1 AND comment.record_kind=$2 AND comment.record_id=$3"
    )))
    .bind(&member.workspace_id)
    .bind(kind.as_str())
    .bind(&id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let can_comment = COMMENTERS.admits(&member);
    let mut mentionable = Mentionable(if can_comment {
        mentionable(&mut tx, &member, kind, &id).await?
    } else {
        Vec::new()
    });
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut threads);
    people::as_seen_by(member.role, std::iter::once(&mut mentionable));
    let Mentionable(mentionable) = mentionable;
    Ok(Json(RecordComments {
        access: member,
        record,
        total,
        open_threads,
        threads,
        next_before,
        mentionable,
        can_comment,
        file_limits: evidence_documents::offered(&state, limits),
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenThreadsQuery {
    record_kind: String,
}

/// How many threads on one record are not resolved.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OpenThreadCount {
    record_id: String,
    open_threads: i64,
}

/// The records of one kind that have threads that are not resolved, among those the signed-in
/// member may read.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OpenThreadCounts {
    access: Member,
    record_kind: RecordKind,
    /// Every record of the kind with at least one open thread that the member may read, by ID; a
    /// record that is not listed has none.
    records: Vec<OpenThreadCount>,
}

#[utoipa::path(
    get, path = "/api/comments/open-threads", operation_id = "countOpenCommentThreads",
    params(("recordKind" = RecordKind, Query, description = "Kind of the records")),
    responses(
        (status = 200, description = "The records of the kind with threads that are not resolved, among those the member may read, with how many each has", body = OpenThreadCounts),
        (status = 400, description = "Invalid record kind", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role refused", body = ApiError),
        (status = 500, description = "The counts could not be read", body = ApiError)
    )
)]
pub async fn open_threads(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<OpenThreadsQuery>, QueryRejection>,
) -> Result<Json<OpenThreadCounts>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let kind = RecordKind::parse(&query.record_kind).ok_or_else(invalid)?;
    let records = sqlx::query_as::<_, (String, i64)>(sqlx::AssertSqlSafe(format!(
        "SELECT comment.record_id,count(*)
         FROM record_comments comment
         JOIN workspace_members m ON (m.workspace_id,m.member_id)=($1,$2)
         JOIN LATERAL ({record}) record ON TRUE
         WHERE comment.workspace_id=$1 AND comment.record_kind=$3
           AND comment.reply_to_id IS NULL AND comment.resolved_at IS NULL AND {SHOWN}
           AND {readable}
         GROUP BY comment.record_id
         ORDER BY comment.record_id",
        record = record_sql(kind, "comment.record_id"),
        readable = readable_by(kind, "m"),
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind.as_str())
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(|(record_id, open_threads)| OpenThreadCount {
        record_id,
        open_threads,
    })
    .collect();
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(OpenThreadCounts {
        access: member,
        record_kind: kind,
        records,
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
    /// The record's ID: the rule ID of a test.
    record_id: String,
    /// The comment that opened the thread this comment replies to, on the same record; leave it out
    /// to open a thread. A resolved thread takes no reply until it is reopened.
    #[serde(default)]
    reply_to_id: Option<String>,
    /// The comment, up to 4,000 characters.
    body: String,
    /// Members the comment mentions, up to 10, each of whom may take part in the record's
    /// discussion. The signed-in member is left out.
    #[serde(default)]
    mention_member_ids: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MentionDone {
    workspace_id: String,
    member_id: String,
}

/// Resolves or reopens a thread as the signed-in member.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ThreadResolutionChange {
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

/// Activity a comment route records. The comment's text is never recorded.
#[derive(Clone, Copy)]
enum CommentActivity {
    Added,
    Edited,
    Deleted,
    ThreadResolved,
    ThreadReopened,
}

impl CommentActivity {
    const fn kind(self) -> &'static str {
        match self {
            Self::Added => "record_comment_added",
            Self::Edited => "record_comment_edited",
            Self::Deleted => "record_comment_deleted",
            Self::ThreadResolved => "record_comment_thread_resolved",
            Self::ThreadReopened => "record_comment_thread_reopened",
        }
    }
}

async fn record_activity(
    connection: &mut PgConnection,
    member: &Member,
    activity: CommentActivity,
    comment_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,record_comment_id)
         VALUES ($1,$2,$3,$4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(activity.kind())
    .bind(comment_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

#[derive(FromRow)]
struct SavedComment {
    id: i64,
    record_kind: String,
    record_id: String,
    reply_to_id: Option<i64>,
    body: String,
    mentions: Vec<String>,
}

#[derive(FromRow)]
struct ThreadRoot {
    is_root: bool,
    resolved: bool,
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
        (status = 404, description = "Record unavailable in this scope, or the comment replied to does not open a thread on it", body = ApiError),
        (status = 409, description = "Request ID already used for another comment (request_id_reused), or the thread replied to is resolved (comment_thread_resolved)", body = ApiError),
        (status = 422, description = "A mentioned member may not take part in the record's discussion (mention_not_readable)", body = ApiError),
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
    let id = kind.record_id(&input.record_id)?;
    let reply_to = input.reply_to_id.as_deref().map(positive_id).transpose()?;
    let body = text(&input.body, BODY_MAX)?;
    let mentions = mentioned_ids(&member, &input.mention_member_ids)?;
    let record = readable_record(&mut tx, &member, kind, &id).await?;

    let saved = sqlx::query_as::<_, SavedComment>(
        "SELECT comment.id,comment.record_kind,comment.record_id,comment.reply_to_id,comment.body,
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
            || saved.reply_to_id != reply_to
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

    if let Some(reply_to) = reply_to {
        // Held until the reply is saved, so a thread is not resolved under it.
        let root = sqlx::query_as::<_, ThreadRoot>(sqlx::AssertSqlSafe(format!(
            "SELECT comment.reply_to_id IS NULL AS is_root,
                    comment.resolved_at IS NOT NULL AS resolved
             FROM record_comments comment
             WHERE comment.workspace_id=$1 AND comment.id=$2 AND comment.record_kind=$3
               AND comment.record_id=$4 AND {SHOWN}
             FOR SHARE OF comment"
        )))
        .bind(&member.workspace_id)
        .bind(reply_to)
        .bind(kind.as_str())
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .filter(|root| root.is_root)
        .ok_or_else(not_found)?;
        if root.resolved {
            return Err(conflict(ErrorCode::CommentThreadResolved));
        }
    }

    if !mentions.is_empty() {
        let readers = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM ({record}) record
             JOIN workspace_members m ON m.workspace_id=$1
             WHERE m.member_id=ANY($3) AND {NOT_DEACTIVATED} AND {takes_part}",
            record = record_sql(kind, "$2"),
            takes_part = takes_part(kind, "m"),
        )))
        .bind(&member.workspace_id)
        .bind(&id)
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
             (workspace_id,record_kind,record_id,reply_to_id,author_member_id,request_id,body)
         VALUES ($1,$2,$3,$4,$5,$6,$7)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(kind.as_str())
    .bind(&id)
    .bind(reply_to)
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
    .bind(&id)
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
    record_activity(&mut tx, &member, CommentActivity::Added, comment_id).await?;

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
            link_path: link_path(kind, &id, control_id),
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
    record_id: String,
    reply_to_id: Option<i64>,
}

/// The record kind and ID of comment `id` when `member` may read its record, locked against a
/// concurrent change of its thread; not found otherwise.
async fn readable_comment(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<CommentPlace, AppError> {
    let place = sqlx::query_as::<_, CommentPlace>(
        "SELECT record_kind,record_id,reply_to_id FROM record_comments
         WHERE workspace_id=$1 AND id=$2
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let kind = RecordKind::parse(&place.record_kind).ok_or_else(not_found)?;
    readable_record(connection, member, kind, &place.record_id).await?;
    Ok(place)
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
    readable_comment(&mut tx, &member, id).await?;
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

/// Resolves (`resolve`) or reopens the thread that comment `id` opened, recording the change as
/// activity when it changes anything, and answers the thread as it now stands.
async fn change_resolution(
    state: &AppState,
    headers: &HeaderMap,
    id: Result<Path<String>, PathRejection>,
    payload: Result<Json<ThreadResolutionChange>, JsonRejection>,
    resolve: bool,
) -> Result<Json<CommentThread>, AppError> {
    let (mut tx, member) = access::guard(state, headers).await?;
    let Path(id) = id.map_err(|_| invalid())?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_member(&member, &input.workspace_id, &input.member_id)?;
    let place = readable_comment(&mut tx, &member, id).await?;
    if place.reply_to_id.is_some() {
        return Err(not_found());
    }
    let changed = if resolve {
        sqlx::query_scalar::<_, i64>(
            "UPDATE record_comments
             SET resolved_at=statement_timestamp(),resolved_by_member_id=$3
             WHERE workspace_id=$1 AND id=$2 AND resolved_at IS NULL
             RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&member.member_id)
    } else {
        sqlx::query_scalar::<_, i64>(
            "UPDATE record_comments SET resolved_at=NULL,resolved_by_member_id=NULL
             WHERE workspace_id=$1 AND id=$2 AND resolved_at IS NOT NULL
             RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(id)
    }
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if changed.is_some() {
        let activity = if resolve {
            CommentActivity::ThreadResolved
        } else {
            CommentActivity::ThreadReopened
        };
        record_activity(&mut tx, &member, activity, id).await?;
    }
    let mut thread = thread_by_id(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, std::iter::once(&mut thread));
    Ok(Json(thread))
}

#[utoipa::path(
    post, path = "/api/comments/{id}/resolve", operation_id = "resolveRecordCommentThread",
    params(("id" = String, Path, description = "ID of the comment that opened the thread")),
    request_body = ThreadResolutionChange,
    responses(
        (status = 200, description = "The thread is resolved, by the signed-in member unless it already was; it stays readable and asks no one in My work", body = CommentThread),
        (status = 400, description = "Invalid comment ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or role refused", body = ApiError),
        (status = 404, description = "Comment unavailable in this scope, or it replies in a thread", body = ApiError),
        (status = 500, description = "The thread could not be resolved", body = ApiError)
    )
)]
pub async fn resolve(
    State(state): State<AppState>,
    headers: HeaderMap,
    id: Result<Path<String>, PathRejection>,
    payload: Result<Json<ThreadResolutionChange>, JsonRejection>,
) -> Result<Json<CommentThread>, AppError> {
    change_resolution(&state, &headers, id, payload, true).await
}

#[utoipa::path(
    post, path = "/api/comments/{id}/reopen", operation_id = "reopenRecordCommentThread",
    params(("id" = String, Path, description = "ID of the comment that opened the thread")),
    request_body = ThreadResolutionChange,
    responses(
        (status = 200, description = "The thread is open again and takes replies", body = CommentThread),
        (status = 400, description = "Invalid comment ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or role refused", body = ApiError),
        (status = 404, description = "Comment unavailable in this scope, or it replies in a thread", body = ApiError),
        (status = 500, description = "The thread could not be reopened", body = ApiError)
    )
)]
pub async fn reopen(
    State(state): State<AppState>,
    headers: HeaderMap,
    id: Result<Path<String>, PathRejection>,
    payload: Result<Json<ThreadResolutionChange>, JsonRejection>,
) -> Result<Json<CommentThread>, AppError> {
    change_resolution(&state, &headers, id, payload, false).await
}

/// Changes the text of a comment the signed-in member wrote.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommentEdit {
    workspace_id: String,
    member_id: String,
    /// The comment's new text, up to 4,000 characters. Its mentions stay as they were.
    body: String,
}

/// Deletes a comment the signed-in member wrote.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommentDeletion {
    workspace_id: String,
    member_id: String,
}

#[derive(FromRow)]
struct OwnComment {
    body: String,
    deleted: bool,
    thread_resolved: bool,
}

/// Comment `id` when the signed-in member wrote it and may still read its record, locked for the
/// change; not found otherwise, as for a comment of another workspace.
async fn own_comment(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<OwnComment, AppError> {
    readable_comment(&mut *connection, member, id).await?;
    // Held until the change is saved, so the thread is not resolved under it.
    sqlx::query(
        "SELECT 1 FROM record_comments comment
         JOIN record_comments root ON root.workspace_id=comment.workspace_id
              AND root.id=COALESCE(comment.reply_to_id,comment.id)
         WHERE comment.workspace_id=$1 AND comment.id=$2
         FOR SHARE OF root",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query_as::<_, OwnComment>(sqlx::AssertSqlSafe(format!(
        "SELECT comment.body,comment.deleted_at IS NOT NULL AS deleted,
                {THREAD_RESOLVED} AS thread_resolved
         FROM record_comments comment
         WHERE comment.workspace_id=$1 AND comment.id=$2 AND comment.author_member_id=$3"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

#[utoipa::path(
    post, path = "/api/comments/{id}/edit", operation_id = "editRecordComment",
    params(("id" = String, Path, description = "Comment ID")),
    request_body = CommentEdit,
    responses(
        (status = 200, description = "The comment with its new text and when it was edited; the same text again changes nothing", body = Comment),
        (status = 400, description = "Invalid comment ID or text", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or role refused", body = ApiError),
        (status = 404, description = "Comment unavailable in this scope, deleted, or written by another member", body = ApiError),
        (status = 409, description = "The comment's thread is resolved (comment_thread_resolved)", body = ApiError),
        (status = 500, description = "The comment could not be saved", body = ApiError)
    )
)]
pub async fn edit(
    State(state): State<AppState>,
    headers: HeaderMap,
    id: Result<Path<String>, PathRejection>,
    payload: Result<Json<CommentEdit>, JsonRejection>,
) -> Result<Json<Comment>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(id) = id.map_err(|_| invalid())?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_member(&member, &input.workspace_id, &input.member_id)?;
    let body = text(&input.body, BODY_MAX)?;
    let own = own_comment(&mut tx, &member, id).await?;
    if own.deleted {
        return Err(not_found());
    }
    if own.thread_resolved {
        return Err(conflict(ErrorCode::CommentThreadResolved));
    }
    if own.body != body {
        sqlx::query(
            "UPDATE record_comments SET body=$3,edited_at=statement_timestamp()
             WHERE workspace_id=$1 AND id=$2",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&body)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        record_activity(&mut tx, &member, CommentActivity::Edited, id).await?;
    }
    let mut comment = comment_by_id(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, std::iter::once(&mut comment));
    Ok(Json(comment))
}

#[utoipa::path(
    post, path = "/api/comments/{id}/delete", operation_id = "deleteRecordComment",
    params(("id" = String, Path, description = "Comment ID")),
    request_body = CommentDeletion,
    responses(
        (status = 200, description = "The comment is deleted: its text is gone, its mentions ask no one, and it shows only while replies stand under it; deleting it again changes nothing", body = Comment),
        (status = 400, description = "Invalid comment ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or role refused", body = ApiError),
        (status = 404, description = "Comment unavailable in this scope, or written by another member", body = ApiError),
        (status = 500, description = "The comment could not be deleted", body = ApiError)
    )
)]
pub async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    id: Result<Path<String>, PathRejection>,
    payload: Result<Json<CommentDeletion>, JsonRejection>,
) -> Result<Json<Comment>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(id) = id.map_err(|_| invalid())?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_member(&member, &input.workspace_id, &input.member_id)?;
    let own = own_comment(&mut tx, &member, id).await?;
    if !own.deleted {
        sqlx::query(
            "UPDATE record_comments SET body='',deleted_at=statement_timestamp()
             WHERE workspace_id=$1 AND id=$2",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        sqlx::query(
            "UPDATE record_comment_mentions SET done_at=COALESCE(done_at,statement_timestamp())
             WHERE workspace_id=$1 AND comment_id=$2",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        record_activity(&mut tx, &member, CommentActivity::Deleted, id).await?;
    }
    let digests = sqlx::query_scalar::<_, String>(
        "DELETE FROM record_comment_files WHERE workspace_id=$1 AND comment_id=$2
         RETURNING content_digest",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mut comment = comment_by_id(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    if let Some(store) = state.evidence_store.as_ref() {
        for digest in BTreeSet::from_iter(digests) {
            evidence_documents::discard_unreferenced_object(&state.pool, store, &digest).await;
        }
    }
    people::as_seen_by(member.role, std::iter::once(&mut comment));
    Ok(Json(comment))
}

/// Where a comment file upload goes, named in the query string.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewCommentFile {
    workspace_id: String,
    member_id: String,
    request_id: String,
    file_name: String,
}

#[derive(FromRow)]
struct StoredCommentFile {
    #[sqlx(flatten)]
    file: CommentFile,
    comment_id: i64,
    content_digest: String,
}

const COMMENT_FILE_FIELDS: &str = "file.id::text AS id,file.file_name,file.content_type,\
    file.size_bytes,file.comment_id,file.content_digest";

/// The file an earlier upload of the signed-in member with this request ID stored.
async fn comment_file_by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
) -> Result<Option<StoredCommentFile>, AppError> {
    sqlx::query_as::<_, StoredCommentFile>(sqlx::AssertSqlSafe(format!(
        "SELECT {COMMENT_FILE_FIELDS} FROM record_comment_files file
         WHERE file.workspace_id=$1 AND file.uploaded_by_member_id=$2 AND file.request_id=$3"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The earlier upload answered again, when it was the same file for the same comment.
fn replay_comment_file(
    stored: StoredCommentFile,
    comment: i64,
    received: &Received,
) -> Result<(StatusCode, Json<CommentFile>), AppError> {
    if stored.comment_id != comment
        || stored.content_digest != received.digest
        || stored.file.content_type != received.content_type
        || stored.file.file_name != received.file_name
    {
        return Err(conflict(ErrorCode::RequestIdReused));
    }
    Ok((StatusCode::OK, Json(stored.file)))
}

/// The signed-in author of comment `id`, bound to this upload request, while the comment stands
/// and its thread is open.
async fn comment_file_scope(
    state: &AppState,
    headers: &HeaderMap,
    id: i64,
    input: Option<&NewCommentFile>,
) -> Result<(sqlx::Transaction<'static, sqlx::Postgres>, Member), AppError> {
    let (mut tx, member) = access::guard(state, headers).await?;
    let input = input.ok_or_else(invalid)?;
    evidence_documents::bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let own = own_comment(&mut tx, &member, id).await?;
    if own.thread_resolved {
        return Err(conflict(ErrorCode::CommentThreadResolved));
    }
    // Held until the file row is saved: a delete of the comment waits for it and then takes the
    // file too, and one that came first leaves no comment to attach to.
    sqlx::query_scalar::<_, i32>(
        "SELECT 1 FROM record_comments
         WHERE workspace_id=$1 AND id=$2 AND deleted_at IS NULL FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    Ok((tx, member))
}

#[utoipa::path(
    post, path = "/api/comments/{id}/files", operation_id = "attachRecordCommentFile",
    params(
        ("id" = String, Path, description = "Comment ID"),
        ("workspaceId" = String, Query, description = "Active workspace"),
        ("memberId" = String, Query, description = "Signed-in member"),
        ("requestId" = String, Query, description = "Idempotency key for this upload"),
        ("fileName" = String, Query, description = "Original file name")
    ),
    request_body(content = Vec<u8>, description = "The file's bytes, of a type private document storage accepts, up to the document size limit. The file name extension and leading bytes must match the Content-Type. The server computes the SHA-256.", content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "Original upload for the exact request", body = CommentFile),
        (status = 201, description = "The file is attached to the comment", body = CommentFile),
        (status = 400, description = "Invalid comment ID or metadata, a file name with control or bidirectional characters, or an empty file", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding, or role refused", body = ApiError),
        (status = 404, description = "Comment unavailable in this scope, deleted, or written by another member", body = ApiError),
        (status = 409, description = "The comment's thread is resolved (comment_thread_resolved), or the request ID already belongs to a different upload", body = ApiError),
        (status = 413, description = "File exceeds the document size limit", body = ApiError),
        (status = 415, description = "File type is not accepted, or the file name or leading bytes do not match it", body = ApiError),
        (status = 500, description = "File could not be stored", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn attach_file(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    headers: HeaderMap,
    id: Result<Path<String>, PathRejection>,
    query: Result<Query<NewCommentFile>, QueryRejection>,
    body: Body,
) -> Result<(StatusCode, Json<CommentFile>), AppError> {
    let Path(id) = id.map_err(|_| invalid())?;
    let id = positive_id(&id)?;
    let input = query.ok().map(|Query(input)| input);
    // The body streams with no pooled connection held: access is checked before it is read and
    // again, in the transaction that stores it, after it arrived.
    let (tx, _) = comment_file_scope(&state, &headers, id, input.as_ref()).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let input = input.ok_or_else(invalid)?;
    let store = evidence_documents::storage(&state)?;
    let limits = evidence_documents::configured(limits);
    let received =
        evidence_documents::receive(&limits, &headers, &input.file_name, None, body).await?;
    let (mut tx, member) = comment_file_scope(&state, &headers, id, Some(&input)).await?;
    if let Some(stored) = comment_file_by_request(&mut tx, &member, &input.request_id).await? {
        return replay_comment_file(stored, id, &received);
    }
    let digest = received.digest.clone();
    if let Err(failure) =
        evidence_documents::lock_evidence_object_shared(&mut tx, &received.digest).await
    {
        let _ = tx.rollback().await;
        return Err(failure);
    }
    let written = store.write(received.bytes.to_vec()).await;
    if !matches!(&written, Ok(stored) if *stored == received.digest) {
        let _ = tx.rollback().await;
        tracing::error!("A comment file could not be stored");
        return Err(AppError::internal(ErrorCode::DocumentUnavailable));
    }
    let outcome = async {
        let size = i64::try_from(received.bytes.len()).map_err(|_| invalid())?;
        let file = sqlx::query_as::<_, StoredCommentFile>(sqlx::AssertSqlSafe(format!(
            "WITH file AS (
                 INSERT INTO record_comment_files
                     (workspace_id,comment_id,content_digest,size_bytes,content_type,file_name,
                      uploaded_by_member_id,request_id)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
                 ON CONFLICT (workspace_id,uploaded_by_member_id,request_id) DO NOTHING
                 RETURNING *
             )
             SELECT {COMMENT_FILE_FIELDS} FROM file"
        )))
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&received.digest)
        .bind(size)
        .bind(&received.content_type)
        .bind(&received.file_name)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        let Some(file) = file else {
            let stored = comment_file_by_request(&mut tx, &member, &input.request_id)
                .await?
                .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
            return replay_comment_file(stored, id, &received);
        };
        tx.commit().await.map_err(errors::database_unavailable)?;
        Ok((StatusCode::CREATED, Json(file.file)))
    }
    .await;
    if outcome.is_err() {
        evidence_documents::discard_unreferenced_object(&state.pool, store, &digest).await;
    }
    outcome
}

#[utoipa::path(
    get, path = "/api/comments/{id}/files/{file}", operation_id = "downloadRecordCommentFile",
    params(
        ("id" = String, Path, description = "Comment ID"),
        ("file" = String, Path, description = "File ID")
    ),
    responses(
        (status = 200, description = "The file as an attachment, never rendered inline", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 400, description = "Invalid comment or file ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role refused", body = ApiError),
        (status = 404, description = "Comment or file unavailable in this scope", body = ApiError),
        (status = 500, description = "Stored bytes are missing or no longer match their hash", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn download_file(
    State(state): State<AppState>,
    headers: HeaderMap,
    ids: Result<Path<(String, String)>, PathRejection>,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path((id, file)) = ids.map_err(|_| invalid())?;
    let id = positive_id(&id)?;
    let file = positive_id(&file)?;
    let (kind, record_id, digest, content_type, file_name) =
        sqlx::query_as::<_, (String, String, String, String, String)>(
            "SELECT comment.record_kind,comment.record_id,file.content_digest,file.content_type,
                    file.file_name
             FROM record_comment_files file
             JOIN record_comments comment
               ON (comment.workspace_id,comment.id)=(file.workspace_id,file.comment_id)
             WHERE file.workspace_id=$1 AND file.comment_id=$2 AND file.id=$3
               AND comment.deleted_at IS NULL",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(file)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    let kind = RecordKind::parse(&kind).ok_or_else(not_found)?;
    readable_record(&mut tx, &member, kind, &record_id).await?;
    if kind == RecordKind::Vendor {
        let vendor = record_id.parse().map_err(|_| invalid())?;
        vendors::record_reviewer_comments_read(&mut tx, &member, vendor).await?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    let store = evidence_documents::storage(&state)?;
    let bytes = evidence_documents::read_stored(store, &digest).await?;
    Ok(evidence_documents::attachment(
        &content_type,
        &file_name,
        bytes,
    ))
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
            link_path(RecordKind::Control, "7", None),
            "/controls/7?tab=comments"
        );
        assert_eq!(
            link_path(RecordKind::EvidenceRequest, "9", Some(7)),
            "/controls?control=7&request=9"
        );
        assert_eq!(
            link_path(RecordKind::Risk, "3", None),
            "/risk-register?risk=3&tab=comments"
        );
        assert_eq!(
            link_path(RecordKind::Test, "github.change-approval", None),
            "/tests?rule=github.change-approval&tab=comments"
        );
    }

    #[test]
    fn a_test_is_named_by_its_rule_id_and_a_register_record_by_its_number() {
        assert_eq!(
            RecordKind::Test.record_id("entra.admin-mfa").unwrap(),
            "entra.admin-mfa"
        );
        assert!(RecordKind::Test.record_id("").is_err());
        assert!(RecordKind::Test.record_id("rule id").is_err());
        assert!(RecordKind::Test.record_id(&"a".repeat(129)).is_err());
        assert_eq!(RecordKind::Control.record_id("12").unwrap(), "12");
        assert!(RecordKind::Control.record_id("entra.admin-mfa").is_err());
        assert!(RecordKind::Vendor.record_id("0").is_err());
    }

    #[test]
    fn every_shipped_test_is_a_record_comments_can_name() {
        for entry in SHIPPED {
            assert!(valid_rule_id(entry.rule.id), "{}", entry.rule.id);
        }
    }
}
