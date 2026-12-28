//! Whether a member may open what a notice points to. A notice names its record, so it is checked
//! when it is queued, when a digest is put together and again when it is sent: a member who lost the
//! permission or the assignment in between must not read the record's title there.

use chrono::{DateTime, Utc};
use open_compliance_controls::{
    change_records::change_open_to,
    external_findings::{FINDING_READERS, finding_open_to},
    vulnerabilities::store::vulnerability_open_to,
};
use sqlx::PgConnection;

use super::{
    choices,
    fanout::VENDOR_SIGNALS,
    message::{Message, notification_path},
};
use crate::{
    access::Member,
    audit_engagement::team_open,
    checks,
    notification_events::NotificationCategory,
    record_comments::{RecordKind, readable_by, record_sql},
    route_guard::{
        ADMINISTER, ADMINISTER_OR_MANAGE_PROGRAM, ASSIGNED_WORK, MANAGE_PROGRAM, OWN_CONTROLS,
        READ_CHANGES, READ_POLICIES, READ_TESTS, READ_VENDORS, READ_VULNERABILITIES,
    },
};

/// Any absolute origin: only the path and the query of a notice's link are read.
const LINK_BASE: &str = "http://notice.invalid";

/// The page a notice links to, and the record it names there.
struct Link {
    page: String,
    query: Vec<(String, String)>,
}

impl Link {
    fn parse(path: &str) -> Option<Self> {
        let url = url::Url::parse(LINK_BASE)
            .ok()?
            .join(notification_path(path))
            .ok()?;
        Some(Self {
            page: url.path().trim_matches('/').to_owned(),
            query: url.query_pairs().into_owned().collect(),
        })
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Whether `member` may open the page behind `link_path`, by that page's own rules. A page that is
/// not listed here is refused, so a notice that links to a new page needs its rule added.
pub(super) async fn still_open(
    connection: &mut PgConnection,
    member: &Member,
    category: NotificationCategory,
    link_path: &str,
) -> Result<bool, sqlx::Error> {
    if !choices::eligible(category, member) {
        return Ok(false);
    }
    // Connector health links to the page of its connector, which those told about it may all open.
    if category == NotificationCategory::ConnectorHealth {
        return Ok(ADMINISTER_OR_MANAGE_PROGRAM.admits(member));
    }
    let Some(link) = Link::parse(link_path) else {
        return Ok(false);
    };
    let mut path = link.page.split('/');
    let page = path.next().unwrap_or_default();
    let record = path.next();
    match page {
        "changes" => match record {
            Some(id) => match id.parse() {
                Ok(id) => change_open_to(connection, member, id).await,
                Err(_) => Ok(false),
            },
            None => Ok(READ_CHANGES.admits(member)),
        },
        "vulnerabilities" => match record {
            Some(id) => match id.parse() {
                Ok(id) => vulnerability_open_to(connection, member, id).await,
                Err(_) => Ok(false),
            },
            None => Ok(READ_VULNERABILITIES.admits(member)),
        },
        "incidents" | "people" | "privacy" => Ok(MANAGE_PROGRAM.admits(member)),
        "policies" => Ok(READ_POLICIES.admits(member)),
        "tests" => Ok(READ_TESTS.admits(member)),
        "controls" => match link.get("request") {
            Some(request) => {
                readable(connection, member, RecordKind::EvidenceRequest, request).await
            }
            None => Ok(OWN_CONTROLS.admits(member)),
        },
        "risk-register" => match link.get("risk") {
            Some(risk) => readable(connection, member, RecordKind::Risk, risk).await,
            None => Ok(MANAGE_PROGRAM.admits(member)),
        },
        // The public signals of a vendor are read by those who manage vendors, not by auditors.
        "vendors" if link.get("tab") == Some("signals") && !MANAGE_PROGRAM.admits(member) => {
            Ok(false)
        }
        "vendors" => match link.get("vendor") {
            Some(vendor) => readable(connection, member, RecordKind::Vendor, vendor).await,
            None => Ok(READ_VENDORS.admits(member)),
        },
        "evidence" => match link.get("check") {
            Some(check) => checks::in_scope(connection, member, check).await,
            None => Ok(member.is_operator()),
        },
        // Such a message names every vendor it tells of.
        "my-work" if link.get("kind") == Some(VENDOR_SIGNALS) => Ok(MANAGE_PROGRAM.admits(member)),
        "my-work" => match link.get("peek") {
            Some(peek) => work_item_open(connection, member, peek).await,
            None => Ok(true),
        },
        "corrective-actions" => match link.get("nonconformity") {
            Some(id) => nonconformity_open(connection, member, id).await,
            None => Ok(MANAGE_PROGRAM.admits(member)),
        },
        "assigned-policies" => Ok(true),
        // Internal audits and management reviews; an external auditor is never sent there.
        "audits" if record == Some("internal") => Ok(MANAGE_PROGRAM.admits(member)),
        "audits" if record == Some("questionnaires") => Ok(MANAGE_PROGRAM.admits(member)),
        "audits" if record == Some("engagements") => match link.get("engagement") {
            Some(engagement) => engagement_open(connection, member, engagement).await,
            None => Ok(member.is_reviewer() || MANAGE_PROGRAM.admits(member)),
        },
        "audits" if record == Some("findings") => match link.get("finding") {
            Some(finding) => finding_open_to(connection, member, finding).await,
            None => Ok(FINDING_READERS.admits(member)),
        },
        "trust-center" => Ok(MANAGE_PROGRAM.admits(member)),
        "setup-check" => Ok(ADMINISTER.admits(member)),
        "access-reviews" => match link.get("review") {
            Some(review) => access_review_open(connection, member, review).await,
            None => Ok(MANAGE_PROGRAM.admits(member)),
        },
        _ => {
            tracing::warn!(
                page,
                "A notice links to a page without an access rule and is held back"
            );
            Ok(false)
        }
    }
}

/// Whether `member` may be told `message`: a test and the digest itself name no record of their own
/// (the digest's lines are checked one by one when it is put together).
pub(super) async fn may_be_told(
    connection: &mut PgConnection,
    member: &Member,
    message: &Message,
) -> Result<bool, sqlx::Error> {
    match message.category() {
        None | Some(NotificationCategory::WorkDigest) => Ok(true),
        Some(category) => still_open(connection, member, category, &message.link_path()).await,
    }
}

/// The event an administrator's break-glass sign-in puts straight into the other administrators'
/// inbox, under a category that is otherwise the auditors'.
const BREAK_GLASS_EVENT: &str = "break_glass_sign_in";

/// Whether `member` may still open what an item in their inbox points to.
pub(super) async fn inbox_item_open(
    connection: &mut PgConnection,
    member: &Member,
    event: &str,
    category: &str,
    link_path: &str,
) -> Result<bool, sqlx::Error> {
    if event == BREAK_GLASS_EVENT {
        return Ok(ADMINISTER.admits(member));
    }
    match NotificationCategory::parse(category) {
        Some(category) => still_open(connection, member, category, link_path).await,
        None => Ok(false),
    }
}

/// What a digest may still say when it is sent: only updates the member may open now, and the due
/// work without its titles when the digest is old. `None` when nothing is left. An update whose kind
/// was not stored is counted, not named.
pub(super) async fn digest_now(
    connection: &mut PgConnection,
    member: &Member,
    mut message: Message,
    now: DateTime<Utc>,
) -> Result<Option<Message>, sqlx::Error> {
    message.count_old_due_work(now);
    if let Message::WorkDigest {
        updates,
        more_updates,
        ..
    } = &mut message
    {
        for update in std::mem::take(updates) {
            match update.category {
                None => *more_updates += 1,
                Some(category) => {
                    if still_open(connection, member, category, &update.link_path).await? {
                        updates.push(update);
                    }
                }
            }
        }
    }
    Ok((!message.is_empty_digest()).then_some(message))
}

async fn readable(
    connection: &mut PgConnection,
    member: &Member,
    kind: RecordKind,
    id: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (
             SELECT 1 FROM workspace_members m
             JOIN LATERAL ({record}) record ON TRUE
             WHERE m.workspace_id=$1 AND m.member_id=$3 AND {readable})",
        record = record_sql(kind, "$2::text"),
        readable = readable_by(kind, "m"),
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_one(connection)
    .await
}

/// `peek` names a work item as `<kind>:<record ID>`, with the control behind it for a request.
async fn work_item_open(
    connection: &mut PgConnection,
    member: &Member,
    peek: &str,
) -> Result<bool, sqlx::Error> {
    let mut parts = peek.split(':');
    let kind = parts.next().unwrap_or_default();
    let id = parts.next().unwrap_or_default();
    let table = match kind {
        "evidence_request" => {
            return readable(connection, member, RecordKind::EvidenceRequest, id).await;
        }
        "training" => return training_assigned(connection, member, id).await,
        "remediation_task" => "remediation_tasks",
        "ad_hoc_task" => "ad_hoc_tasks",
        _ => return Ok(false),
    };
    if !ASSIGNED_WORK.admits(member) {
        return Ok(false);
    }
    if member.contribution_scope().is_none() {
        return Ok(true);
    }
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM {table}
                        WHERE workspace_id=$1 AND id::text=$2 AND owner_member_id=$3)"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_one(connection)
    .await
}

/// A training opens for the members it is assigned to, whatever their role. The person is found
/// first, so the status is worked out for one person and not for everyone the training has.
async fn training_assigned(
    connection: &mut PgConnection,
    member: &Member,
    id: &str,
) -> Result<bool, sqlx::Error> {
    let Ok(id) = id.parse::<i64>() else {
        return Ok(false);
    };
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM training_person_status
             WHERE workspace_id=$1 AND training_id=$2
               AND person_id=(SELECT id FROM policy_directory_people
                              WHERE workspace_id=$1 AND member_id=$3))",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_one(connection)
    .await
}

/// A corrective action opens for members who manage the program and for its current owner.
async fn nonconformity_open(
    connection: &mut PgConnection,
    member: &Member,
    id: &str,
) -> Result<bool, sqlx::Error> {
    if MANAGE_PROGRAM.admits(member) {
        return Ok(true);
    }
    if !ASSIGNED_WORK.admits(member) {
        return Ok(false);
    }
    sqlx::query_scalar(
        "SELECT COALESCE((SELECT owner_member_id = $3 FROM nonconformity_revisions
                          WHERE workspace_id = $1 AND nonconformity_id::text = $2
                          ORDER BY revision DESC LIMIT 1), FALSE)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .fetch_one(connection)
    .await
}

async fn engagement_open(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &str,
) -> Result<bool, sqlx::Error> {
    if !member.is_reviewer() {
        return Ok(MANAGE_PROGRAM.admits(member));
    }
    sqlx::query_scalar(concat!(
        "SELECT EXISTS (
             SELECT 1 FROM audit_engagement_reviewers reviewer
             JOIN audit_engagements engagement
               ON (engagement.workspace_id,engagement.id)=(reviewer.workspace_id,reviewer.engagement_id)
             WHERE reviewer.workspace_id=$1 AND reviewer.engagement_id::text=$2
               AND reviewer.member_id=$3 AND reviewer.removed_at IS NULL AND ",
        team_open!(engagement),
        ")"
    ))
    .bind(&member.workspace_id)
    .bind(engagement)
    .bind(&member.member_id)
    .fetch_one(connection)
    .await
}

async fn access_review_open(
    connection: &mut PgConnection,
    member: &Member,
    review: &str,
) -> Result<bool, sqlx::Error> {
    if MANAGE_PROGRAM.admits(member) {
        return Ok(true);
    }
    if !member.is_internal() {
        return Ok(false);
    }
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM access_reviews review
             WHERE review.workspace_id=$1 AND review.id::text=$2
               AND (review.reviewer_member_id=$3
                    OR EXISTS (SELECT 1 FROM access_review_accounts account
                               WHERE (account.workspace_id,account.review_id)=(review.workspace_id,review.id)
                                 AND account.reviewer_member_id=$3)))",
    )
    .bind(&member.workspace_id)
    .bind(review)
    .bind(&member.member_id)
    .fetch_one(connection)
    .await
}
