//! Whether a member may still open what a notice kept for their digest points to. A digest can be
//! sent days after the notice was written, and its line names the record: a member who lost the
//! permission or the assignment in between must not read the record's title there.

use sqlx::PgConnection;

use super::{choices, message::notification_path, store::DigestItem};
use crate::{
    access::Member,
    check_review::{self, CheckLock},
    notification_events::NotificationCategory,
    record_comments::{RecordKind, readable_by, record_sql},
    route_guard::{ASSIGNED_WORK, MANAGE_PROGRAM, OWN_CONTROLS, READ_POLICIES, READ_TESTS},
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

/// Whether `member` may still open `item`, by the rules of the page it links to.
pub(super) async fn still_open(
    connection: &mut PgConnection,
    member: &Member,
    item: &DigestItem,
) -> Result<bool, sqlx::Error> {
    if !NotificationCategory::parse(&item.category)
        .is_some_and(|category| choices::eligible(category, member))
    {
        return Ok(false);
    }
    let Some(link) = Link::parse(&item.link_path) else {
        return Ok(false);
    };
    let page = link.page.split('/').next().unwrap_or_default();
    match page {
        "changes" | "vulnerabilities" | "people" => Ok(MANAGE_PROGRAM.admits(member)),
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
        "vendors" => match link.get("vendor") {
            Some(vendor) => readable(connection, member, RecordKind::Vendor, vendor).await,
            None => Ok(READ_POLICIES.admits(member)),
        },
        "evidence" => match link.get("check") {
            Some(check) if !member.is_operator() => check_readable(connection, member, check).await,
            _ => Ok(true),
        },
        "my-work" => match link.get("peek") {
            Some(peek) => work_item_open(connection, member, peek).await,
            None => Ok(true),
        },
        "audits" => match link.get("engagement") {
            Some(engagement) => engagement_open(connection, member, engagement).await,
            None => Ok(true),
        },
        "access-reviews" => match link.get("review") {
            Some(review) => access_review_open(connection, member, review).await,
            None => Ok(MANAGE_PROGRAM.admits(member)),
        },
        _ => Ok(true),
    }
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

/// A check read by someone who does not read them all: an assignee, an approver or a reviewer.
async fn check_readable(
    connection: &mut PgConnection,
    member: &Member,
    check: &str,
) -> Result<bool, sqlx::Error> {
    match check_review::require_check(connection, member, check, CheckLock::None).await {
        Ok(()) => Ok(true),
        Err(error) if error.is_not_found() => Ok(false),
        Err(_) => Err(sqlx::Error::Protocol(
            "a check's access could not be read".to_owned(),
        )),
    }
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
        "remediation_task" => "remediation_tasks",
        "ad_hoc_task" => "ad_hoc_tasks",
        _ => return Ok(true),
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

async fn engagement_open(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &str,
) -> Result<bool, sqlx::Error> {
    if !member.is_reviewer() {
        return Ok(MANAGE_PROGRAM.admits(member));
    }
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM audit_engagement_reviewers reviewer
             JOIN audit_engagements engagement
               ON (engagement.workspace_id,engagement.id)=(reviewer.workspace_id,reviewer.engagement_id)
             WHERE reviewer.workspace_id=$1 AND reviewer.engagement_id::text=$2
               AND reviewer.member_id=$3 AND reviewer.removed_at IS NULL
               AND engagement.revoked_at IS NULL
               AND (engagement.access_ends_on IS NULL
                    OR engagement.access_ends_on>=(now() AT TIME ZONE 'UTC')::date))",
    )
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
