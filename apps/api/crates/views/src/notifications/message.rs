use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;

use crate::{
    my_work::DueWork,
    notification_events::{NotificationCategory, NotificationEventKind},
};

/// Version of the webhook payload and of its signature scheme.
pub const WEBHOOK_VERSION: u8 = 1;
pub const SIGNATURE_HEADER: &str = "x-open-compliance-signature";
pub const TIMESTAMP_HEADER: &str = "x-open-compliance-timestamp";
pub const DELIVERY_HEADER: &str = "x-open-compliance-delivery";
pub const EVENT_HEADER: &str = "x-open-compliance-event";
const SIGNATURE_PREFIX: &str = "v1=";
const PRODUCT: &str = "Open Compliance";
/// Maximum sanitized email subject length in Unicode scalar values (Plan §6.3).
const EMAIL_SUBJECT_MAX: usize = 200;
/// Maximum Slack Block Kit `header` `plain_text` length (`https://docs.slack.dev/reference/block-kit/blocks/header-block`).
const SLACK_HEADER_MAX: usize = 150;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyMail {
    subject: String,
    body: String,
    subject_many: String,
    body_many: String,
    item_many: String,
}

static POLICY_MAIL: std::sync::LazyLock<std::collections::HashMap<String, PolicyMail>> =
    std::sync::LazyLock::new(|| {
        serde_json::from_str(include_str!("policy-link.json")).expect("policy email catalogue")
    });

/// Fills the `{{name}}` places of a policy mail text. Only the original template is
/// substituted: a title containing a placeholder is literal.
fn fill_policy_mail(template: &str, values: &[(&str, &str)]) -> String {
    let mut parts = template.split("{{");
    let mut text = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let (key, rest) = part.split_once("}}").expect("checked mail placeholder");
        let (_, value) = values
            .iter()
            .find(|(name, _)| *name == key)
            .expect("checked mail placeholder");
        text.push_str(value);
        text.push_str(rest);
    }
    text
}

/// The workspace supplies the language for a reader without an account. One mail names every
/// policy that waits for its reader, each with its own link.
pub(super) fn policy_links_email(
    language: &str,
    deliveries: &[crate::control_register::policies::acknowledgement_links::Delivery],
) -> Option<(String, String)> {
    use crate::control_register::policies::ACKNOWLEDGEMENT_LINK_DAYS;

    let first = deliveries.iter().min_by_key(|delivery| delivery.due_on)?;
    let copy = POLICY_MAIL.get(language).unwrap_or(&POLICY_MAIL["en"]);
    let date = |on: NaiveDate| {
        if language == "en" {
            format_date(on)
        } else {
            on.to_string()
        }
    };
    let workspace = sanitize_single_line(first.workspace_name.as_deref().unwrap_or(PRODUCT));
    let due = date(first.due_on);
    let days = ACKNOWLEDGEMENT_LINK_DAYS.to_string();
    if let [delivery] = deliveries {
        let policy = sanitize_single_line(&delivery.title);
        let revision = delivery.revision.to_string();
        let render = |template: &str, workspace: &str, policy: &str| {
            fill_policy_mail(
                template,
                &[
                    ("workspace", workspace),
                    ("policy", policy),
                    ("revision", &revision),
                    ("due", &due),
                    ("days", &days),
                ],
            )
        };
        // Keep both names and the deadline even when the header reaches its limit.
        let budget =
            EMAIL_SUBJECT_MAX.saturating_sub(render(&copy.subject, "", "").chars().count());
        let name_chars = workspace.chars().count().min(budget / 2);
        let subject = render(
            &copy.subject,
            &clamp_chars(&workspace, name_chars),
            &clamp_chars(&policy, budget - name_chars),
        );
        let body = render(&copy.body, &workspace, &policy);
        return Some((
            sanitize_email_header(&subject),
            format!("{body}\n\n{}", delivery.link),
        ));
    }
    let count = deliveries.len().to_string();
    let render = |template: &str, workspace: &str| {
        fill_policy_mail(
            template,
            &[
                ("workspace", workspace),
                ("count", &count),
                ("due", &due),
                ("days", &days),
            ],
        )
    };
    let budget = EMAIL_SUBJECT_MAX.saturating_sub(render(&copy.subject_many, "").chars().count());
    let subject = render(&copy.subject_many, &clamp_chars(&workspace, budget));
    let mut body = render(&copy.body_many, &workspace);
    for delivery in deliveries {
        let item = fill_policy_mail(
            &copy.item_many,
            &[
                ("policy", &sanitize_single_line(&delivery.title)),
                ("revision", &delivery.revision.to_string()),
                ("due", &date(delivery.due_on)),
            ],
        );
        body.push_str(&format!("\n\n{item}\n{}", delivery.link));
    }
    Some((sanitize_email_header(&subject), body))
}

/// One line of a digest: a title and its due date. Nothing else from the record is kept.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DigestLine {
    title: String,
    due_on: NaiveDate,
    overdue: bool,
    /// Whether the title is a leaver's name. Not known for a line stored before this was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    leaver: Option<bool>,
    /// Whether the title is a new hire's name.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    new_hire: bool,
    /// Whether nothing reads what the task is about any more, so it can be closed without proof.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    source_gone: bool,
}

impl DigestLine {
    /// The title on a channel that people other than the recipient read.
    fn shared_title(&self) -> &str {
        if self.new_hire {
            return if self.overdue {
                NEW_HIRE_OVERDUE
            } else {
                "A new hire step is due soon"
            };
        }
        match (self.leaver, self.overdue) {
            (Some(false), _) => &self.title,
            (Some(true), _) => OFFBOARDING_OVERDUE,
            (None, true) => "Overdue item",
            (None, false) => "Item due soon",
        }
    }
}

/// What a digest adds to a task on a source that is disconnected or no longer read.
const SOURCE_GONE: &str = ". Its source is no longer read, so it can be closed without proof";

/// How a message about an overdue leaver starts; the leaver's name follows.
pub(crate) const OFFBOARDING_OVERDUE: &str = "Offboarding is overdue";

/// How a message about a new hire's overdue step starts; the new hire's name follows.
pub(crate) const NEW_HIRE_OVERDUE: &str = "A new hire step is overdue";

/// The text without the name of an overdue leaver or a new hire.
fn without_name(text: &str) -> &str {
    [OFFBOARDING_OVERDUE, NEW_HIRE_OVERDUE]
        .into_iter()
        .find(|start| {
            text.strip_prefix(start)
                .is_some_and(|name| name.starts_with(" for "))
        })
        .unwrap_or(text)
}

/// What follows from an event, for one whose headline alone does not say it: a sentence of its own, so the
/// headline stays short enough for a subject line.
fn consequence(kind: NotificationEventKind) -> Option<&'static str> {
    match kind {
        NotificationEventKind::TrustCenterProofExpiring => Some(
            "After that day your Trust Center shows only the framework's name, without \"Compliant\"",
        ),
        NotificationEventKind::TrustCenterProofExpired => {
            Some("Your Trust Center now shows only the framework's name, without \"Compliant\"")
        }
        _ => None,
    }
}

/// The headline of an event with what follows from it, without the last full stop. A title may bring its own.
fn full_line(kind: NotificationEventKind, headline: &str) -> String {
    let headline = headline.trim_end_matches('.');
    match consequence(kind) {
        Some(sentence) => format!("{headline}. {sentence}"),
        None => headline.to_owned(),
    }
}

/// One update a member chose to get in their digest: what happened, and where to see it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateLine {
    pub(crate) text: String,
    pub(crate) link_path: String,
    /// Its kind of event, to check again whether the member may open it. Not known for a line stored
    /// before this was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) category: Option<NotificationCategory>,
}

/// Hours a digest may name the member's due work after it was put together. One sent later, after
/// retries, only counts it: the work may have gone to someone else since.
const DUE_WORK_NAMED_HOURS: i64 = 1;

fn is_zero(value: &i64) -> bool {
    *value == 0
}

/// What a delivery says. Stored with the delivery so a retry sends the same message.
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Message {
    #[serde(rename_all = "camelCase")]
    WorkDigest {
        lines: Vec<DigestLine>,
        more: i64,
        /// Events the member chose to get in their digest instead of as they happen.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        updates: Vec<UpdateLine>,
        #[serde(default, skip_serializing_if = "is_zero")]
        more_updates: i64,
        /// When it was put together. Not known for a digest stored before this was kept.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prepared_at: Option<DateTime<Utc>>,
    },
    /// An event from the notification outbox, sent as it happens: one message per event, or one
    /// for a batch of events raised together (a collection run's failed checks).
    #[serde(rename_all = "camelCase")]
    Update {
        kind: NotificationEventKind,
        category: NotificationCategory,
        headline: String,
        /// The records a batch names, when it names more than one.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        items: Vec<String>,
        #[serde(default, skip_serializing_if = "is_zero")]
        more: i64,
        target_kind: String,
        target_id: String,
        link_path: String,
    },
    #[serde(rename_all = "camelCase")]
    CollectionIncomplete {
        runs: i64,
        raised_at: DateTime<Utc>,
    },
    #[serde(rename_all = "camelCase")]
    PolicyAcknowledgementReminder {
        policy_id: i64,
        policy_title: String,
        revision: i32,
        due_on: NaiveDate,
        overdue: bool,
        assignment_id: Option<i64>,
    },
    /// A member was mentioned in a comment on a record. Carries the record's kind, title and
    /// sign-in-gated path, and who wrote the comment; never the comment itself.
    #[serde(rename_all = "camelCase")]
    Mention {
        comment_id: i64,
        record_kind: String,
        record_title: String,
        author_name: String,
        link_path: String,
    },
    /// Someone replied in a comment thread the member wrote in, without mentioning them. Carries
    /// what [`Self::Mention`] carries.
    #[serde(rename_all = "camelCase")]
    CommentReply {
        comment_id: i64,
        record_kind: String,
        record_title: String,
        author_name: String,
        link_path: String,
    },
    Record {
        topic: String,
        kind: String,
        id: String,
        version: i64,
        link: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        result: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        coverage: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        phase: Option<String>,
    },
    Test,
}

/// Old mentions store the former Comments tab in their destination.
pub(super) fn notification_path(path: &str) -> &str {
    if path.starts_with("/tests?rule=") {
        path.strip_suffix("&tab=comments").unwrap_or(path)
    } else {
        path
    }
}

impl Message {
    /// The digest of a member's due work and the updates they chose to get in it, or nothing
    /// when there is neither.
    pub fn digest(work: DueWork, updates: Vec<UpdateLine>, more_updates: i64) -> Option<Self> {
        (!work.items.is_empty() || !updates.is_empty()).then(|| Self::WorkDigest {
            lines: work
                .items
                .into_iter()
                .map(|item| DigestLine {
                    title: item.title,
                    due_on: item.due_on,
                    overdue: item.overdue,
                    leaver: Some(item.leaver),
                    new_hire: item.new_hire,
                    source_gone: item.source_gone,
                })
                .collect(),
            more: work.more,
            updates,
            more_updates,
            prepared_at: Some(Utc::now()),
        })
    }

    /// Counts the due work of a digest that is sent long after it was put together, without naming it.
    pub(crate) fn count_old_due_work(&mut self, now: DateTime<Utc>) {
        if let Self::WorkDigest {
            lines,
            more,
            prepared_at,
            ..
        } = self
            && prepared_at.is_none_or(|at| now - at > TimeDelta::hours(DUE_WORK_NAMED_HOURS))
        {
            *more += lines.len() as i64;
            lines.clear();
        }
    }

    /// Whether this is a digest with nothing in it.
    pub(crate) fn is_empty_digest(&self) -> bool {
        matches!(self, Self::WorkDigest { lines, more: 0, updates, more_updates: 0, .. }
            if lines.is_empty() && updates.is_empty())
    }

    /// Leaves out the names of leavers and new hires, for a channel that people other than the recipient read.
    pub(crate) fn shared(&self) -> Self {
        let mut message = self.clone();
        match &mut message {
            Self::Update { headline, .. } => *headline = without_name(headline).to_owned(),
            Self::WorkDigest { lines, updates, .. } => {
                for line in lines {
                    line.title = line.shared_title().to_owned();
                }
                for update in updates {
                    update.text = without_name(&update.text).to_owned();
                }
            }
            _ => {}
        }
        message
    }

    /// The line a digest lists for this message when the member chose to get it there.
    pub(crate) fn digest_line(&self) -> String {
        match self {
            Self::Update { kind, headline, .. } => full_line(*kind, headline),
            _ => self.summary(),
        }
    }

    /// The record the message is about, for the inbox: its kind and id, or the message's own key
    /// when it is about no one record.
    pub(crate) fn target(&self, key: &str) -> (String, String) {
        match self {
            Self::Update {
                target_kind,
                target_id,
                ..
            } => (target_kind.clone(), target_id.clone()),
            Self::Mention {
                record_kind,
                comment_id,
                ..
            }
            | Self::CommentReply {
                record_kind,
                comment_id,
                ..
            } => (record_kind.clone(), comment_id.to_string()),
            Self::PolicyAcknowledgementReminder { policy_id, .. } => {
                ("policy".to_owned(), policy_id.to_string())
            }
            _ => ("notification".to_owned(), key.to_owned()),
        }
    }

    pub fn event(&self) -> &str {
        match self {
            Self::WorkDigest { .. } => "work_digest",
            Self::CollectionIncomplete { .. } => "collection_incomplete",
            Self::PolicyAcknowledgementReminder { .. } => "policy_acknowledgement_reminder",
            Self::Mention { .. } => "mention",
            Self::CommentReply { .. } => "comment_reply",
            Self::Update { kind, .. } => kind.as_str(),
            Self::Record { topic, .. } => topic,
            Self::Test => "test",
        }
    }

    pub const fn category(&self) -> Option<NotificationCategory> {
        match self {
            Self::WorkDigest { .. } => Some(NotificationCategory::WorkDigest),
            Self::CollectionIncomplete { .. } => Some(NotificationCategory::ConnectorHealth),
            Self::PolicyAcknowledgementReminder { .. } => Some(NotificationCategory::DueReminders),
            Self::Mention { .. } | Self::CommentReply { .. } => {
                Some(NotificationCategory::Assignments)
            }
            Self::Update { category, .. } => Some(*category),
            Self::Record { .. } | Self::Test => None,
        }
    }

    pub const fn category_str(&self) -> &'static str {
        match self.category() {
            Some(category) => category.as_str(),
            None => "test",
        }
    }

    /// The canonical signed-in view the message points to. Opening it still requires sign-in.
    fn link(&self, origin: &str) -> String {
        format!("{origin}{}", self.link_path())
    }

    /// The path of [`Self::link`], without the origin.
    pub(crate) fn link_path(&self) -> String {
        match self {
            Self::WorkDigest { .. } => "/my-work".to_owned(),
            Self::CollectionIncomplete { .. } => "/github".to_owned(),
            Self::PolicyAcknowledgementReminder {
                assignment_id: Some(id),
                ..
            } => format!("/assigned-policies?assignment={id}"),
            Self::PolicyAcknowledgementReminder {
                assignment_id: None,
                ..
            } => "/assigned-policies".to_owned(),
            Self::Mention { link_path, .. }
            | Self::CommentReply { link_path, .. }
            | Self::Update { link_path, .. } => notification_path(link_path).to_owned(),
            Self::Record { link, .. } => link.clone(),
            Self::Test => "/settings/notifications".to_owned(),
        }
    }

    fn title(&self) -> String {
        match self {
            Self::WorkDigest {
                lines,
                more,
                updates,
                more_updates,
                ..
            } => {
                let count = lines.len() as i64 + more;
                let update_count = updates.len() as i64 + more_updates;
                match (count, update_count) {
                    (_, 0) => format!("{PRODUCT}: {} due or overdue", plural(count, "item")),
                    (0, _) => format!("{PRODUCT}: {}", plural(update_count, "update")),
                    _ => format!(
                        "{PRODUCT}: {} due or overdue, {}",
                        plural(count, "item"),
                        plural(update_count, "update")
                    ),
                }
            }
            Self::CollectionIncomplete { runs, .. } => {
                format!("{PRODUCT}: scheduled collection incomplete {runs} times in a row")
            }
            Self::PolicyAcknowledgementReminder {
                policy_title,
                overdue,
                ..
            } => {
                if *overdue {
                    format!("{PRODUCT}: overdue policy acknowledgement ({policy_title})")
                } else {
                    format!("{PRODUCT}: policy acknowledgement reminder ({policy_title})")
                }
            }
            Self::Mention {
                author_name,
                record_title,
                ..
            } => format!("{PRODUCT}: {author_name} mentioned you on {record_title}"),
            Self::CommentReply {
                author_name,
                record_title,
                ..
            } => format!("{PRODUCT}: {author_name} replied to you on {record_title}"),
            Self::Update { headline, .. } => format!("{PRODUCT}: {headline}"),
            Self::Record { topic, .. } => topic.clone(),
            Self::Test => format!("{PRODUCT}: test message"),
        }
    }

    fn summary(&self) -> String {
        match self {
            Self::WorkDigest {
                lines,
                more,
                updates,
                more_updates,
                ..
            } => {
                let count = lines.len() as i64 + more;
                let update_count = updates.len() as i64 + more_updates;
                if update_count == 0 {
                    format!(
                        "{} due soon or overdue in your workspace.",
                        plural(count, "item")
                    )
                } else {
                    format!(
                        "{} due soon or overdue and {} in your workspace.",
                        plural(count, "item"),
                        plural(update_count, "update")
                    )
                }
            }
            Self::CollectionIncomplete { runs, raised_at } => format!(
                "The scheduled GitHub collection was incomplete {runs} times in a row, most recently on {}.",
                format_date(raised_at.date_naive())
            ),
            Self::PolicyAcknowledgementReminder {
                policy_title,
                revision,
                due_on,
                overdue,
                ..
            } => {
                let state = if *overdue { "overdue" } else { "due" };
                format!(
                    "Please review and acknowledge {policy_title} (version {revision}), which is {state} on {}.",
                    format_date(*due_on)
                )
            }
            Self::Mention { .. } | Self::CommentReply { .. } => self.comment_line(),
            Self::Update {
                kind,
                headline,
                items,
                more,
                ..
            } => {
                if items.is_empty() {
                    format!("{}.", full_line(*kind, headline))
                } else {
                    let mut listed = items.join(", ");
                    if *more > 0 {
                        listed.push_str(&format!(" and {more} more"));
                    }
                    format!("{headline}: {listed}.")
                }
            }
            Self::Record { topic, .. } => topic.clone(),
            Self::Test => "Notifications from this workspace reach this destination.".to_owned(),
        }
    }

    /// What a mention or a reply says, in one sentence: who wrote it, and on which record.
    fn comment_line(&self) -> String {
        let (record_kind, record_title, author_name, did) = match self {
            Self::Mention {
                record_kind,
                record_title,
                author_name,
                ..
            } => (
                record_kind,
                record_title,
                author_name,
                "mentioned you in a comment",
            ),
            Self::CommentReply {
                record_kind,
                record_title,
                author_name,
                ..
            } => (
                record_kind,
                record_title,
                author_name,
                "replied in your comment thread",
            ),
            _ => return String::new(),
        };
        let kind = match record_kind.as_str() {
            "evidence_request" => "the evidence request for",
            "control" => "the control",
            "policy" => "the policy",
            "risk" => "the risk",
            "vendor" => "the vendor",
            "test" => "the test",
            _ => "the record",
        };
        format!("{author_name} {did} on {kind} {record_title}.")
    }

    /// Subject (sanitized against header injection) and plain text body of the email.
    pub fn email(&self, origin: &str) -> (String, String) {
        let mut body = String::new();
        match self {
            Self::WorkDigest {
                lines,
                more,
                updates,
                more_updates,
                ..
            } => {
                if !lines.is_empty() {
                    body.push_str("Work assigned to you that is due soon or overdue:\n\n");
                    for line in lines {
                        let state = if line.overdue { "Overdue" } else { "Due soon" };
                        let gone = if line.source_gone { SOURCE_GONE } else { "" };
                        body.push_str(&format!(
                            "- {} ({state}, due {}){gone}\n",
                            line.title,
                            format_date(line.due_on)
                        ));
                    }
                    if *more > 0 {
                        body.push_str(&format!("- and {more} more\n"));
                    }
                } else if *more > 0 {
                    body.push_str(&format!("{} assigned to you due soon or overdue.\n", plural(*more, "item")));
                }
                if !updates.is_empty() {
                    if !body.is_empty() {
                        body.push('\n');
                    }
                    body.push_str("Updates since your last digest:\n\n");
                    for update in updates {
                        body.push_str(&format!(
                            "- {}\n  {origin}{}\n",
                            update.text, update.link_path
                        ));
                    }
                    if *more_updates > 0 {
                        body.push_str(&format!("- and {more_updates} more\n"));
                    }
                } else if *more_updates > 0 {
                    body.push_str(&format!("{} since your last digest.\n", plural(*more_updates, "update")));
                }
            }
            Self::CollectionIncomplete { runs, raised_at } => body.push_str(&format!(
                "The scheduled GitHub collection was incomplete {runs} times in a row, most recently on {}.\n",
                format_date(raised_at.date_naive())
            )),
            Self::PolicyAcknowledgementReminder {
                policy_title,
                revision,
                due_on,
                overdue,
                ..
            } => {
                let state = if *overdue { "overdue" } else { "due" };
                body.push_str(&format!(
                    "Please review and acknowledge {policy_title} (version {revision}), which is {state} on {}.\n",
                    format_date(*due_on)
                ));
            }
            Self::Mention { .. } | Self::CommentReply { .. } => {
                body.push_str(&self.comment_line());
                body.push('\n');
            }
            Self::Update {
                kind,
                headline,
                items,
                more,
                ..
            } => {
                body.push_str(&format!("{}.\n", full_line(*kind, headline)));
                if !items.is_empty() {
                    body.push('\n');
                    for item in items {
                        body.push_str(&format!("- {item}\n"));
                    }
                    if *more > 0 {
                        body.push_str(&format!("- and {more} more\n"));
                    }
                }
            }
            Self::Record { .. } => {},
            Self::Test => body.push_str("Notifications from this workspace reach you.\n"),
        }
        body.push_str(&format!(
            "\nOpen {PRODUCT} to see the details (sign-in required):\n{}\n",
            self.link(origin)
        ));
        (sanitize_email_header(&self.title()), body)
    }

    /// The versioned custom webhook payload. Carries titles, counts, dates, and sign-in-gated
    /// deep links only; never evidence contents or secrets.
    pub fn webhook(
        &self,
        origin: &str,
        workspace: &str,
        delivery: i64,
        recipient: Option<&str>,
    ) -> Vec<u8> {
        if let Self::Record {
            topic,
            kind,
            id,
            version,
            result,
            coverage,
            phase,
            ..
        } = self
        {
            let mut payload = json!({
                "event": topic, "workspaceId": workspace, "deliveryId": delivery, "kind": kind,
                "id": id, "version": version, "link": self.link(origin)
            });
            for (key, value) in [("result", result), ("coverage", coverage), ("phase", phase)] {
                if let Some(value) = value {
                    payload[key] = json!(value);
                }
            }
            return payload.to_string().into_bytes();
        }
        let mut payload = json!({
            "version": WEBHOOK_VERSION,
            "event": self.event(),
            "category": self.category_str(),
            "workspaceId": workspace,
            "deliveryId": delivery,
            "recipientMemberId": recipient,
            "title": self.title(),
            "summary": self.summary(),
            "link": self.link(origin),
        });
        match self {
            Self::WorkDigest {
                lines,
                more,
                updates,
                more_updates,
                ..
            } => {
                payload["items"] = lines
                    .iter()
                    .map(|line| {
                        let mut item = json!({
                            "title": line.title,
                            "dueOn": line.due_on,
                            "overdue": line.overdue,
                        });
                        if line.source_gone {
                            item["sourceGone"] = json!(true);
                        }
                        item
                    })
                    .collect();
                payload["more"] = json!(more);
                if !updates.is_empty() {
                    payload["updates"] = json!(
                        updates
                            .iter()
                            .map(|update| json!({
                                "text": update.text,
                                "link": format!("{origin}{}", update.link_path),
                            }))
                            .collect::<Vec<_>>()
                    );
                    payload["moreUpdates"] = json!(more_updates);
                }
            }
            Self::Update {
                items,
                more,
                target_kind,
                target_id,
                ..
            } => {
                payload["target"] = json!({ "kind": target_kind, "id": target_id });
                if !items.is_empty() {
                    payload["items"] = json!(items);
                    payload["more"] = json!(more);
                }
            }
            Self::CollectionIncomplete { runs, raised_at } => {
                payload["runs"] = json!(runs);
                payload["raisedAt"] = json!(raised_at);
            }
            Self::PolicyAcknowledgementReminder {
                policy_id,
                policy_title,
                revision,
                due_on,
                overdue,
                assignment_id,
            } => {
                payload["policyId"] = json!(policy_id.to_string());
                payload["policyTitle"] = json!(policy_title);
                payload["revision"] = json!(revision);
                payload["dueOn"] = json!(due_on);
                payload["overdue"] = json!(overdue);
                payload["assignmentId"] = json!(assignment_id.map(|id| id.to_string()));
            }
            Self::Mention {
                comment_id,
                record_kind,
                record_title,
                ..
            }
            | Self::CommentReply {
                comment_id,
                record_kind,
                record_title,
                ..
            } => {
                payload["commentId"] = json!(comment_id.to_string());
                payload["recordKind"] = json!(record_kind);
                payload["recordTitle"] = json!(record_title);
            }
            Self::Record { .. } | Self::Test => {}
        }
        payload.to_string().into_bytes()
    }

    /// Slack Incoming Webhook Block Kit payload with mandatory top-level plain-text `text`
    /// fallback (required for mobile push and screen readers).
    pub fn slack(&self, origin: &str, workspace: &str) -> Vec<u8> {
        let title = sanitize_single_line(&self.title());
        let header_text = clamp_chars(&title, SLACK_HEADER_MAX);
        let summary = sanitize_single_line(&self.summary());
        let link = self.link(origin);
        let fallback = format!("{title} — {summary} ({link})");
        let section_text = format!(
            "{}\n<{}|Open in {PRODUCT}>",
            escape_slack_mrkdwn(&summary),
            escape_slack_mrkdwn(&link),
        );
        let context_text = format!(
            "{PRODUCT} · Workspace `{}` · Event `{}`",
            escape_slack_mrkdwn(workspace),
            self.event(),
        );
        json!({
            "text": fallback,
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": header_text,
                        "emoji": false,
                    },
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": section_text,
                    },
                },
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": context_text,
                        },
                    ],
                },
            ],
        })
        .to_string()
        .into_bytes()
    }

    /// Microsoft Teams Workflows (Power Automate) Adaptive Card v1.4 envelope. Never emits the
    /// retired legacy Office 365 Connector `MessageCard` format.
    pub fn teams(&self, origin: &str, workspace: &str) -> Vec<u8> {
        let title = escape_card_markdown(&sanitize_single_line(&self.title()));
        let summary = escape_card_markdown(&sanitize_single_line(&self.summary()));
        let link = self.link(origin);
        json!({
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "contentUrl": null,
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [
                            {
                                "type": "TextBlock",
                                "size": "Medium",
                                "weight": "Bolder",
                                "text": title,
                                "wrap": true,
                            },
                            {
                                "type": "TextBlock",
                                "text": summary,
                                "wrap": true,
                            },
                            {
                                "type": "FactSet",
                                "facts": [
                                    { "title": "Workspace", "value": workspace },
                                    { "title": "Event", "value": self.event() },
                                ],
                            },
                        ],
                        "actions": [
                            {
                                "type": "Action.OpenUrl",
                                "title": format!("Open in {PRODUCT}"),
                                "url": link,
                            },
                        ],
                    },
                },
            ],
        })
        .to_string()
        .into_bytes()
    }
}

/// Strips CR, LF, NUL, C0/C1 control characters, and Unicode line/paragraph separators
/// (`U+2028`, `U+2029`), collapses whitespace, and clamps to `<= 200` characters so interpolated
/// domain strings can never inject email headers.
pub(crate) fn sanitize_email_header(value: &str) -> String {
    clamp_chars(&sanitize_single_line(value), EMAIL_SUBJECT_MAX)
}

fn sanitize_single_line(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|ch| {
            if is_disallowed_header_char(ch) {
                ' '
            } else {
                ch
            }
        })
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_disallowed_header_char(ch: char) -> bool {
    matches!(ch, '\r' | '\n' | '\0' | '\u{2028}' | '\u{2029}')
        || matches!(ch as u32, 0x00..=0x1F | 0x7F..=0x9F)
}

fn clamp_chars(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

fn escape_slack_mrkdwn(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// An Adaptive Card text block renders Markdown, so a record's title could otherwise draw a link.
fn escape_card_markdown(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\\' | '[' | ']' | '*' | '_' | '`') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

/// `1 update`, `3 updates`.
fn plural(count: i64, noun: &str) -> String {
    if count == 1 {
        format!("1 {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

/// `3 Dec 2026`, the format the web uses for dates.
pub(super) fn format_date(date: NaiveDate) -> String {
    date.format("%-d %b %Y").to_string()
}

fn mac(secret: &[u8], timestamp: i64, body: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts a key of any length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    mac
}

/// The signature header value: HMAC-SHA256 over `<timestamp>.<body>` with the webhook secret.
pub fn sign(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    let digest = mac(secret, timestamp, body).finalize().into_bytes();
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{SIGNATURE_PREFIX}{hex}")
}

/// What a receiver does: recompute the signature and compare in constant time.
#[cfg(any(test, feature = "test-support"))]
pub fn verify(secret: &[u8], timestamp: i64, body: &[u8], signature: &str) -> bool {
    let Some(hex) = signature.strip_prefix(SIGNATURE_PREFIX) else {
        return false;
    };
    let Some(bytes) = (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(hex.get(index..index + 2)?, 16).ok())
        .collect::<Option<Vec<u8>>>()
    else {
        return false;
    };
    mac(secret, timestamp, body).verify_slice(&bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use chrono::NaiveDate;

    use super::*;

    #[test]
    fn email_subject_sanitizes_header_injection_and_clamps_length() {
        let injected = Message::PolicyAcknowledgementReminder {
            policy_id: 1,
            policy_title: "Policy\r\nBcc: evil@example.com\0\u{2028}Line2\u{0085}End".to_owned(),
            revision: 1,
            due_on: NaiveDate::from_ymd_opt(2026, 4, 1).unwrap(),
            overdue: false,
            assignment_id: None,
        };
        let (subject, _) = injected.email("https://app.example");
        assert!(!subject.contains('\r'));
        assert!(!subject.contains('\n'));
        assert!(!subject.contains('\0'));
        assert!(!subject.contains('\u{2028}'));
        assert!(!subject.contains('\u{0085}'));
        assert!(subject.chars().count() <= EMAIL_SUBJECT_MAX);

        let long_title = "A".repeat(400);
        let sanitized = sanitize_email_header(&long_title);
        assert_eq!(sanitized.chars().count(), EMAIL_SUBJECT_MAX);

        // Under a logo the same text goes out as HTML: what a member typed stays text, and only
        // an address the server wrote becomes a link.
        let page = super::super::email_html::html(
            "<img src=x onerror=alert(1)> \"quoted\" & javascript:alert(1)\n\nhttps://app.example/a?b=1&c=\"2\".",
            "en",
            "Acme\"><script>",
            400,
            100,
        );
        assert!(!page.contains("<img src=x"));
        assert!(!page.contains("<script>"));
        assert!(page.contains(
            "&lt;img src=x onerror=alert(1)&gt; &quot;quoted&quot; &amp; javascript:alert(1)"
        ));
        assert!(page.contains("alt=\"Acme&quot;&gt;&lt;script&gt;\" width=\"192\" height=\"48\""));
        assert!(page.contains("<a href=\"https://app.example/a?b=1&amp;c=&quot;2&quot;\""));
        assert_eq!(page.matches("<a href").count(), 1);
        assert_eq!(page.matches("<img").count(), 1);
    }
}
