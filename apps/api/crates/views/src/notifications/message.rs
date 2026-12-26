use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;

use open_compliance_core::{
    account_mail::{self, PRODUCT, fill},
    email_page::{Drawing, Group, Link, Page, Row, RowIcon},
    outbound_mail::UNTRANSLATED,
};

use super::notice_mail::{self, Said};

use crate::{
    my_work::DueWork,
    notification_events::{NotificationCategory, NotificationEventKind},
    test_title_search,
};

/// Version of the webhook payload and of its signature scheme.
pub const WEBHOOK_VERSION: u8 = 1;
pub const SIGNATURE_HEADER: &str = "x-open-compliance-signature";
pub const TIMESTAMP_HEADER: &str = "x-open-compliance-timestamp";
pub const DELIVERY_HEADER: &str = "x-open-compliance-delivery";
pub const EVENT_HEADER: &str = "x-open-compliance-event";
const SIGNATURE_PREFIX: &str = "v1=";
/// Maximum sanitized email subject length in Unicode scalar values (Plan §6.3).
const EMAIL_SUBJECT_MAX: usize = 200;
/// Maximum Slack Block Kit `header` `plain_text` length (`https://docs.slack.dev/reference/block-kit/blocks/header-block`).
const SLACK_HEADER_MAX: usize = 150;
/// Characters Slack allows in a section block.
const SLACK_SECTION_MAX: usize = 3000;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyMail {
    subject: String,
    body: String,
    subject_many: String,
    body_many: String,
    item_many: String,
    page: PolicyPage,
}

/// The words of the same email as a page.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyPage {
    heading: String,
    heading_many: String,
    button: String,
    note: String,
    note_many: String,
    detail: String,
    why: String,
}

static POLICY_MAIL: std::sync::LazyLock<std::collections::HashMap<String, PolicyMail>> =
    std::sync::LazyLock::new(|| {
        serde_json::from_str(include_str!("policy-link.json")).expect("policy email catalogue")
    });

/// The page of [`policy_links_email`]: a row for each policy, with one button for a single one and
/// otherwise a link of its own on each row.
pub(super) fn policy_links_page(
    language: &str,
    deliveries: &[crate::control_register::policies::acknowledgement_links::Delivery],
) -> Page {
    use crate::control_register::policies::ACKNOWLEDGEMENT_LINK_DAYS;

    let copy = &POLICY_MAIL.get(language).unwrap_or(&POLICY_MAIL["en"]).page;
    let workspace = deliveries
        .first()
        .and_then(|delivery| delivery.workspace_name.clone());
    let single = deliveries.len() == 1;
    let rows = deliveries.iter().map(|delivery| Row {
        icon: RowIcon::Document,
        title: delivery.title.clone(),
        detail: Some(fill(
            &copy.detail,
            &[
                ("revision", &delivery.revision.to_string()),
                ("due", &notice_mail::words(language).date(delivery.due_on)),
            ],
        )),
        action: (!single).then(|| Link::new(&copy.button, &delivery.link)),
        ..Row::default()
    });
    Page {
        drawing: Drawing::Clipboard,
        heading: if single {
            copy.heading.clone()
        } else {
            fill(
                &copy.heading_many,
                &[("count", &deliveries.len().to_string())],
            )
        },
        button: deliveries
            .first()
            .filter(|_| single)
            .map(|delivery| Link::new(&copy.button, &delivery.link)),
        note: Some(fill(
            if single { &copy.note } else { &copy.note_many },
            &[("days", &ACKNOWLEDGEMENT_LINK_DAYS.to_string())],
        )),
        groups: vec![Group {
            rows: rows.collect(),
            ..Group::default()
        }],
        why: Some(fill(
            &copy.why,
            &[("workspace", workspace.as_deref().unwrap_or(PRODUCT))],
        )),
        from: workspace,
        ..Page::default()
    }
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
    let date = |on: NaiveDate| notice_mail::words(language).date(on);
    let workspace = sanitize_single_line(first.workspace_name.as_deref().unwrap_or(PRODUCT));
    let due = date(first.due_on);
    let days = ACKNOWLEDGEMENT_LINK_DAYS.to_string();
    if let [delivery] = deliveries {
        let policy = sanitize_single_line(&delivery.title);
        let revision = delivery.revision.to_string();
        let render = |template: &str, workspace: &str, policy: &str| {
            fill(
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
        fill(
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
        let item = fill(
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
    /// How many approved changes the line stands for, when it is more than the one its title names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approved_changes: Option<i64>,
    /// The picture an email shows before it.
    #[serde(default)]
    icon: RowIcon,
}

/// The failed or undecided checks of one test, one per thing the test looked at.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Failures {
    pub(super) title: String,
    pub(super) count: i64,
    /// Whether they lack evidence instead of having failed.
    pub(super) undecided: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) provider: Option<String>,
    #[serde(default)]
    pub(super) icon: RowIcon,
}

impl DigestLine {
    /// The title in `language`. A failed check is listed under its test's title.
    fn title(&self, language: &str) -> String {
        match self.approved_changes {
            Some(count) => notice_mail::words(language).approved_changes.of(count),
            None => test_title_search::translated(&self.title, language)
                .unwrap_or_else(|| self.title.clone()),
        }
    }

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
            "After that day your Trust Center shows this framework by name only, without a status",
        ),
        NotificationEventKind::TrustCenterProofExpired => {
            Some("Your Trust Center now shows this framework by name only, without a status")
        }
        NotificationEventKind::BackupOverdue => {
            Some("On the server, \"docker compose logs backup\" says why")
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
    /// The same for the reader's language. Not known for a line stored before this was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) said: Option<Said>,
    pub(crate) link_path: String,
    /// Its kind of event, to check again whether the member may open it. Not known for a line stored
    /// before this was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) category: Option<NotificationCategory>,
}

impl UpdateLine {
    /// What happened, in `language`.
    fn text(&self, language: &str) -> String {
        self.said
            .as_ref()
            .filter(|_| language != UNTRANSLATED)
            .and_then(|said| said.text(language))
            .unwrap_or_else(|| self.text.clone())
    }

    /// The picture an email shows before it.
    fn icon(&self) -> RowIcon {
        match &self.said {
            Some(said) if said.key.starts_with("mention.") => RowIcon::Mention,
            Some(said) if said.key.starts_with("reply.") => RowIcon::Chat,
            _ => self.category.map_or(RowIcon::Task, category_icon),
        }
    }
}

/// The picture for a kind of notice in an email.
const fn category_icon(category: NotificationCategory) -> RowIcon {
    match category {
        NotificationCategory::AuditorFollowUps => RowIcon::Chat,
        NotificationCategory::Approvals => RowIcon::Document,
        NotificationCategory::DueReminders => RowIcon::Calendar,
        NotificationCategory::FailedChecks => RowIcon::Check,
        NotificationCategory::ConnectorHealth => RowIcon::Connector,
        NotificationCategory::EngagementAccess => RowIcon::Audit,
        NotificationCategory::Assignments | NotificationCategory::WorkDigest => RowIcon::Task,
    }
}

/// `text` with a capital first letter, for words written to stand after the product's name.
fn capitalized(text: &str) -> String {
    let mut letters = text.chars();
    letters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(letters).collect()
    })
}

/// A mention or a reply for the reader's language.
fn comment_said(what: &str, record_kind: &str, title: &str, author: &str) -> Said {
    let kind = match record_kind {
        "evidence_request" => "evidence_request_for",
        "control" | "policy" | "risk" | "vendor" | "test" => record_kind,
        _ => "record",
    };
    Said {
        author: Some(author.to_owned()),
        ..Said::about(format!("{what}.{kind}"), title)
    }
}

/// Hours a digest may name the member's due work after it was put together. One sent later, after
/// retries, only counts it: the work may have gone to someone else since.
const DUE_WORK_NAMED_HOURS: i64 = 1;
/// Rows of due work on the page of a digest; the rest are counted, and the plain text names them.
/// Gmail hides what follows the first 102 KB of a page, where the links that stop the email are.
const PAGE_WORK_ROWS: usize = 20;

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
        /// The headline for the reader's language. Not known for an event stored before this was kept.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        said: Option<Box<Said>>,
        /// The records a batch names, when it names more than one.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        items: Vec<String>,
        /// The same items for the reader's language, when the server wrote them.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        items_said: Vec<Said>,
        /// What each assignment asks of the reader: one for the record the headline names, or one for each
        /// item, and none for work that is no longer theirs. The email says it.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        asks: Vec<Option<Ask>>,
        /// Failed checks by test, for the email. Not known for an event stored before this was kept.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        failures: Vec<Failures>,
        #[serde(default, skip_serializing_if = "is_zero")]
        more_failures: i64,
        /// When it happened. Not known for an event stored before this was kept.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<DateTime<Utc>>,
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

/// Where the app keeps a notice about a missing backup. Whoever may open this page gets the notice.
pub(crate) const BACKUP_PATH: &str = "/setup-check?item=backup";

/// Where such a notice leads: what to do is on the server, not on a page of the app.
const BACKUP_GUIDE: &str = "https://secoa.ai/docs/workspace-recovery#back-up-every-night";

/// The address a notice's path stands for outside the app.
fn address(origin: &str, path: &str) -> String {
    if path == BACKUP_PATH {
        BACKUP_GUIDE.to_owned()
    } else {
        format!("{origin}{path}")
    }
}

/// What an assignment asks of its owner, by the kind of the record, and the day it is due.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Ask {
    pub(super) of: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) due_on: Option<NaiveDate>,
}

impl Ask {
    /// `Upload the evidence · Due 8 Jan 2027`, or `None` when nothing is known of it.
    fn text(&self, words: &notice_mail::Words, today: NaiveDate) -> Option<String> {
        let due = self.due_on.map(|day| words.due_detail(day, day < today));
        let parts: Vec<String> = words.ask(&self.of).into_iter().chain(due).collect();
        (!parts.is_empty()).then(|| parts.join(" · "))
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
                    title: item.approved_changes.map_or(item.title, |count| {
                        notice_mail::words(UNTRANSLATED).approved_changes.of(count)
                    }),
                    approved_changes: item.approved_changes,
                    due_on: item.due_on,
                    overdue: item.overdue,
                    leaver: Some(item.leaver),
                    new_hire: item.new_hire,
                    source_gone: item.source_gone,
                    icon: item.icon,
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

    /// Adds what the assignments it names ask of the reader.
    pub(super) fn ask(&mut self, of_reader: Vec<Option<Ask>>) {
        if let Self::Update { asks, .. } = self {
            *asks = of_reader;
        }
    }

    /// Leaves out the names of leavers and new hires, for a channel that people other than the recipient read.
    pub(crate) fn shared(&self) -> Self {
        let mut message = self.clone();
        match &mut message {
            Self::Update { headline, said, .. } => {
                *headline = without_name(headline).to_owned();
                *said = None;
            }
            Self::WorkDigest { lines, updates, .. } => {
                for line in lines {
                    line.title = line.shared_title().to_owned();
                }
                for update in updates {
                    update.text = without_name(&update.text).to_owned();
                    update.said = None;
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

    /// The title of the message in the inbox. The backup's leaves out the command, which the reading pane shows.
    pub(crate) fn inbox_title(&self) -> String {
        match self {
            Self::Update {
                kind: NotificationEventKind::BackupOverdue,
                headline,
                ..
            } => headline.clone(),
            _ => self.digest_line(),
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
        address(origin, &self.link_path())
    }

    /// What the link of [`Self::link`] says on a channel, which is always in English.
    fn link_label(&self) -> String {
        if self.leads_to_guide() {
            "Open the backup guide".to_owned()
        } else {
            format!("Open in {PRODUCT}")
        }
    }

    fn leads_to_guide(&self) -> bool {
        self.link_path() == BACKUP_PATH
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
                let state = if *overdue { "was due" } else { "is due" };
                format!(
                    "Please review and acknowledge {policy_title} (version {revision}), which {state} on {}.",
                    format_date(*due_on)
                )
            }
            Self::Mention { .. } | Self::CommentReply { .. } => self.comment_line(),
            Self::Update {
                kind,
                headline,
                items,
                ..
            } => {
                if items.is_empty() {
                    format!("{}.", full_line(*kind, headline))
                } else {
                    let (items, more) = self.listed(UNTRANSLATED);
                    let mut listed = items.join(", ");
                    if more > 0 {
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

    /// What the message says, for its reader's language. An event stored before its words were kept has none.
    pub(super) fn said(&self) -> Option<Said> {
        match self {
            Self::Update { said, .. } => said.as_deref().cloned(),
            Self::CollectionIncomplete { runs, raised_at } => Some(Said {
                count: Some(*runs),
                date: Some(raised_at.date_naive()),
                ..Said::new("collection")
            }),
            Self::PolicyAcknowledgementReminder {
                policy_title,
                revision,
                due_on,
                overdue,
                ..
            } => Some(Said {
                revision: Some(*revision),
                date: Some(*due_on),
                ..Said::about(
                    if *overdue {
                        "reminder_overdue"
                    } else {
                        "reminder"
                    },
                    policy_title,
                )
            }),
            Self::Mention {
                record_kind,
                record_title,
                author_name,
                ..
            } => Some(comment_said(
                "mention",
                record_kind,
                record_title,
                author_name,
            )),
            Self::CommentReply {
                record_kind,
                record_title,
                author_name,
                ..
            } => Some(comment_said(
                "reply",
                record_kind,
                record_title,
                author_name,
            )),
            Self::WorkDigest { .. } | Self::Record { .. } | Self::Test => None,
        }
    }

    /// Subject (sanitized against header injection) and plain text body of the email, in the
    /// reader's language. What members wrote, and an event stored in English alone, stays as it is.
    pub fn email(&self, origin: &str, language: &str) -> (String, String) {
        let words = notice_mail::words(language);
        let said = self.said().filter(|_| language != UNTRANSLATED);
        let headline = said.as_ref().and_then(|said| said.subject(language));
        let told = said.as_ref().and_then(|said| said.text(language));
        let mut subject = headline.map(|headline| format!("{PRODUCT}: {headline}"));
        let mut body = String::new();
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
                let counted: Vec<String> = [
                    (count > 0 || update_count == 0).then(|| words.digest_items.of(count)),
                    (update_count > 0).then(|| words.digest_updates.of(update_count)),
                ]
                .into_iter()
                .flatten()
                .collect();
                subject = Some(format!("{PRODUCT}: {}", counted.join(&words.join)));
                if !lines.is_empty() {
                    body.push_str(&format!("{}\n\n", words.work));
                    for line in lines {
                        let mut text =
                            words.due_line(&line.title(language), line.due_on, line.overdue);
                        if line.source_gone {
                            text = format!("{} {}", words.sentence(&text), words.source_gone);
                        }
                        body.push_str(&format!("- {text}\n"));
                    }
                    if *more > 0 {
                        body.push_str(&format!("- {}\n", words.more(*more)));
                    }
                } else if *more > 0 {
                    body.push_str(&format!("{}\n", words.work_count.of(*more)));
                }
                if !updates.is_empty() {
                    if !body.is_empty() {
                        body.push('\n');
                    }
                    body.push_str(&format!("{}\n\n", words.updates));
                    for update in updates {
                        let text = update.text(language);
                        body.push_str(&format!(
                            "- {text}\n  {}\n",
                            address(origin, &update.link_path)
                        ));
                    }
                    if *more_updates > 0 {
                        body.push_str(&format!("- {}\n", words.more(*more_updates)));
                    }
                } else if *more_updates > 0 {
                    body.push_str(&format!("{}\n", words.update_count.of(*more_updates)));
                }
            }
            Self::Update {
                kind,
                headline,
                items,
                asks,
                ..
            } => {
                let told = told.map_or_else(
                    || format!("{}.", full_line(*kind, headline)),
                    |told| words.sentence(&told),
                );
                body.push_str(&format!("{told}\n"));
                let today = Utc::now().date_naive();
                let ask = |index: usize| asks.get(index)?.as_ref()?.text(words, today);
                if items.is_empty()
                    && let Some(ask) = ask(0)
                {
                    body.push_str(&format!("{ask}\n"));
                }
                if !items.is_empty() {
                    body.push('\n');
                    let (items, more) = self.listed(language);
                    for (index, item) in items.into_iter().enumerate() {
                        body.push_str(&format!("- {item}\n"));
                        if let Some(ask) = ask(index) {
                            body.push_str(&format!("  {ask}\n"));
                        }
                    }
                    if more > 0 {
                        body.push_str(&format!("- {}\n", words.more(more)));
                    }
                }
            }
            Self::Record { .. } => {}
            Self::Test => {
                subject = Some(format!("{PRODUCT}: {}", words.test_subject));
                body.push_str(&format!("{}\n", words.test_body));
            }
            Self::CollectionIncomplete { .. }
            | Self::PolicyAcknowledgementReminder { .. }
            | Self::Mention { .. }
            | Self::CommentReply { .. } => {
                let told = told.unwrap_or_else(|| self.summary());
                body.push_str(&format!("{told}\n"));
            }
        }
        let open = if self.leads_to_guide() {
            format!("{}:", words.backup_guide)
        } else {
            words.open.clone()
        };
        body.push_str(&format!("\n{open}\n{}\n", self.link(origin)));
        let subject = subject.unwrap_or_else(|| self.title());
        (sanitize_email_header(&subject), body)
    }

    /// The email as a page, in the reader's language: what [`Self::email`] says. The caller adds who
    /// sends it and the links that stop such emails.
    pub(super) fn page(&self, origin: &str, language: &str) -> Page {
        let words = notice_mail::words(language);
        let account = account_mail::words(language);
        let link = |label: &str| Some(Link::new(label, self.link(origin)));
        // With the hour and its zone: the day alone can be another one where the reader is.
        let moment = |at: DateTime<Utc>| {
            format!(
                "{} · {} UTC",
                account.weekday(at.date_naive()),
                at.format("%H:%M")
            )
        };
        let said = self.said();
        // The subject without the product's name before it.
        let headline = said
            .as_ref()
            .filter(|_| language != UNTRANSLATED)
            .and_then(|said| said.subject(language))
            .unwrap_or_else(|| {
                let title = self.title();
                let prefix = format!("{PRODUCT}: ");
                title.strip_prefix(&prefix).unwrap_or(&title).to_owned()
            });
        let told = said
            .as_ref()
            .filter(|_| language != UNTRANSLATED)
            .and_then(|said| said.text(language));
        let plain = Page {
            heading: headline.trim_end_matches(['.', '。']).to_owned(),
            button: link(if self.leads_to_guide() {
                &words.backup_guide
            } else {
                &words.page.details
            }),
            why: Some(words.page.why_notice.clone()),
            ..Page::default()
        };
        match self {
            Self::WorkDigest {
                lines,
                more,
                updates,
                more_updates,
                prepared_at,
            } => {
                let count = lines.len() as i64 + more;
                let update_count = updates.len() as i64 + more_updates;
                let work = lines.iter().take(PAGE_WORK_ROWS).map(|line| {
                    let detail = words.due_detail(line.due_on, line.overdue);
                    Row {
                        icon: line.icon,
                        title: line.title(language),
                        detail: Some(if line.source_gone {
                            format!("{} {}", words.sentence(&detail), words.source_gone)
                        } else {
                            detail
                        }),
                        alarm: line.overdue,
                        ..Row::default()
                    }
                });
                let news = updates.iter().map(|update| Row {
                    icon: update.icon(),
                    title: update
                        .text(language)
                        .trim_end_matches(['.', '。'])
                        .to_owned(),
                    url: Some(address(origin, &update.link_path)),
                    ..Row::default()
                });
                let mut groups = Vec::new();
                if !lines.is_empty() {
                    let more = count - lines.len().min(PAGE_WORK_ROWS) as i64;
                    groups.push(Group {
                        title: Some(words.page.digest_work.clone()),
                        rows: work.collect(),
                        more: (more > 0).then(|| words.more(more)),
                    });
                }
                // Without rows the heading already counts them, unless it counts the work.
                if !updates.is_empty() || (*more_updates > 0 && count > 0) {
                    groups.push(Group {
                        title: Some(words.page.digest_news.clone()),
                        rows: news.collect(),
                        more: (*more_updates > 0).then(|| {
                            if updates.is_empty() {
                                words.digest_updates.of(*more_updates)
                            } else {
                                words.more(*more_updates)
                            }
                        }),
                    });
                }
                Page {
                    drawing: Drawing::Clipboard,
                    heading: if count > 0 {
                        words.page.digest_heading.of(count)
                    } else {
                        words.digest_updates.of(update_count)
                    },
                    when: prepared_at.map(moment),
                    // A digest sent late only counts the work, so say what is counted.
                    paragraphs: (lines.is_empty() && count > 0)
                        .then(|| words.work_count.of(count))
                        .into_iter()
                        .collect(),
                    button: link(&words.page.digest_button),
                    groups,
                    why: Some(words.page.why_digest.clone()),
                    ..Page::default()
                }
            }
            Self::Update {
                items,
                more,
                failures,
                more_failures,
                at,
                ..
            } if !failures.is_empty() => {
                // A batch names its checks one by one; a check of its own names none.
                let count = (items.len() as i64 + more).max(1);
                let undecided = failures[0].undecided;
                let (heading, title, results) = if undecided {
                    (
                        &words.page.checks_undecided,
                        &words.page.undecided_list,
                        &words.page.results_undecided,
                    )
                } else {
                    (
                        &words.page.checks_failed,
                        &words.page.failed_list,
                        &words.page.results_failed,
                    )
                };
                let rows = failures.iter().map(|failure| {
                    let results = results.of(failure.count);
                    Row {
                        icon: failure.icon,
                        title: test_title_search::translated(&failure.title, language)
                            .unwrap_or_else(|| failure.title.clone()),
                        detail: Some(match &failure.provider {
                            Some(provider) => format!("{results} · {provider}"),
                            None => results,
                        }),
                        alarm: !undecided,
                        ..Row::default()
                    }
                });
                Page {
                    drawing: Drawing::Alert,
                    heading: heading.of(count),
                    when: at.map(moment),
                    button: link(&words.page.checks_button.of(count)),
                    groups: vec![Group {
                        title: Some(title.clone()),
                        rows: rows.collect(),
                        more: (*more_failures > 0).then(|| words.more(*more_failures)),
                    }],
                    why: Some(words.page.why_checks.clone()),
                    ..Page::default()
                }
            }
            Self::Update {
                kind,
                category,
                items,
                more,
                asks,
                ..
            } => {
                let today = Utc::now().date_naive();
                let ask = |index: usize| asks.get(index)?.as_ref()?.text(words, today);
                let consequence = match told {
                    Some(told) => (told != headline).then_some(told),
                    None => consequence(*kind).map(|sentence| words.sentence(sentence)),
                };
                let rows = (0..items.len()).map(|index| Row {
                    icon: category_icon(*category),
                    title: self.item(index, language),
                    detail: ask(index),
                    ..Row::default()
                });
                let groups = (!items.is_empty()).then(|| Group {
                    title: None,
                    rows: rows.collect(),
                    more: (*more > 0).then(|| words.more(*more)),
                });
                Page {
                    drawing: match category {
                        NotificationCategory::FailedChecks
                        | NotificationCategory::ConnectorHealth => Drawing::Alert,
                        NotificationCategory::EngagementAccess => Drawing::Folder,
                        NotificationCategory::AuditorFollowUps => Drawing::Envelope,
                        _ => Drawing::Clipboard,
                    },
                    paragraphs: consequence
                        .into_iter()
                        .chain(items.is_empty().then(|| ask(0)).flatten())
                        .collect(),
                    groups: groups.into_iter().collect(),
                    ..plain
                }
            }
            Self::CollectionIncomplete { .. } => Page {
                drawing: Drawing::Alert,
                heading: capitalized(&plain.heading),
                paragraphs: vec![told.unwrap_or_else(|| self.summary())],
                ..plain
            },
            Self::PolicyAcknowledgementReminder { policy_title, .. } => Page {
                drawing: Drawing::Clipboard,
                heading: Said::about("headline.policy_acknowledgement_reminder", policy_title)
                    .text(language)
                    .unwrap_or_else(|| plain.heading.clone()),
                paragraphs: vec![told.unwrap_or_else(|| self.summary())],
                ..plain
            },
            Self::Test => Page {
                heading: capitalized(&words.test_subject),
                paragraphs: vec![words.test_body.clone()],
                button: link(&words.page.preferences),
                why: None,
                ..plain
            },
            Self::Mention { .. } | Self::CommentReply { .. } => Page {
                paragraphs: vec![told.unwrap_or_else(|| self.summary())],
                ..plain
            },
            Self::Record { .. } => plain,
        }
    }

    /// What a batch names as text, in `language`, and how many more there are. Failed checks are named by
    /// test, as the page does: one test that failed for many targets must not hide the others.
    fn listed(&self, language: &str) -> (Vec<String>, i64) {
        let Self::Update {
            items,
            more,
            failures,
            more_failures,
            ..
        } = self
        else {
            return (Vec::new(), 0);
        };
        if failures.is_empty() {
            let items = (0..items.len()).map(|index| self.item(index, language));
            return (items.collect(), *more);
        }
        let words = &notice_mail::words(language).page;
        let tests = failures.iter().map(|failure| {
            let title = test_title_search::translated(&failure.title, language)
                .unwrap_or_else(|| failure.title.clone());
            let results = if failure.undecided {
                &words.results_undecided
            } else {
                &words.results_failed
            };
            if failure.count > 1 {
                format!("{title} ({})", results.of(failure.count))
            } else {
                title
            }
        });
        (tests.collect(), *more_failures)
    }

    /// One of the records a batch names, in `language`.
    fn item(&self, index: usize, language: &str) -> String {
        let Self::Update {
            kind,
            items,
            items_said,
            ..
        } = self
        else {
            return String::new();
        };
        let item = &items[index];
        items_said
            .get(index)
            .filter(|_| language != UNTRANSLATED)
            .and_then(|said| said.text(language))
            .or_else(|| {
                (*kind == NotificationEventKind::CheckFailed)
                    .then(|| test_title_search::translated(item, language))?
            })
            .unwrap_or_else(|| item.clone())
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
                                "link": address(origin, &update.link_path),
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

    /// The body of a direct Slack message to one member: what [`Self::email`] says and no more, with
    /// a link to the record and one to the member's own choices. The text is plain, so a record's
    /// title draws no link, mention or picture.
    pub(super) fn slack_direct(&self, origin: &str, language: &str) -> Value {
        let words = notice_mail::words(language);
        let (subject, text) = self.email(origin, language);
        // The app's name already stands above every message.
        let headline = subject
            .strip_prefix(PRODUCT)
            .and_then(|rest| rest.strip_prefix(": "))
            .unwrap_or(&subject);
        // The address at the end of the email is the button line below.
        let link = self.link(origin);
        let told = text
            .strip_suffix(&format!("{link}\n"))
            .and_then(|text| text.trim_end().rsplit_once('\n'))
            .map_or(text.as_str(), |(told, _)| told)
            .trim();
        // The header already says the first line, unless it had to be cut short there.
        let told = match told.split_once('\n').unwrap_or((told, "")) {
            (first, rest)
                if first.trim_end_matches('.') == headline.trim_end_matches('.')
                    && headline.chars().count() <= SLACK_HEADER_MAX =>
            {
                rest.trim()
            }
            _ => told,
        };
        let label = if self.leads_to_guide() {
            &words.backup_guide
        } else {
            &words.page.details
        };
        let mut blocks = vec![json!({
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": clamp_chars(headline, SLACK_HEADER_MAX),
                "emoji": false,
            },
        })];
        if !told.is_empty() {
            blocks.push(json!({
                "type": "section",
                "text": {
                    "type": "plain_text",
                    "text": clamp_chars(told, SLACK_SECTION_MAX),
                    "emoji": false,
                },
            }));
        }
        let slack_link = |url: &str, label: &str| {
            format!(
                "<{}|{}>",
                escape_slack_mrkdwn(url),
                escape_slack_mrkdwn(label)
            )
        };
        blocks.push(json!({
            "type": "section",
            "text": { "type": "mrkdwn", "text": slack_link(&link, label) },
        }));
        blocks.push(json!({
            "type": "context",
            "elements": [{
                "type": "mrkdwn",
                "text": slack_link(&format!("{origin}/settings/notifications"), &words.slack_choose),
            }],
        }));
        json!({
            // Shown in the push notification and read by screen readers.
            "text": escape_slack_mrkdwn(headline),
            "blocks": blocks,
            "unfurl_links": false,
            "unfurl_media": false,
        })
    }

    /// Slack Incoming Webhook Block Kit payload with mandatory top-level plain-text `text`
    /// fallback (required for mobile push and screen readers).
    pub fn slack(&self, origin: &str, workspace: &str) -> Vec<u8> {
        let title = sanitize_single_line(&self.title());
        let header_text = clamp_chars(&title, SLACK_HEADER_MAX);
        let summary = sanitize_single_line(&self.summary());
        let link = self.link(origin);
        let open = format!("<{}|{}>", escape_slack_mrkdwn(&link), self.link_label());
        let (fallback, section_text) = if says_the_same(&header_text, &summary) {
            (format!("{title} ({link})"), open)
        } else {
            (
                format!("{title} — {summary} ({link})"),
                format!("{}\n{open}", escape_slack_mrkdwn(&summary)),
            )
        };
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
        let title = sanitize_single_line(&self.title());
        let summary = sanitize_single_line(&self.summary());
        let link = self.link(origin);
        let mut body = vec![json!({
            "type": "TextBlock",
            "size": "Medium",
            "weight": "Bolder",
            "text": escape_card_markdown(&title),
            "wrap": true,
        })];
        if !says_the_same(&title, &summary) {
            body.push(json!({
                "type": "TextBlock",
                "text": escape_card_markdown(&summary),
                "wrap": true,
            }));
        }
        body.push(json!({
            "type": "FactSet",
            "facts": [
                { "title": "Workspace", "value": workspace },
                { "title": "Event", "value": self.event() },
            ],
        }));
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
                        "body": body,
                        "actions": [
                            {
                                "type": "Action.OpenUrl",
                                "title": self.link_label(),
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

/// Whether a chat message's heading already says its summary: one event is its own headline, so the
/// message would read the same sentence twice.
fn says_the_same(heading: &str, summary: &str) -> bool {
    heading
        .strip_prefix(PRODUCT)
        .and_then(|rest| rest.strip_prefix(": "))
        .is_some_and(|rest| rest.trim_end_matches('.') == summary.trim_end_matches('.'))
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
        let (subject, _) = injected.email("https://app.example", UNTRANSLATED);
        assert!(!subject.contains('\r'));
        assert!(!subject.contains('\n'));
        assert!(!subject.contains('\0'));
        assert!(!subject.contains('\u{2028}'));
        assert!(!subject.contains('\u{0085}'));
        assert!(subject.chars().count() <= EMAIL_SUBJECT_MAX);

        // Every language keeps the link and the title, and has words for every event: a missing one would go out
        // in English. The header stays clean there too.
        for language in ["en", "tr", "de", "fr", "es", "it", "pt-BR", "nl", "ja"] {
            let (subject, body) = injected.email("https://app.example", language);
            assert!(
                !subject.contains(['\r', '\n', '\0', '\u{2028}']),
                "{language}"
            );
            assert!(body.contains("\nhttps://app.example/assigned-policies\n"));
            assert!(body.contains("evil@example.com"));
            let headline = |key: &str| Said::about(format!("headline.{key}"), "Title");
            let batch = |key: &str| Said {
                count: Some(2),
                provider: Some("Slack".to_owned()),
                ..Said::new(format!("batch.{key}"))
            };
            let told = NotificationEventKind::ALL
                .into_iter()
                .filter(|kind| {
                    !matches!(
                        kind,
                        NotificationEventKind::VendorSignalChanged
                            | NotificationEventKind::FindingReported
                    )
                })
                .map(|kind| headline(kind.as_str()))
                .chain(
                    [
                        "check_undecided",
                        "revoked",
                        "engagement_invited",
                        "returned_unassigned",
                        "finding_confirmed",
                        "finding_resolved",
                        "finding_still_open",
                        "finding_inconclusive",
                    ]
                    .map(headline),
                )
                .chain(
                    [
                        "failed",
                        "providerFailed",
                        "undecided",
                        "providerUndecided",
                        "assigned",
                        "approvals",
                        "trustAccess",
                        "vendorSignals",
                    ]
                    .map(batch),
                )
                .chain(
                    [
                        "control",
                        "policy",
                        "risk",
                        "vendor",
                        "test",
                        "evidence_request",
                        "other",
                    ]
                    .into_iter()
                    .flat_map(|kind| {
                        ["mention", "reply"].map(|what| comment_said(what, kind, "Title", "Ana"))
                    }),
                )
                .chain(
                    [
                        "breach_listed",
                        "certificate_expired",
                        "tls_lost",
                        "email_lost",
                        "security_txt_lost",
                        "security_page_gone",
                    ]
                    .map(|kind| Said {
                        signal: Some(kind.to_owned()),
                        domain: Some("example.com".to_owned()),
                        ..Said::about("signal_line", "Title")
                    }),
                );
            let failed = Said::about("headline.check_failed", "Change approval #71");
            let failed = failed.text(language).unwrap();
            assert!(failed.ends_with(" #71"));
            assert_eq!(failed.contains("Change approval"), language == "en");
            for said in told {
                let said = Said {
                    date: NaiveDate::from_ymd_opt(2026, 4, 1),
                    ..said
                };
                assert!(said.text(language).is_some(), "{language} {said:?}");
                assert!(said.subject(language).is_some(), "{language} {said:?}");
            }
        }

        // One test that failed for many targets leaves the other failed tests in sight, in the email and in chat.
        let failed = |title: &str, count| Failures {
            title: title.to_owned(),
            count,
            undecided: false,
            provider: None,
            icon: RowIcon::Check,
        };
        let batch = Message::Update {
            kind: NotificationEventKind::CheckFailed,
            category: NotificationCategory::FailedChecks,
            headline: "14 checks failed".to_owned(),
            said: None,
            items: vec!["Public storage".to_owned(); 10],
            items_said: Vec::new(),
            asks: Vec::new(),
            failures: vec![failed("Public storage", 13), failed("Root sign-in", 1)],
            more_failures: 0,
            at: None,
            more: 4,
            target_kind: "check".to_owned(),
            target_id: "1".to_owned(),
            link_path: "/evidence?result=failed".to_owned(),
        };
        let (_, body) = batch.email("https://app.example", UNTRANSLATED);
        let chat = String::from_utf8(batch.slack("https://app.example", "acme")).unwrap();
        assert_eq!(body.matches("Public storage").count(), 1, "{body}");
        for sent in [body, chat] {
            assert!(sent.contains("13 results did not pass") && sent.contains("Root sign-in"));
        }

        let long_title = "A".repeat(400);
        let sanitized = sanitize_email_header(&long_title);
        assert_eq!(sanitized.chars().count(), EMAIL_SUBJECT_MAX);

        // On the page what a member typed stays text, and only a web address becomes a link.
        let typed = "<img src=x onerror=alert(1)> \"quoted\" & more";
        let page = Page {
            heading: typed.to_owned(),
            paragraphs: vec![typed.to_owned()],
            button: Some(Link::new(typed, "https://app.example/a?b=1&c=\"2\"")),
            groups: vec![Group {
                rows: vec![Row {
                    title: typed.to_owned(),
                    detail: Some(typed.to_owned()),
                    url: Some("javascript:alert(1)".to_owned()),
                    ..Row::default()
                }],
                ..Group::default()
            }],
            from: Some("Acme\"><script>".to_owned()),
            ..Page::default()
        };
        let html = super::super::email_html::render(&page, "en", None).html;
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("javascript:"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt; &quot;quoted&quot; &amp; more"));
        assert!(html.contains("<a href=\"https://app.example/a?b=1&amp;c=&quot;2&quot;\""));
        assert_eq!(html.matches("<a href").count(), 1);

        // An address in a member's text links whole or not at all, never cut to another page.
        let page = Page {
            paragraphs: vec![
                "https://host.example'da https://path.example/Items('') https://path.example/O'Reilly \
                 https://path.example/a’b https://end.example/a."
                    .to_owned(),
            ],
            prose: true,
            ..Page::default()
        };
        let html = super::super::email_html::render(&page, "en", None).html;
        assert!(html.contains("<a href=\"https://host.example\""));
        assert!(html.contains("<a href=\"https://end.example/a\""));
        assert_eq!(html.matches("<a href").count(), 2);
    }
}
