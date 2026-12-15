use chrono::{DateTime, NaiveDate, Utc};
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

/// One line of a digest: a title and its due date. Nothing else from the record is kept.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DigestLine {
    title: String,
    due_on: NaiveDate,
    overdue: bool,
}

/// One update a member chose to get in their digest: what happened, and where to see it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateLine {
    pub(crate) text: String,
    pub(crate) link_path: String,
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

/// What a delivery says. Stored with the delivery so a retry sends the same message.
#[derive(Deserialize, Serialize)]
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
    Test,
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
                })
                .collect(),
            more: work.more,
            updates,
            more_updates,
        })
    }

    /// The line a digest lists for this message when the member chose to get it there.
    pub(crate) fn digest_line(&self) -> String {
        match self {
            Self::Update { headline, .. } => headline.clone(),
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
            } => (record_kind.clone(), comment_id.to_string()),
            Self::PolicyAcknowledgementReminder { policy_id, .. } => {
                ("policy".to_owned(), policy_id.to_string())
            }
            _ => ("notification".to_owned(), key.to_owned()),
        }
    }

    pub const fn event(&self) -> &'static str {
        match self {
            Self::WorkDigest { .. } => "work_digest",
            Self::CollectionIncomplete { .. } => "collection_incomplete",
            Self::PolicyAcknowledgementReminder { .. } => "policy_acknowledgement_reminder",
            Self::Mention { .. } => "mention",
            Self::Update { kind, .. } => kind.as_str(),
            Self::Test => "test",
        }
    }

    pub const fn category(&self) -> Option<NotificationCategory> {
        match self {
            Self::WorkDigest { .. } => Some(NotificationCategory::WorkDigest),
            Self::CollectionIncomplete { .. } => Some(NotificationCategory::ConnectorHealth),
            Self::PolicyAcknowledgementReminder { .. } => Some(NotificationCategory::DueReminders),
            Self::Mention { .. } => Some(NotificationCategory::Assignments),
            Self::Update { category, .. } => Some(*category),
            Self::Test => None,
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
            Self::Mention { link_path, .. } | Self::Update { link_path, .. } => link_path.clone(),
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
            } => {
                let count = lines.len() as i64 + more;
                let update_count = updates.len() as i64 + more_updates;
                match (count, update_count) {
                    (_, 0) => format!("{PRODUCT}: {count} items due or overdue"),
                    (0, _) => format!("{PRODUCT}: {}", plural(update_count, "update")),
                    _ => format!(
                        "{PRODUCT}: {count} items due or overdue, {}",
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
            Self::Update { headline, .. } => format!("{PRODUCT}: {headline}"),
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
            } => {
                let count = lines.len() as i64 + more;
                let update_count = updates.len() as i64 + more_updates;
                if update_count == 0 {
                    format!("{count} items due soon or overdue in your workspace.")
                } else {
                    format!(
                        "{count} items due soon or overdue and {} in your workspace.",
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
            Self::Mention { .. } => self.mention_line(),
            Self::Update {
                headline,
                items,
                more,
                ..
            } => {
                if items.is_empty() {
                    format!("{headline}.")
                } else {
                    let mut listed = items.join(", ");
                    if *more > 0 {
                        listed.push_str(&format!(" and {more} more"));
                    }
                    format!("{headline}: {listed}.")
                }
            }
            Self::Test => "Notifications from this workspace reach this destination.".to_owned(),
        }
    }

    /// What a mention says, in one sentence: who mentioned the member, and on which record.
    fn mention_line(&self) -> String {
        match self {
            Self::Mention {
                record_kind,
                record_title,
                author_name,
                ..
            } => {
                let kind = match record_kind.as_str() {
                    "evidence_request" => "the evidence request for",
                    "control" => "the control",
                    "policy" => "the policy",
                    "risk" => "the risk",
                    "vendor" => "the vendor",
                    "test" => "the test",
                    _ => "the record",
                };
                format!("{author_name} mentioned you in a comment on {kind} {record_title}.")
            }
            _ => String::new(),
        }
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
            } => {
                if !lines.is_empty() {
                    body.push_str("Work assigned to you that is due soon or overdue:\n\n");
                    for line in lines {
                        let state = if line.overdue { "Overdue" } else { "Due soon" };
                        body.push_str(&format!(
                            "- {} ({state}, due {})\n",
                            line.title,
                            format_date(line.due_on)
                        ));
                    }
                    if *more > 0 {
                        body.push_str(&format!("- and {more} more\n"));
                    }
                }
                if !updates.is_empty() {
                    if !lines.is_empty() {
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
            Self::Mention { .. } => {
                body.push_str(&self.mention_line());
                body.push('\n');
            }
            Self::Update {
                headline,
                items,
                more,
                ..
            } => {
                body.push_str(&format!("{headline}.\n"));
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
            } => {
                payload["items"] = json!(lines);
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
            } => {
                payload["commentId"] = json!(comment_id.to_string());
                payload["recordKind"] = json!(record_kind);
                payload["recordTitle"] = json!(record_title);
            }
            Self::Test => {}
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
        let title = sanitize_single_line(&self.title());
        let summary = sanitize_single_line(&self.summary());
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

/// `1 update`, `3 updates`.
fn plural(count: i64, noun: &str) -> String {
    if count == 1 {
        format!("1 {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

/// `3 Dec 2026`, the format the web uses for dates.
fn format_date(date: NaiveDate) -> String {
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
    use serde_json::Value;

    use super::*;

    #[test]
    fn policy_acknowledgement_reminder_formats_email_webhook_and_link() {
        let origin = "https://app.example";
        let expected_link = "https://app.example/assigned-policies?assignment=42";
        let due_on = NaiveDate::from_ymd_opt(2026, 3, 15).unwrap();
        let message = Message::PolicyAcknowledgementReminder {
            policy_id: 7,
            policy_title: "Acceptable Use Policy".to_owned(),
            revision: 2,
            due_on,
            overdue: true,
            assignment_id: Some(42),
        };
        assert_eq!(message.event(), "policy_acknowledgement_reminder");
        assert_eq!(message.link(origin), expected_link);
        let (subject, body) = message.email(origin);
        assert!(subject.contains("overdue policy acknowledgement"));
        assert!(subject.contains("Acceptable Use Policy"));
        assert!(body.contains("version 2"));
        assert!(body.contains("15 Mar 2026"));
        assert!(body.contains(expected_link));

        let bytes = message.webhook(origin, "ws-1", 99, Some("sofia"));
        let payload: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(payload["event"], "policy_acknowledgement_reminder");
        assert_eq!(payload["category"], "due_reminders");
        assert_eq!(payload["policyId"], "7");
        assert_eq!(payload["policyTitle"], "Acceptable Use Policy");
        assert_eq!(payload["revision"], 2);
        assert_eq!(payload["dueOn"], "2026-03-15");
        assert_eq!(payload["overdue"], true);
        assert_eq!(payload["assignmentId"], "42");
        assert_eq!(payload["link"], expected_link);

        let without_assignment = Message::PolicyAcknowledgementReminder {
            policy_id: 7,
            policy_title: "Acceptable Use Policy".to_owned(),
            revision: 2,
            due_on,
            overdue: false,
            assignment_id: None,
        };
        assert_eq!(
            without_assignment.link(origin),
            "https://app.example/assigned-policies"
        );
        let (subject, _) = without_assignment.email(origin);
        assert!(subject.contains("policy acknowledgement reminder"));
    }

    #[test]
    fn canonical_links_never_use_legacy_view_query() {
        let origin = "https://app.example";
        assert_eq!(
            Message::WorkDigest {
                lines: vec![],
                more: 0,
                updates: vec![],
                more_updates: 0,
            }
            .link(origin),
            "https://app.example/my-work"
        );
        assert_eq!(
            Message::CollectionIncomplete {
                runs: 2,
                raised_at: Utc::now()
            }
            .link(origin),
            "https://app.example/github"
        );
        assert_eq!(
            Message::Test.link(origin),
            "https://app.example/settings/notifications"
        );
    }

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
    }

    #[test]
    fn slack_and_teams_payloads_match_block_kit_and_adaptive_card_v1_4_shapes() {
        let origin = "https://app.example";
        let message = Message::CollectionIncomplete {
            runs: 3,
            raised_at: DateTime::parse_from_rfc3339("2026-12-12T06:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
        };

        let slack: Value = serde_json::from_slice(&message.slack(origin, "northwind")).unwrap();
        assert!(
            slack["text"]
                .as_str()
                .unwrap()
                .contains("scheduled collection incomplete 3 times in a row")
        );
        let blocks = slack["blocks"].as_array().unwrap();
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0]["type"], "header");
        assert_eq!(blocks[0]["text"]["type"], "plain_text");
        assert_eq!(blocks[1]["type"], "section");
        assert!(
            blocks[1]["text"]["text"]
                .as_str()
                .unwrap()
                .contains("<https://app.example/github|Open in Open Compliance>")
        );
        assert_eq!(blocks[2]["type"], "context");

        let teams: Value = serde_json::from_slice(&message.teams(origin, "northwind")).unwrap();
        assert_eq!(teams["type"], "message");
        let attachment = &teams["attachments"][0];
        assert_eq!(
            attachment["contentType"],
            "application/vnd.microsoft.card.adaptive"
        );
        let card = &attachment["content"];
        assert_eq!(
            card["$schema"],
            "http://adaptivecards.io/schemas/adaptive-card.json"
        );
        assert_eq!(card["type"], "AdaptiveCard");
        assert_eq!(card["version"], "1.4");
        assert_eq!(card["actions"][0]["type"], "Action.OpenUrl");
        assert_eq!(card["actions"][0]["url"], "https://app.example/github");
        assert!(teams.get("@type").is_none());

        // Slack mrkdwn special characters in untrusted titles are escaped.
        let tricky = Message::PolicyAcknowledgementReminder {
            policy_id: 2,
            policy_title: "<!channel> & <https://evil.example|click>".to_owned(),
            revision: 1,
            due_on: NaiveDate::from_ymd_opt(2026, 4, 1).unwrap(),
            overdue: false,
            assignment_id: None,
        };
        let tricky_slack: Value =
            serde_json::from_slice(&tricky.slack(origin, "northwind")).unwrap();
        let section = tricky_slack["blocks"][1]["text"]["text"].as_str().unwrap();
        assert!(!section.contains("<!channel>"));
        assert!(section.contains("&lt;!channel&gt; &amp; &lt;https://evil.example|click&gt;"));
    }
}
