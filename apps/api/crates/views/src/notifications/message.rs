use chrono::{DateTime, NaiveDate, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;

use crate::my_work::DueWork;

/// Version of the webhook payload and of its signature scheme.
pub const WEBHOOK_VERSION: u8 = 1;
pub const SIGNATURE_HEADER: &str = "x-open-compliance-signature";
pub const TIMESTAMP_HEADER: &str = "x-open-compliance-timestamp";
const SIGNATURE_PREFIX: &str = "v1=";
const PRODUCT: &str = "Open Compliance";
/// One line of a digest: a title and its due date. Nothing else from the record is kept.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DigestLine {
    title: String,
    due_on: NaiveDate,
    overdue: bool,
}

/// What a delivery says. Stored with the delivery so a retry sends the same message.
#[derive(Deserialize, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Message {
    WorkDigest {
        lines: Vec<DigestLine>,
        more: i64,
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
    Test,
}

impl Message {
    pub fn digest(work: DueWork) -> Option<Self> {
        (!work.items.is_empty()).then(|| Self::WorkDigest {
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
        })
    }

    pub const fn event(&self) -> &'static str {
        match self {
            Self::WorkDigest { .. } => "work_digest",
            Self::CollectionIncomplete { .. } => "collection_incomplete",
            Self::PolicyAcknowledgementReminder { .. } => "policy_acknowledgement_reminder",
            Self::Test => "test",
        }
    }

    /// The signed-in view the message points to. Opening it still requires sign-in.
    fn link(&self, origin: &str) -> String {
        match self {
            Self::WorkDigest { .. } => format!("{origin}/?view=my-work"),
            Self::CollectionIncomplete { .. } => format!("{origin}/?view=github"),
            Self::PolicyAcknowledgementReminder {
                assignment_id: Some(id),
                ..
            } => format!("{origin}/assigned-policies?assignment={id}"),
            Self::PolicyAcknowledgementReminder {
                assignment_id: None,
                ..
            } => format!("{origin}/assigned-policies"),
            Self::Test => format!("{origin}/?view=notifications"),
        }
    }

    fn title(&self) -> String {
        match self {
            Self::WorkDigest { lines, more } => {
                let count = lines.len() as i64 + more;
                format!("{PRODUCT}: {count} items due or overdue")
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
            Self::Test => format!("{PRODUCT}: test message"),
        }
    }

    /// Subject and plain text body of the email.
    pub fn email(&self, origin: &str) -> (String, String) {
        let mut body = String::new();
        match self {
            Self::WorkDigest { lines, more } => {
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
            Self::Test => body.push_str("Notifications from this workspace reach you.\n"),
        }
        body.push_str(&format!(
            "\nOpen {PRODUCT} to see the details (sign-in required):\n{}\n",
            self.link(origin)
        ));
        (self.title(), body)
    }

    /// The versioned webhook payload.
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
            "workspaceId": workspace,
            "deliveryId": delivery,
            "recipientMemberId": recipient,
            "title": self.title(),
            "link": self.link(origin),
        });
        match self {
            Self::WorkDigest { lines, more } => {
                payload["items"] = json!(lines);
                payload["more"] = json!(more);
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
            Self::Test => {}
        }
        payload.to_string().into_bytes()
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
}
