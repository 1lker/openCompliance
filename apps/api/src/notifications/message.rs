use chrono::{DateTime, Datelike, NaiveDate, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;

use crate::my_work::DueWork;

/// Version of the webhook payload and of its signature scheme.
pub(crate) const WEBHOOK_VERSION: u8 = 1;
pub(crate) const SIGNATURE_HEADER: &str = "x-open-compliance-signature";
pub(crate) const TIMESTAMP_HEADER: &str = "x-open-compliance-timestamp";
const SIGNATURE_PREFIX: &str = "v1=";
const PRODUCT: &str = "Open Compliance";
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// One line of a digest: a title and its due date. Nothing else from the record is kept.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DigestLine {
    title: String,
    due_on: NaiveDate,
    overdue: bool,
}

/// What a delivery says. Stored with the delivery so a retry sends the same message.
#[derive(Deserialize, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub(crate) enum Message {
    WorkDigest {
        lines: Vec<DigestLine>,
        more: i64,
    },
    #[serde(rename_all = "camelCase")]
    CollectionIncomplete {
        runs: i64,
        raised_at: DateTime<Utc>,
    },
    Test,
}

impl Message {
    pub(crate) fn digest(work: DueWork) -> Option<Self> {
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

    pub(crate) const fn event(&self) -> &'static str {
        match self {
            Self::WorkDigest { .. } => "work_digest",
            Self::CollectionIncomplete { .. } => "collection_incomplete",
            Self::Test => "test",
        }
    }

    /// The signed-in view the message points to. Opening it still requires sign-in.
    fn link(&self, origin: &str) -> String {
        let view = match self {
            Self::WorkDigest { .. } => "my-work",
            Self::CollectionIncomplete { .. } => "github",
            Self::Test => "notifications",
        };
        format!("{origin}/?view={view}")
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
            Self::Test => format!("{PRODUCT}: test message"),
        }
    }

    /// Subject and plain text body of the email.
    pub(crate) fn email(&self, origin: &str) -> (String, String) {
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
            Self::Test => body.push_str("Notifications from this workspace reach you.\n"),
        }
        body.push_str(&format!(
            "\nOpen {PRODUCT} to see the details (sign-in required):\n{}\n",
            self.link(origin)
        ));
        (self.title(), body)
    }

    /// The versioned webhook payload.
    pub(crate) fn webhook(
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
            Self::Test => {}
        }
        payload.to_string().into_bytes()
    }
}

/// `3 Dec 2026`, the format the web uses for dates.
fn format_date(date: NaiveDate) -> String {
    let month = MONTHS[date.month0() as usize];
    format!("{} {month} {}", date.day(), date.year())
}

fn mac(secret: &[u8], timestamp: i64, body: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts a key of any length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    mac
}

/// The signature header value: HMAC-SHA256 over `<timestamp>.<body>` with the webhook secret.
pub(crate) fn sign(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    let digest = mac(secret, timestamp, body).finalize().into_bytes();
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{SIGNATURE_PREFIX}{hex}")
}

/// What a receiver does: recompute the signature and compare in constant time.
#[cfg(test)]
pub(crate) fn verify(secret: &[u8], timestamp: i64, body: &[u8], signature: &str) -> bool {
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
