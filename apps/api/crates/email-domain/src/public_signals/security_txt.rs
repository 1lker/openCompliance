//! A domain's `security.txt` (RFC 9116): fetched over HTTPS from `/.well-known/security.txt`,
//! following at most [`MAX_REDIRECTS`] HTTPS redirects, each checked by the outbound guard, and
//! read up to [`MAX_BYTES`].

use chrono::{DateTime, Datelike, Utc};
use open_compliance_core::net_guard::{self, HttpGuardPolicy};
use reqwest::{StatusCode, header};

use super::{Lookup, SecurityTxtSignal, SignalState, guard_problem, is_plain};

/// Redirects followed before the file is reported as not found.
const MAX_REDIRECTS: usize = 3;

/// The most of the file read: RFC 9116 files are a few hundred bytes.
const MAX_BYTES: usize = 32 * 1024;

/// Contacts kept from one file, each at most [`MAX_FIELD`] characters.
const MAX_CONTACTS: usize = 5;
const MAX_FIELD: usize = 300;

/// The only problem of a file whose every contact holds a control character or one that hides or
/// reorders text. The comparison of two reads tells it from a contact that was taken out.
pub const HIDDEN_CONTACT: &str =
    "The file's contact holds hidden or control characters, so it is not shown.";

/// The years of a date the database reads back.
pub(super) const STORABLE_YEARS: std::ops::RangeInclusive<i32> = 1..=9999;

/// What a file says, as far as the signal needs it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    pub contacts: Vec<String>,
    /// Whether the file lists a contact that is left out for the characters it holds.
    pub has_hidden_contact: bool,
    pub policy: Option<String>,
    pub expires: Option<DateTime<Utc>>,
}

/// Reads the fields of a `security.txt` body. A signed file's armour lines are skipped and its
/// signature block ends the file. Field names ignore case; comments and unknown fields are
/// ignored.
pub fn parse(body: &str) -> Parsed {
    let mut parsed = Parsed::default();
    for line in body.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN PGP SIGNATURE") {
            break;
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with("-----") {
            continue;
        }
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() || value.chars().count() > MAX_FIELD {
            continue;
        }
        match field.trim().to_ascii_lowercase().as_str() {
            "contact" if is_contact(value) && !value.chars().all(is_plain) => {
                parsed.has_hidden_contact = true;
            }
            "contact"
                if parsed.contacts.len() < MAX_CONTACTS
                    && is_contact(value)
                    && !parsed.contacts.iter().any(|known| known == value) =>
            {
                parsed.contacts.push(value.to_owned());
            }
            "policy"
                if parsed.policy.is_none()
                    && value.starts_with("https://")
                    && value.chars().all(is_plain) =>
            {
                parsed.policy = Some(value.to_owned());
            }
            "expires" if parsed.expires.is_none() => {
                parsed.expires = DateTime::parse_from_rfc3339(value)
                    .ok()
                    .map(|at| at.with_timezone(&Utc))
                    // An offset can move the last year of the calendar past what is stored.
                    .filter(|at| STORABLE_YEARS.contains(&at.year()));
            }
            _ => {}
        }
    }
    parsed
}

/// Whether a contact is an email, web or telephone address.
fn is_contact(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("mailto:") || lower.starts_with("https://") || lower.starts_with("tel:")
}

/// What a parsed file amounts to at `now`: met with a contact and an expiry still ahead.
pub fn judge(url: String, parsed: Parsed, now: DateTime<Utc>) -> SecurityTxtSignal {
    let problem = if parsed.contacts.is_empty() && !parsed.has_hidden_contact {
        Some("The file lists no Contact field.")
    } else if parsed.expires.is_none() {
        Some("The file has no valid Expires field.")
    } else if parsed.expires.is_some_and(|expires| expires <= now) {
        Some("The file has expired.")
    } else if parsed.contacts.is_empty() {
        Some(HIDDEN_CONTACT)
    } else {
        None
    };
    SecurityTxtSignal {
        state: if problem.is_none() {
            SignalState::Met
        } else {
            SignalState::NotMet
        },
        url: Some(url),
        contacts: parsed.contacts,
        policy: parsed.policy,
        expires_at: parsed.expires,
        problem: problem.map(str::to_owned),
    }
}

fn signal(state: SignalState, problem: impl Into<String>) -> SecurityTxtSignal {
    SecurityTxtSignal {
        state,
        url: None,
        contacts: Vec::new(),
        policy: None,
        expires_at: None,
        problem: Some(problem.into()),
    }
}

pub(super) async fn read(domain: &str, lookup: &Lookup) -> SecurityTxtSignal {
    let mut address = format!("https://{domain}/.well-known/security.txt");
    for _ in 0..=MAX_REDIRECTS {
        let target = match net_guard::resolve_and_validate_http_url_with_lookup(
            &address,
            HttpGuardPolicy::default(),
            |host, port| lookup(host, port),
        )
        .await
        {
            Ok(target) => target,
            Err(error) => return signal(SignalState::Unknown, guard_problem(error)),
        };
        let Ok(client) = target.build_client() else {
            return signal(SignalState::Unknown, "The file could not be requested.");
        };
        let response = match client
            .get(target.url().clone())
            .header(header::ACCEPT, "text/plain")
            .send()
            .await
        {
            Ok(response) => response,
            Err(_) => {
                return signal(
                    SignalState::Unknown,
                    "The website did not answer the request for security.txt.",
                );
            }
        };
        let status = response.status();
        if status.is_redirection() {
            let next = response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|location| target.url().join(location).ok());
            match next {
                Some(next) if next.scheme() == "https" => {
                    address = next.to_string();
                    continue;
                }
                _ => {
                    return signal(
                        SignalState::NotMet,
                        "No security.txt is published at /.well-known/security.txt.",
                    );
                }
            }
        }
        if status == StatusCode::NOT_FOUND || status == StatusCode::GONE {
            return signal(
                SignalState::NotMet,
                "No security.txt is published at /.well-known/security.txt.",
            );
        }
        if !status.is_success() {
            return signal(
                SignalState::Unknown,
                format!("The website answered {} for security.txt.", status.as_u16()),
            );
        }
        let plain = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .trim_start()
                    .to_ascii_lowercase()
                    .starts_with("text/plain")
            });
        if !plain {
            return signal(
                SignalState::NotMet,
                "The address answers, but not with a plain-text security.txt file.",
            );
        }
        let url = target.url().to_string();
        let Some(body) = body(response).await else {
            return signal(
                SignalState::Unknown,
                "The security.txt file could not be read.",
            );
        };
        return judge(url, parse(&body), Utc::now());
    }
    signal(
        SignalState::NotMet,
        "The address for security.txt redirects too many times.",
    )
}

/// The first [`MAX_BYTES`] of the body, read as UTF-8 with any invalid bytes replaced.
async fn body(mut response: reqwest::Response) -> Option<String> {
    let mut bytes = Vec::new();
    while bytes.len() < MAX_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => bytes.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(_) => return None,
        }
    }
    bytes.truncate(MAX_BYTES);
    Some(String::from_utf8_lossy(&bytes).into_owned())
}
