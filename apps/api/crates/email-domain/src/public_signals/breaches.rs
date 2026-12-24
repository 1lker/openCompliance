//! Public breach notices for a domain, from Have I Been Pwned's breach catalogue: the one request
//! is `GET /api/v3/breaches?Domain=<domain>`, which needs no key. The catalogue is licensed
//! CC BY 4.0, so every place that shows a notice names Have I Been Pwned and links to it. A domain
//! is asked for when an operator adds it, by a read or a review at most once a minute, and by the
//! vendor schedule once in its interval.
//!
//! A notice is a fact with the time it was read: which breach the catalogue lists for the domain,
//! its date, how many accounts and which kinds of data. It is never a rating, and it is not
//! counted among the signals. Only those fields are kept: never the catalogue's HTML description.

use std::{io, time::Duration};

use chrono::{DateTime, Datelike, NaiveDate, Utc};
use open_compliance_core::{
    config::invalid_setting,
    net_guard::{self, HttpGuardPolicy},
};
use reqwest::{Url, header};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use super::{Lookup, is_plain, is_public, security_txt::STORABLE_YEARS};

const CATALOGUE: &str = "https://haveibeenpwned.com/api/v3/breaches";

/// The catalogue's own page, named wherever a notice shows: its licence asks for it.
pub const SOURCE: &str = "https://haveibeenpwned.com/";

/// How long the catalogue may take. Shorter than a review's read budget, so a slow catalogue
/// leaves the notices unread and never costs the domain's other signals.
const BUDGET: Duration = Duration::from_secs(3);

/// The most of the answer read; one breach is about two kilobytes.
const MAX_BYTES: usize = 256 * 1024;

const MAX_NOTICES: usize = 20;
const MAX_DATA_CLASSES: usize = 30;
const MAX_TEXT: usize = 120;

/// The setting that keeps vendor domains from the catalogue.
pub const SETTING: &str = "OPEN_COMPLIANCE_VENDOR_BREACH_NOTICES";

/// Whether the catalogue may be asked, from [`SETTING`]'s value: yes when it is not set. Any other
/// word is refused, so a mistyped "off" stops the server and never sends a domain out.
pub fn enabled(value: Option<&str>) -> io::Result<bool> {
    match value.map(|raw| raw.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "on" | "true" | "1") => Ok(true),
        Some("off" | "false" | "0") => Ok(false),
        Some(_) => Err(invalid_setting(SETTING, "must be on or off")),
    }
}

/// One breach the catalogue lists for the domain.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BreachNotice {
    /// The catalogue's title for the breach.
    pub title: String,
    /// The day the breach happened, as the catalogue states it.
    pub breach_date: NaiveDate,
    /// When the catalogue listed the breach.
    pub listed_at: DateTime<Utc>,
    /// How many accounts the catalogue counts in the breach.
    pub accounts: i64,
    /// The kinds of data exposed, in the catalogue's words, such as `Email addresses`.
    pub data_classes: Vec<String>,
    /// False when the catalogue could not verify the breach.
    pub verified: bool,
}

/// What the catalogue lists for a domain.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Listing {
    pub notices: Vec<BreachNotice>,
    /// How many of its entries could not be read, as one without a usable date.
    pub unreadable: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Listed {
    title: String,
    breach_date: NaiveDate,
    added_date: DateTime<Utc>,
    pwn_count: i64,
    #[serde(default)]
    data_classes: Vec<String>,
    #[serde(default)]
    is_verified: bool,
}

/// Whether an entry is a breach of `domain`: not one of another domain, fabricated or a spam list.
/// An entry that names no domain counts, because the catalogue was asked for this one.
fn is_breach_of(entry: &Value, domain: &str) -> bool {
    let is_set = |flag: &str| entry[flag].as_bool() == Some(true);
    entry["Domain"]
        .as_str()
        .is_none_or(|named| named.eq_ignore_ascii_case(site(domain)))
        && !is_set("IsFabricated")
        && !is_set("IsSpamList")
}

/// The entry as the record may keep it, or `None` when a fact it needs is missing or unusable.
fn notice(entry: Value) -> Option<BreachNotice> {
    let item: Listed = serde_json::from_value(entry).ok()?;
    let is_usable = item.pwn_count >= 0
        && STORABLE_YEARS.contains(&item.breach_date.year())
        && STORABLE_YEARS.contains(&item.added_date.year());
    is_usable.then_some(())?;
    Some(BreachNotice {
        title: text(&item.title)?,
        breach_date: item.breach_date,
        listed_at: item.added_date,
        accounts: item.pwn_count,
        data_classes: item
            .data_classes
            .iter()
            .filter_map(|class| text(class))
            .take(MAX_DATA_CLASSES)
            .collect(),
        verified: item.is_verified,
    })
}

/// Text the record may show: trimmed, with only plain characters, at most [`MAX_TEXT`] long.
fn text(raw: &str) -> Option<String> {
    let kept: String = raw
        .trim()
        .chars()
        .filter(|c| is_plain(*c))
        .take(MAX_TEXT)
        .collect();
    (!kept.is_empty()).then_some(kept)
}

/// The domain the catalogue is asked about: a `www.` name is the site of its parent.
fn site(domain: &str) -> &str {
    domain.strip_prefix("www.").unwrap_or(domain)
}

/// What a catalogue answer lists for `domain`, newest breach first, or `None` when the answer is
/// not a list. Each entry is read on its own, so one that cannot be read hides no other: it is
/// counted, and nobody is told that the catalogue lists less than it does.
pub fn parse(body: &str, domain: &str) -> Option<Listing> {
    let entries: Vec<Value> = serde_json::from_str(body).ok()?;
    let mut listing = Listing::default();
    for entry in entries {
        if !is_breach_of(&entry, domain) {
            continue;
        }
        match notice(entry) {
            Some(notice) => listing.notices.push(notice),
            None => listing.unreadable += 1,
        }
    }
    listing.notices.sort_by(|a, b| {
        b.breach_date
            .cmp(&a.breach_date)
            .then_with(|| a.title.cmp(&b.title))
    });
    listing.notices.truncate(MAX_NOTICES);
    Some(listing)
}

/// What the catalogue lists for `domain`: no notice when it lists none, `None` when the
/// catalogue could not be read, so nothing is claimed.
pub(super) async fn read(domain: &str, lookup: &Lookup) -> Option<Listing> {
    tokio::time::timeout(BUDGET, fetch(domain, lookup))
        .await
        .ok()?
}

async fn fetch(domain: &str, lookup: &Lookup) -> Option<Listing> {
    // The name of a host inside somebody's network must not leave it.
    if is_public(domain, lookup).await != Some(true) {
        return None;
    }
    let url = Url::parse_with_params(CATALOGUE, [("Domain", site(domain))]).ok()?;
    let target = net_guard::resolve_and_validate_http_url_with_lookup(
        url.as_str(),
        HttpGuardPolicy::default(),
        |host, port| lookup(host, port),
    )
    .await
    .ok()?;
    let mut response = target
        .build_client()
        .ok()?
        .get(target.url().clone())
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len() + chunk.len() > MAX_BYTES {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    let listing = parse(std::str::from_utf8(&bytes).ok()?, domain)?;
    if listing.unreadable > 0 {
        tracing::warn!(
            domain,
            unreadable = listing.unreadable,
            "Entries of the breach catalogue could not be read"
        );
    }
    Some(listing)
}

/// Called from the security.txt parsing test: the catalogue's answer is untrusted, so only
/// breaches of the asked domain are kept, and only as plain facts.
#[cfg(test)]
pub(super) fn notices_keep_only_real_breaches_of_the_asked_domain() {
    let body = r#"[
      {"Name":"Old","Title":"Vendor (2019)","Domain":"vendor.example","BreachDate":"2019-03-01",
       "AddedDate":"2019-04-02T00:00:00Z","PwnCount":120,"Description":"<a href=\"x\">html</a>",
       "DataClasses":["Email addresses","Pass\u0007\u202ewords"],"IsVerified":true},
      {"Name":"New","Title":"Vendor","Domain":"Vendor.Example","BreachDate":"2024-10-04",
       "AddedDate":"2024-12-04T00:00:00Z","PwnCount":5,"DataClasses":[],"IsVerified":false},
      {"Name":"Other","Title":"Other","Domain":"other.example","BreachDate":"2024-01-01",
       "AddedDate":"2024-01-02T00:00:00Z","PwnCount":1,"IsVerified":true},
      {"Name":"Fake","Title":"Fake","Domain":"vendor.example","BreachDate":"2024-01-01",
       "AddedDate":"2024-01-02T00:00:00Z","PwnCount":1,"IsVerified":false,"IsFabricated":true},
      {"Name":"Spam","Title":"Spam","Domain":"vendor.example","BreachDate":"2024-01-01",
       "AddedDate":"2024-01-02T00:00:00Z","PwnCount":1,"IsVerified":true,"IsSpamList":true}
    ]"#;
    let listing = parse(body, "www.vendor.example").expect("the catalogue's JSON");
    assert_eq!(listing.unreadable, 0);
    let notices = listing.notices;
    assert_eq!(
        notices
            .iter()
            .map(|notice| (notice.title.as_str(), notice.accounts, notice.verified))
            .collect::<Vec<_>>(),
        [("Vendor", 5, false), ("Vendor (2019)", 120, true)]
    );
    assert_eq!(notices[1].data_classes, ["Email addresses", "Passwords"]);
    assert_eq!(parse("<html>blocked</html>", "vendor.example"), None);
    assert_eq!(parse("[]", "vendor.example"), Some(Listing::default()));
    // An entry that cannot be read is counted and hides no other.
    for (fact, unusable) in [
        ("\"2019-03-01\"", "\"0000-03-01\""),
        ("\"2019-03-01\"", "\"\""),
        ("120", "null"),
    ] {
        let listing = parse(&body.replace(fact, unusable), "vendor.example").expect("a list");
        assert_eq!(
            (listing.notices.len(), listing.unreadable),
            (1, 1),
            "{unusable}"
        );
        assert_eq!(listing.notices[0].title, "Vendor");
    }
    for off in ["off", " OFF ", "false", "0"] {
        assert!(!enabled(Some(off)).expect("an accepted word"), "{off}");
    }
    assert!(enabled(None).expect("not set"));
    assert!(enabled(Some("of")).is_err());
}
