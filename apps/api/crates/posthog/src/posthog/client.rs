//! Bounded, same-origin GETs. Pagination links never receive credentials.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::Utc;
use open_compliance_connectors::{http::retry_after_header, secret_file};
const BACKOFF_DOUBLINGS: u32 = 2;
use reqwest::{
    Client, StatusCode,
    header::{self, HeaderMap},
    redirect::Policy,
};
use serde_json::Value;
use tokio::time::Instant;
use url::Url;

use super::rules::{Fact, Source, SourceError};
/// PostHog auth token held in memory only for one run; never prints and is wiped on drop.
pub struct AuthToken(String);

impl fmt::Debug for AuthToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthToken(..)")
    }
}

impl Drop for AuthToken {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

impl AuthToken {
    /// Trims surrounding whitespace; returns `None` when empty or containing whitespace,
    /// control characters, or non-ASCII bytes.
    pub fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        let mut formatted = format!("Bearer {trimmed}");
        if header::HeaderValue::from_str(&formatted).is_err() {
            secret_file::wipe_string(&mut formatted);
            return None;
        }
        Some(Self(formatted))
    }

    fn header_value(&self) -> Result<header::HeaderValue, SourceError> {
        let mut value =
            header::HeaderValue::from_str(&self.0).map_err(|_| SourceError::Authentication)?;
        value.set_sensitive(true);
        Ok(value)
    }
}

pub struct Posthog {
    pub(super) origin: Url,
}
struct Session {
    client: Client,
}
impl Session {
    /// One GET request with bounded HTTP 429 retry honoring `Retry-After`, clamped to
    /// `deadline`. Redirects are never followed. Returns the body and the response headers.
    async fn fetch_page(
        &self,
        url: Url,
        token: &AuthToken,
        deadline: Instant,
    ) -> Result<(Vec<u8>, HeaderMap), SourceError> {
        use open_compliance_core::connector_response_limit::{BodyReadError, read_response_body};
        let mut rate_limited = false;
        let mut retries = 0u32;
        let ran_out = |rate_limited: bool| {
            if rate_limited {
                SourceError::RateLimited
            } else {
                SourceError::Unavailable
            }
        };
        loop {
            if Instant::now() >= deadline {
                return Err(ran_out(rate_limited));
            }
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, token.header_value()?);
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) => return Err(ran_out(rate_limited)),
            };
            match response.status() {
                StatusCode::OK => {
                    let headers = response.headers().clone();
                    return match read_response_body(response, Some(deadline), Some(4 * 1024 * 1024))
                        .await
                    {
                        Ok(bytes) => Ok((bytes, headers)),
                        Err(BodyReadError::TooLarge) => Err(SourceError::ResponseTooLarge),
                        Err(BodyReadError::TimedOut) => Err(ran_out(rate_limited)),
                        Err(BodyReadError::Transport) => Err(SourceError::Unavailable),
                    };
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::FORBIDDEN => return Err(SourceError::PermissionDenied),
                StatusCode::NOT_FOUND => return Err(SourceError::NotFound),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(SourceError::RateLimited);
                    }
                    let wait = retry_after_header(response.headers(), Utc::now())
                        .filter(|wait| !wait.is_zero())
                        .unwrap_or_else(|| {
                            Duration::from_secs(1).saturating_mul(2u32.pow(retries))
                        });
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(SourceError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                _ => return Err(SourceError::Unavailable),
            }
        }
    }
}

// Resolve once per collection and pin all connections to those addresses, including retries.
fn public(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v) => {
            !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_documentation()
                && !matches!(
                    v.octets(),
                    [0 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [192, 0, 0, ..]
                        | [192, 88, 99, ..]
                        | [198, 18 | 19, ..]
                )
        }
        std::net::IpAddr::V6(v) => {
            matches!(v.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    v.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, ..]
                )
        }
    }
}
impl Posthog {
    pub(super) async fn collect(
        &self,
        key: &AuthToken,
        org: &str,
        project: u64,
        deadline: Instant,
    ) -> [Source; 8] {
        let Ok(Ok(session)) = tokio::time::timeout_at(deadline, self.session()).await else {
            return std::array::from_fn(|_| Source::gap(SourceError::Unavailable));
        };
        let root = format!("/api/organizations/{org}/");
        let api = Api {
            session,
            key,
            origin: &self.origin,
            deadline,
        };
        let org_data = api.get(&root).await.and_then(|v| {
            if v["id"].as_str() == Some(org) {
                Ok(v)
            } else {
                Err(SourceError::InvalidResponse)
            }
        });
        let [two_factor, invite] = settings(
            &org_data,
            org,
            "Organization",
            ["enforce_2fa", "members_can_invite"],
        );
        // PostHog stores enforce_2fa as a nullable flag and enforces only `true`; null is off.
        let two_factor = match &org_data {
            Ok(v) if v.get("enforce_2fa") == Some(&Value::Null) => {
                Source::single(org, &named("Organization", org, v), Some(false))
            }
            _ => two_factor,
        };
        // A non-admin can see just a project-scoped subset, even with a successful list.
        let members = match org_data.as_ref() {
            Ok(v) if matches!(v["membership_level"].as_u64(), Some(8 | 15)) => {
                match v["member_count"].as_u64() {
                    Some(count) => {
                        api.list(&format!("{root}members/"), true, Some(count))
                            .await
                    }
                    None => Source::gap(SourceError::InvalidResponse),
                }
            }
            _ => Source::gap(SourceError::UnverifiedScope),
        };
        let domains = if matches!(
            self.origin.host_str(),
            Some("us.posthog.com" | "eu.posthog.com")
        ) || (cfg!(test) && self.origin.host_str() == Some("127.0.0.1"))
        {
            api.list(&format!("{root}domains/"), false, None).await
        } else {
            Source::gap(SourceError::Unsupported)
        };
        let project_data = api
            .get(&format!("{root}projects/{project}/"))
            .await
            .and_then(|v| {
                if v["id"].as_u64() == Some(project) && v["organization"].as_str() == Some(org) {
                    Ok(v)
                } else {
                    Err(SourceError::InvalidResponse)
                }
            });
        let [ips, recording] = settings(
            &project_data,
            &project.to_string(),
            "Project",
            ["anonymize_ips", "session_recording_opt_in"],
        );
        // Never query a project-scoped endpoint until its organization has been verified.
        let (retention, access) = match project_data {
            Ok(v) => {
                let id = project.to_string();
                let label = named("Project", &id, &v);
                let retention = match api
                    .get(&format!("/api/projects/{project}/events_retention/"))
                    .await
                {
                    Ok(v) => retention_source(&v, &id, &label),
                    Err(e) => Source::gap(e),
                };
                let access = match api
                    .get(&format!(
                        "{root}projects/{project}/access_control_defaults/"
                    ))
                    .await
                {
                    Ok(v) => {
                        let level = v["project_access_level"].as_str();
                        let known = level.is_some_and(|l| {
                            v["available_project_levels"]
                                .as_array()
                                .is_some_and(|levels| levels.iter().any(|a| a == l))
                        });
                        Source::single(
                            &id,
                            &label,
                            match level.filter(|_| known) {
                                Some("none") => Some(true),
                                Some("member" | "admin") => Some(false),
                                _ => None,
                            },
                        )
                    }
                    Err(e) => Source::gap(e),
                };
                (retention, access)
            }
            Err(e) => (Source::gap(e), Source::gap(SourceError::UnverifiedScope)),
        };
        [
            members, two_factor, invite, domains, ips, recording, retention, access,
        ]
    }
    async fn session(&self) -> Result<Session, SourceError> {
        let host = self.origin.host_str().ok_or(SourceError::InvalidResponse)?;
        let builder = Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(20));
        #[cfg(test)]
        if host == "127.0.0.1" {
            return Ok(Session {
                client: builder.build().unwrap(),
            });
        }
        let addresses: Vec<_> = tokio::net::lookup_host((host, self.origin.port().unwrap_or(443)))
            .await
            .map_err(|_| SourceError::Unavailable)?
            .collect();
        if addresses.is_empty() || addresses.iter().any(|a| !public(a.ip())) {
            return Err(SourceError::Unavailable);
        }
        builder
            .https_only(true)
            .resolve_to_addrs(host, &addresses)
            .build()
            .map(|client| Session { client })
            .map_err(|_| SourceError::Unavailable)
    }
}
/// The period that deletes the project's events: the queryable window when PostHog enforces one,
/// else the period set for the project or organization once a cleanup is scheduled by it, else
/// PostHog's default period when its cleanup deletes past it. Passes with the months, fails when
/// PostHog reports that no period deletes the project's events.
fn retention_source(v: &Value, id: &str, label: &str) -> Source {
    let months = |key: &str| match v.get(key) {
        Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .filter(|months| *months > 0)
            .map(Some)
            .ok_or(SourceError::InvalidResponse),
        None => Err(SourceError::InvalidResponse),
    };
    let found = (|| {
        if let Some(months) = months("retention_months")? {
            return Ok(Some((months, "")));
        }
        let set = months("project_retention_months")?.or(months("organization_retention_months")?);
        let scheduled = !matches!(v.get("next_deletion_on"), None | Some(Value::Null));
        if let Some(months) = set.filter(|_| scheduled) {
            return Ok(Some((months, "")));
        }
        match v.get("default_period_deletes").and_then(Value::as_bool) {
            Some(true) => Ok(months("default_retention_months")?.map(|m| (m, ", PostHog default"))),
            Some(false) => Ok(None),
            None => Err(SourceError::InvalidResponse),
        }
    })();
    match found {
        Ok(Some((months, note))) => {
            Source::single(id, &format!("{label} ({months} months{note})"), Some(true))
        }
        Ok(None) => Source::single(id, label, Some(false)),
        Err(error) => Source::gap(error),
    }
}
fn settings(
    data: &Result<Value, SourceError>,
    id: &str,
    kind: &str,
    keys: [&str; 2],
) -> [Source; 2] {
    keys.map(|key| match data {
        Ok(v) => Source::single(id, &named(kind, id, v), v[key].as_bool()),
        Err(e) => Source::gap(*e),
    })
}
/// The longest name PostHog reports that a label keeps: an email, a domain, an organization or
/// project name. A label adds at most "Organization " or " (Administrator)" to it and must stay
/// within the 256 characters a failing resource's name may have.
const NAME_MAX: usize = 200;

/// Characters that change how text around them reads without showing themselves: zero-width
/// characters, bidirectional embeddings, overrides and isolates, and the byte-order mark.
fn hides_or_reorders(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// A name PostHog reported, when it is one people can read.
fn readable(value: &Value) -> Option<&str> {
    value
        .as_str()
        .map(str::trim)
        .filter(|name| !name.is_empty() && name.chars().count() <= NAME_MAX)
        .filter(|name| !name.chars().any(|c| c.is_control() || hides_or_reorders(c)))
}

/// "Project Web app": the resource under the name PostHog reports for it, else under its ID.
fn named(kind: &str, id: &str, data: &Value) -> String {
    format!("{kind} {}", readable(&data["name"]).unwrap_or(id))
}

struct Api<'a> {
    session: Session,
    key: &'a AuthToken,
    origin: &'a Url,
    deadline: Instant,
}
impl Api<'_> {
    async fn get(&self, path: &str) -> Result<Value, SourceError> {
        let url = self
            .origin
            .join(path)
            .map_err(|_| SourceError::InvalidResponse)?;
        let (bytes, _) = self
            .session
            .fetch_page(url, self.key, self.deadline)
            .await?;
        serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)
    }
    async fn list(&self, path: &str, members: bool, expected: Option<u64>) -> Source {
        let mut source = Source::default();
        if let Err(e) = self.pages(path, members, expected, &mut source.facts).await {
            source.error = Some(e)
        }
        source
    }
    async fn pages(
        &self,
        path: &str,
        members: bool,
        mut expected: Option<u64>,
        facts: &mut Vec<Fact>,
    ) -> Result<(), SourceError> {
        use SourceError::{InvalidResponse as invalid, PaginationGap as gap};
        let mut seen = BTreeSet::new();
        let mut owner = false;
        // Another count means that a row may have been missed. The pages are read to their end all
        // the same, so that a row which fails still counts, and the gap is reported then.
        let mut changed = false;
        for _ in 0..500 {
            let page = self
                .get(&format!("{path}?limit=100&offset={}", seen.len()))
                .await?;
            let count = page["count"].as_u64().ok_or(gap)?;
            changed |= expected.replace(count).is_some_and(|v| v != count);
            let rows = page["results"].as_array().ok_or(invalid)?;
            let seen_before = seen.len();
            for row in rows {
                let id = row["id"].as_str().and_then(super::uuid).ok_or(invalid)?;
                if !seen.insert(id.clone()) {
                    changed = true;
                    continue;
                }
                let (label, enabled) = if members {
                    let role = match row["level"].as_u64() {
                        Some(1) => continue,
                        Some(8) => "Administrator",
                        Some(15) => {
                            owner = true;
                            "Owner"
                        }
                        _ => return Err(invalid),
                    };
                    // The member's email names whom to fix; the membership ID stands in without it.
                    let label = match readable(&row["user"]["email"]) {
                        Some(email) => format!("{email} ({role})"),
                        None => format!("{role} {id}"),
                    };
                    (label, row["is_2fa_enabled"].as_bool().ok_or(invalid)?)
                } else {
                    if !row["is_verified"].as_bool().ok_or(invalid)? {
                        continue;
                    }
                    let enforced = match row["sso_enforcement"].as_str() {
                        Some("") => false,
                        Some("google" | "github" | "gitlab" | "saml" | "oidc") => true,
                        _ => return Err(invalid),
                    };
                    let domain = readable(&row["domain"]).unwrap_or(&id);
                    (format!("Domain {domain}"), enforced)
                };
                facts.push(Fact { id, label, enabled });
            }
            match page.get("next") {
                Some(Value::Null) => {
                    return if changed || seen.len() as u64 != count {
                        Err(gap)
                    } else if members && !owner {
                        Err(invalid)
                    } else {
                        Ok(())
                    };
                }
                Some(Value::String(next)) if !next.is_empty() && seen.len() > seen_before => {}
                _ => return Err(gap),
            }
        }
        Err(gap)
    }
}
