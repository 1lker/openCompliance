//! Read-only calls to the Personio API for one account: a client credentials exchange
//! (`POST /v2/auth/token`) for a short-lived access token, then every page of `GET /v2/persons`
//! and the latest employment of each person (`GET /v2/persons/{id}/employments`).
//!
//! Redirects are disabled (`Policy::none()`) so neither the client secret nor the access token
//! leaks cross-origin. The token exchange is the only request that is not a `GET`; it changes
//! nothing in Personio. Never requests absences, documents, compensation, or any other endpoint.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{NaiveDate, Utc};
use futures_util::{StreamExt, stream};
use open_compliance_connectors::{http::retry_after_header, secret_file};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, RequestBuilder, StatusCode, header, redirect::Policy};
use serde::Deserialize;
use tokio::time::Instant;
use url::Url;

use super::rules::{Person, SourceError};

/// The one origin this connector talks to.
pub(crate) const API_ORIGIN: &str = "https://api.personio.de";

/// The people listing (`GET`).
pub(crate) const PEOPLE_PATH: &str = "/v2/persons";

/// Client credentials exchange (`POST`).
pub(crate) const TOKEN_PATH: &str = "/v2/auth/token";

/// Personio API client secret held in memory only for one run; never prints and is wiped on
/// drop.
pub struct ClientSecret(String);

impl fmt::Debug for ClientSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClientSecret(..)")
    }
}

impl Drop for ClientSecret {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

impl ClientSecret {
    /// Trims surrounding whitespace; returns `None` when empty or containing whitespace,
    /// control characters, or non-ASCII bytes.
    pub fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        Some(Self(trimmed.to_owned()))
    }
}

/// Short-lived bearer access token of one run; never prints and is wiped on drop.
struct AccessToken(String);

impl Drop for AccessToken {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

impl AccessToken {
    fn new(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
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

/// The people listing as far as it was read.
#[derive(Debug)]
pub struct Listing {
    pub people: Vec<Person>,
    pub error: Option<SourceError>,
    /// Why the employments of the listed people were not all read. Set only when the people
    /// listing itself finished.
    pub employments_error: Option<SourceError>,
}

#[derive(Deserialize)]
struct EmploymentsResponse {
    #[serde(rename = "_data")]
    data: Vec<RawEmployment>,
}

#[derive(Deserialize)]
struct Reference {
    #[serde(default)]
    id: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct RawTermination {
    #[serde(default)]
    termination_date: Option<String>,
}

/// Only the fields the people roster needs; serde drops the rest of an employment (hours, cost
/// centres, office, termination reason) before anything is kept.
#[derive(Deserialize)]
struct RawEmployment {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    employment_start_date: Option<String>,
    #[serde(default)]
    employment_end_date: Option<String>,
    #[serde(default)]
    termination: Option<RawTermination>,
    #[serde(default)]
    supervisor: Option<Reference>,
}

/// What the roster keeps of one employment.
struct Employment {
    status: Option<String>,
    start_date: Option<NaiveDate>,
    end_date: Option<NaiveDate>,
    manager_id: Option<String>,
}

/// Employment requests in flight at once: enough for a few thousand people inside one run's
/// lease, few enough to stay polite to the API.
const EMPLOYMENT_READS_AT_ONCE: usize = 6;

/// A date Personio sends as `YYYY-MM-DD` or as a timestamp that starts with one. `Ok(None)` when
/// absent or blank; `Err` when present and unreadable, so a broken date never reads as no date.
fn date(value: Option<String>) -> Result<Option<NaiveDate>, SourceError> {
    let Some(text) = trimmed(value) else {
        return Ok(None);
    };
    text.get(..10)
        .and_then(|day| NaiveDate::parse_from_str(day, "%Y-%m-%d").ok())
        .map(Some)
        .ok_or(SourceError::InvalidResponse)
}

fn reference_id(reference: Option<Reference>) -> Option<String> {
    match reference?.id? {
        serde_json::Value::String(text) => bounded(Some(text)),
        serde_json::Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct PersonsResponse {
    #[serde(rename = "_data")]
    data: Vec<RawPerson>,
    #[serde(rename = "_meta", default)]
    meta: Option<Meta>,
}

#[derive(Deserialize)]
struct Meta {
    #[serde(default)]
    links: Option<Links>,
}

#[derive(Deserialize)]
struct Links {
    #[serde(default)]
    next: Option<Link>,
}

#[derive(Deserialize)]
struct Link {
    #[serde(default)]
    href: Option<String>,
}

/// Only the three fields the check reads; serde drops every other field of a person (names,
/// gender, picture, custom attributes) before anything is kept.
#[derive(Deserialize)]
struct RawPerson {
    #[serde(default)]
    id: Option<serde_json::Value>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

/// The longest ID, email or status kept from one person.
const MAX_FIELD_BYTES: usize = 320;

fn bounded(value: Option<String>) -> Option<String> {
    trimmed(value)
        .filter(|text| text.len() <= MAX_FIELD_BYTES && !text.chars().any(char::is_control))
}

impl RawPerson {
    /// `None` when the person carries no usable ID.
    fn into_person(self) -> Option<Person> {
        let id = match self.id? {
            serde_json::Value::String(text) => text,
            serde_json::Value::Number(number) => number.to_string(),
            _ => return None,
        };
        let id = bounded(Some(id))?;
        Some(Person {
            id,
            email: bounded(self.email),
            status: bounded(self.status).map(|status| status.to_ascii_uppercase()),
            employment_status: None,
            start_date: None,
            end_date: None,
            manager_id: None,
        })
    }
}

/// The cursor of the next page, read from `_meta.links.next.href`. Only the `cursor` value is
/// taken from the link; the link itself is never followed, so a response cannot send the
/// access token to another address.
fn next_cursor(meta: Option<Meta>) -> Result<Option<String>, SourceError> {
    let Some(href) = meta
        .and_then(|meta| meta.links)
        .and_then(|links| links.next)
        .and_then(|next| trimmed(next.href))
    else {
        return Ok(None);
    };
    let base = Url::parse(API_ORIGIN).map_err(|_| SourceError::Unavailable)?;
    let link = base.join(&href).map_err(|_| SourceError::InvalidResponse)?;
    link.query_pairs()
        .find(|(key, _)| key == "cursor")
        .map(|(_, value)| value.into_owned())
        .filter(|cursor| !cursor.is_empty() && cursor.len() <= 4096)
        .map(Some)
        .ok_or(SourceError::InvalidResponse)
}

/// An API credential's client ID: a short word of letters, digits, `-` and `_`.
pub(crate) fn valid_client_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// People per page; the most `GET /v2/persons` allows.
const PAGE_SIZE: &str = "50";
const MAX_PAGE_ENTRIES: usize = 50;

/// The most pages one run reads (100,000 people). A longer listing is a pagination gap.
const MAX_PAGES: usize = 2_000;

/// Read-only HTTP client for one Personio account.
pub struct Personio {
    client: Client,
    origin: Url,
    client_id: String,
    backoff_unit: Duration,
}

impl fmt::Debug for Personio {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Personio")
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

impl Personio {
    pub fn new(client_id: String) -> Result<Self, SourceError> {
        let origin = Url::parse(API_ORIGIN).map_err(|_| SourceError::Unavailable)?;
        let client = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(open_compliance_core::http_defaults::USER_AGENT)
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            client_id,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    fn token_url(&self) -> Url {
        let mut url = self.origin.clone();
        url.set_path(TOKEN_PATH);
        url
    }

    fn people_url(&self) -> Url {
        let mut url = self.origin.clone();
        url.set_path(PEOPLE_PATH);
        url
    }

    /// Sends one request with bounded HTTP 429 retry honoring `Retry-After`, clamped to
    /// `deadline`. Redirects are never followed. `refused` names the statuses that mean the
    /// credential itself was refused on this endpoint.
    async fn send(
        &self,
        build: impl Fn() -> Result<RequestBuilder, SourceError>,
        refused: &[StatusCode],
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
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
            let request = build()?.header(header::ACCEPT, "application/json");
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) => return Err(ran_out(rate_limited)),
            };
            let status = response.status();
            if status == StatusCode::OK {
                return match read_response_body(response, Some(deadline), None).await {
                    Ok(bytes) => Ok(bytes),
                    Err(BodyReadError::TooLarge) => Err(SourceError::ResponseTooLarge),
                    Err(BodyReadError::TimedOut) => Err(ran_out(rate_limited)),
                    Err(BodyReadError::Transport) => Err(SourceError::Unavailable),
                };
            }
            if refused.contains(&status) {
                return Err(SourceError::Authentication);
            }
            match status {
                StatusCode::FORBIDDEN => return Err(SourceError::PermissionDenied),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(SourceError::RateLimited);
                    }
                    let wait = retry_after_header(response.headers(), Utc::now())
                        .filter(|wait| !wait.is_zero())
                        .unwrap_or_else(|| self.backoff_unit.saturating_mul(2u32.pow(retries)));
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

    /// Exchanges the client ID and secret for an access token. A wrong ID or secret is answered
    /// with HTTP 400, 401 or 403.
    async fn token(
        &self,
        secret: &ClientSecret,
        deadline: Instant,
    ) -> Result<AccessToken, SourceError> {
        let bytes = self
            .send(
                || {
                    Ok(self.client.post(self.token_url()).form(&[
                        ("grant_type", "client_credentials"),
                        ("client_id", self.client_id.as_str()),
                        ("client_secret", secret.0.as_str()),
                    ]))
                },
                &[
                    StatusCode::BAD_REQUEST,
                    StatusCode::UNAUTHORIZED,
                    StatusCode::FORBIDDEN,
                ],
                deadline,
            )
            .await?;
        let mut parsed: TokenResponse =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        let token = AccessToken::new(&parsed.access_token);
        secret_file::wipe_string(&mut parsed.access_token);
        token.ok_or(SourceError::InvalidResponse)
    }

    fn employments_url(&self, person_id: &str) -> Result<Url, SourceError> {
        let mut url = self.origin.clone();
        url.path_segments_mut()
            .map_err(|()| SourceError::Unavailable)?
            .extend(["v2", "persons", person_id, "employments"]);
        url.query_pairs_mut().append_pair("limit", "1");
        Ok(url)
    }

    /// The latest employment of one person (`GET /v2/persons/{id}/employments`, most recent
    /// first): its status, start and end dates and supervisor. `None` when the person has none.
    async fn latest_employment(
        &self,
        token: &AccessToken,
        person_id: &str,
        deadline: Instant,
    ) -> Result<Option<Employment>, SourceError> {
        let url = self.employments_url(person_id)?;
        let bytes = self
            .send(
                || {
                    Ok(self
                        .client
                        .get(url.clone())
                        .header(header::AUTHORIZATION, token.header_value()?))
                },
                &[StatusCode::UNAUTHORIZED],
                deadline,
            )
            .await?;
        let parsed = serde_json::from_slice::<EmploymentsResponse>(&bytes)
            .map_err(|_| SourceError::InvalidResponse)?;
        let Some(latest) = parsed.data.into_iter().next() else {
            return Ok(None);
        };
        Ok(Some(Employment {
            status: bounded(latest.status).map(|status| status.to_ascii_uppercase()),
            start_date: date(latest.employment_start_date)?,
            end_date: match date(latest.employment_end_date)? {
                Some(end) => Some(end),
                None => date(latest.termination.and_then(|end| end.termination_date))?,
            },
            manager_id: reference_id(latest.supervisor),
        }))
    }

    /// Reads the latest employment of every listed person, a few requests at a time. Any error
    /// is returned: the roster is then not published.
    async fn read_employments(
        &self,
        token: &AccessToken,
        people: &mut [Person],
        deadline: Instant,
    ) -> Result<(), SourceError> {
        let ids: Vec<(usize, String)> = people
            .iter()
            .enumerate()
            .map(|(index, person)| (index, person.id.clone()))
            .collect();
        let mut reads = stream::iter(ids)
            .map(|(index, id)| async move {
                (index, self.latest_employment(token, &id, deadline).await)
            })
            .buffer_unordered(EMPLOYMENT_READS_AT_ONCE);
        let mut first_error = None;
        while let Some((index, read)) = reads.next().await {
            match read {
                Ok(Some(employment)) => {
                    let person = &mut people[index];
                    person.employment_status = employment.status;
                    person.start_date = employment.start_date;
                    person.end_date = employment.end_date;
                    person.manager_id = employment.manager_id;
                }
                Ok(None) => {}
                Err(error) => {
                    first_error.get_or_insert(error);
                    break;
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Reads every page of `GET /v2/persons`. A person without an ID makes the listing invalid;
    /// an error after the first page keeps the people already read and names the gap.
    pub async fn list_people(&self, secret: &ClientSecret, deadline: Instant) -> Listing {
        let mut people: Vec<Person> = Vec::new();
        let token = match self.token(secret, deadline).await {
            Ok(token) => token,
            Err(error) => {
                return Listing {
                    people,
                    error: Some(error),
                    employments_error: None,
                };
            }
        };
        let mut seen = BTreeSet::new();
        let mut cursors = BTreeSet::new();
        let mut cursor: Option<String> = None;
        for page in 0..MAX_PAGES {
            let later = |error: SourceError| match error {
                SourceError::Unavailable | SourceError::InvalidResponse if page > 0 => {
                    SourceError::PaginationGap
                }
                other => other,
            };
            let mut url = self.people_url();
            {
                let mut query = url.query_pairs_mut();
                query.append_pair("limit", PAGE_SIZE);
                if let Some(cursor) = cursor.as_deref() {
                    query.append_pair("cursor", cursor);
                }
            }
            let bytes = match self
                .send(
                    || {
                        Ok(self
                            .client
                            .get(url.clone())
                            .header(header::AUTHORIZATION, token.header_value()?))
                    },
                    &[StatusCode::UNAUTHORIZED],
                    deadline,
                )
                .await
            {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Listing {
                        people,
                        error: Some(later(error)),
                        employments_error: None,
                    };
                }
            };
            let Ok(parsed) = serde_json::from_slice::<PersonsResponse>(&bytes) else {
                return Listing {
                    people,
                    error: Some(later(SourceError::InvalidResponse)),
                    employments_error: None,
                };
            };
            // Personio never sends more than the page size asked for; more is not a listing.
            if parsed.data.len() > MAX_PAGE_ENTRIES {
                return Listing {
                    people,
                    error: Some(later(SourceError::InvalidResponse)),
                    employments_error: None,
                };
            }
            for raw in parsed.data {
                let Some(person) = raw.into_person() else {
                    return Listing {
                        people,
                        error: Some(SourceError::InvalidResponse),
                        employments_error: None,
                    };
                };
                if seen.insert(person.id.clone()) {
                    people.push(person);
                }
            }
            match next_cursor(parsed.meta) {
                Ok(None) => {
                    let employments_error = self
                        .read_employments(&token, &mut people, deadline)
                        .await
                        .err();
                    return Listing {
                        people,
                        error: None,
                        employments_error,
                    };
                }
                Ok(Some(next)) if cursors.insert(next.clone()) => cursor = Some(next),
                Ok(Some(_)) | Err(_) => {
                    return Listing {
                        people,
                        error: Some(SourceError::PaginationGap),
                        employments_error: None,
                    };
                }
            }
        }
        Listing {
            people,
            error: Some(SourceError::PaginationGap),
            employments_error: None,
        }
    }
}
