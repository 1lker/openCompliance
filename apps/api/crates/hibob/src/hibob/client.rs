//! Read-only calls to the HiBob API for one company: `POST /v1/people/search`, which is HiBob's
//! read of people. It is called first for the ID of every person, then for the few fields the
//! roster needs, a batch of IDs at a time, as HiBob recommends for large companies.
//!
//! Redirects are disabled (`build_hardened_client`) so the service user's token never leaves for
//! another address. No request changes anything in HiBob, and names, pay, health, documents and
//! time off are never asked for.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    time::Duration,
};

use chrono::{NaiveDate, Utc};
use open_compliance_connectors::{
    http_support::{build_hardened_client, rate_limit_wait},
    secret_file,
};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use url::Url;

use super::rules::{Field, Person, SourceError};

/// The people search (`POST`), which only reads.
pub(crate) const PEOPLE_PATH: &str = "/v1/people/search";

/// The field that names a person. HiBob always returns it to a service user that sees the person.
const ID_FIELD: &str = "root.id";

/// People asked for in one batch; HiBob recommends 50 to 200.
const BATCH_SIZE: usize = 200;

/// The most people one run reads. A longer listing is a gap.
const MAX_PEOPLE: usize = 100_000;

/// The longest ID, email or status kept from one person.
const MAX_FIELD_BYTES: usize = 320;

/// The longest service user ID accepted.
const MAX_SERVICE_USER_ID_BYTES: usize = 128;

/// The length of the `YYYY-MM-DD` a HiBob date starts with.
const DAY_LENGTH: usize = 10;

/// A HiBob service user's token held in memory only for one run; never prints and is wiped on
/// drop.
pub struct ServiceToken(String);

impl fmt::Debug for ServiceToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ServiceToken(..)")
    }
}

impl Drop for ServiceToken {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

impl ServiceToken {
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

/// The people listing as far as it was read.
#[derive(Debug)]
pub struct Listing {
    pub people: Vec<Person>,
    pub error: Option<SourceError>,
}

#[derive(Deserialize)]
struct SearchResponse {
    employees: Vec<Map<String, Value>>,
}

/// A field's value in one person of a search answer: `None` when HiBob left the field out, which
/// is how it says the service user may not see it, and `Some(Value::Null)` when the field is
/// empty. HiBob sends a field as `"/work/startDate": {"value": …}`, inside its category
/// (`"work": {"startDate": …}`), or both; the first form is the one to prefer.
fn field_value<'a>(person: &'a Map<String, Value>, id: &str) -> Option<&'a Value> {
    let (category, name) = id.split_once('.')?;
    if let Some(entry) = person.get(&format!("/{category}/{name}")) {
        return Some(match entry {
            Value::Object(wrapper) => wrapper.get("value").unwrap_or(&Value::Null),
            other => other,
        });
    }
    let nested = person
        .get(category)
        .and_then(Value::as_object)
        .and_then(|fields| fields.get(name));
    // The fields of the root category also stand directly on the person.
    nested.or_else(|| (category == "root").then(|| person.get(name)).flatten())
}

/// A short text value. `Ok(None)` when empty; `Err` when the value is not a usable text, so a
/// broken value never reads as an empty one.
fn text(value: &Value) -> Result<Option<String>, SourceError> {
    let text = match value {
        Value::Null => return Ok(None),
        Value::String(text) => text.trim(),
        _ => return Err(SourceError::InvalidResponse),
    };
    if text.len() > MAX_FIELD_BYTES || text.chars().any(char::is_control) {
        return Err(SourceError::InvalidResponse);
    }
    Ok((!text.is_empty()).then(|| text.to_owned()))
}

/// A date sent as `YYYY-MM-DD` or as a timestamp that starts with one.
fn date(value: &Value) -> Result<Option<NaiveDate>, SourceError> {
    let Some(text) = text(value)? else {
        return Ok(None);
    };
    text.get(..DAY_LENGTH)
        .and_then(|day| NaiveDate::parse_from_str(day, "%Y-%m-%d").ok())
        .map(Some)
        .ok_or(SourceError::InvalidResponse)
}

/// The person's ID. A person without one makes the answer invalid.
fn person_id(person: &Map<String, Value>) -> Result<String, SourceError> {
    match field_value(person, ID_FIELD) {
        Some(Value::Number(number)) => Ok(number.to_string()),
        Some(value) => text(value)?.ok_or(SourceError::InvalidResponse),
        None => Err(SourceError::InvalidResponse),
    }
}

/// Keeps only the fields the check reads, and the names of those HiBob left out.
fn person(id: String, raw: &Map<String, Value>) -> Result<Person, SourceError> {
    let mut hidden = Vec::new();
    let mut read = |field: Field| {
        let value = field_value(raw, field.id());
        if value.is_none() {
            hidden.push(field);
        }
        value.unwrap_or(&Value::Null)
    };
    let email = text(read(Field::Email))?;
    let lifecycle_status = text(read(Field::LifecycleStatus))?;
    let start_date = date(read(Field::StartDate))?;
    let end_date = date(read(Field::TerminationDate))?;
    Ok(Person {
        id,
        email,
        lifecycle_status,
        start_date,
        end_date,
        hidden,
    })
}

/// A service user's ID: a short word of letters, digits, `-` and `_`.
pub(crate) fn valid_service_user_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SERVICE_USER_ID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Read-only HTTP client for the HiBob API.
#[derive(Clone)]
pub struct Hibob {
    client: Client,
    people_url: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Hibob {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hibob")
            .field("people_url", &self.people_url.as_str())
            .finish_non_exhaustive()
    }
}

impl Hibob {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client = build_hardened_client(origin.scheme() == "https", REQUEST_TIMEOUT)
            .map_err(|_| SourceError::Unavailable)?;
        let mut people_url = origin;
        people_url.set_path(PEOPLE_PATH);
        Ok(Self {
            client,
            people_url,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    /// Sends one people search with bounded HTTP 429 retry honoring `Retry-After`
    /// and `X-RateLimit-Reset`, clamped to `deadline`. Redirects are never followed, and a refusal
    /// is never tried again: HiBob blocks an address that keeps sending refused requests.
    async fn search(
        &self,
        service_user_id: &str,
        token: &ServiceToken,
        body: &Value,
        deadline: Instant,
    ) -> Result<Vec<Map<String, Value>>, SourceError> {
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
                .post(self.people_url.clone())
                .basic_auth(service_user_id, Some(&token.0))
                .header(header::ACCEPT, "application/json")
                .json(body);
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) => return Err(ran_out(rate_limited)),
            };
            match response.status() {
                StatusCode::OK => {
                    let bytes = match read_response_body(response, Some(deadline), None).await {
                        Ok(bytes) => bytes,
                        Err(BodyReadError::TooLarge) => return Err(SourceError::ResponseTooLarge),
                        Err(BodyReadError::TimedOut) => return Err(ran_out(rate_limited)),
                        Err(BodyReadError::Transport) => return Err(SourceError::Unavailable),
                    };
                    return serde_json::from_slice::<SearchResponse>(&bytes)
                        .map(|parsed| parsed.employees)
                        .map_err(|_| SourceError::InvalidResponse);
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::BAD_REQUEST => return Err(SourceError::RequestRejected),
                StatusCode::FORBIDDEN => return Err(SourceError::PermissionDenied),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(SourceError::RateLimited);
                    }
                    let wait = rate_limit_wait(response.headers(), Utc::now())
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

    /// The ID of every person the service user may see, former and future employees included.
    async fn person_ids(
        &self,
        service_user_id: &str,
        token: &ServiceToken,
        deadline: Instant,
    ) -> Result<Vec<String>, SourceError> {
        let body = json!({ "fields": [ID_FIELD], "showInactive": true });
        let ids = self
            .search(service_user_id, token, &body, deadline)
            .await?
            .iter()
            .map(person_id)
            .collect::<Result<BTreeSet<_>, _>>()?;
        if ids.len() > MAX_PEOPLE {
            return Err(SourceError::IncompleteListing);
        }
        Ok(ids.into_iter().collect())
    }

    /// Adds the roster's fields of the people named by `ids` to `read`. Every one of them must come
    /// back, and nobody else; an error keeps those that did, because one of them can already fail.
    async fn batch(
        &self,
        service_user_id: &str,
        token: &ServiceToken,
        ids: &[String],
        deadline: Instant,
        read: &mut Vec<Person>,
    ) -> Result<(), SourceError> {
        let fields: Vec<&str> = std::iter::once(ID_FIELD)
            .chain(Field::ALL.map(Field::id))
            .collect();
        let body = json!({
            "fields": fields,
            "showInactive": true,
            "filters": [{ "fieldPath": ID_FIELD, "operator": "equals", "values": ids }],
        });
        let mut people = BTreeMap::new();
        let mut unusable = None;
        for raw in self.search(service_user_id, token, &body, deadline).await? {
            let usable = person_id(&raw).and_then(|id| {
                if ids.binary_search(&id).is_err() {
                    return Err(SourceError::InvalidResponse);
                }
                person(id, &raw)
            });
            match usable {
                Ok(person) => {
                    people.insert(person.id.clone(), person);
                }
                Err(error) => {
                    unusable.get_or_insert(error);
                }
            }
        }
        let complete = people.len() == ids.len();
        read.extend(people.into_values());
        match unusable {
            Some(error) => Err(error),
            None if complete => Ok(()),
            None => Err(SourceError::IncompleteListing),
        }
    }

    /// Reads every person the service user `service_user_id` may see. An error keeps the people
    /// already read and names the gap.
    pub async fn list_people(
        &self,
        service_user_id: &str,
        token: &ServiceToken,
        deadline: Instant,
    ) -> Listing {
        let mut people: Vec<Person> = Vec::new();
        let ids = match self.person_ids(service_user_id, token, deadline).await {
            Ok(ids) => ids,
            Err(error) => {
                return Listing {
                    people,
                    error: Some(error),
                };
            }
        };
        for ids in ids.chunks(BATCH_SIZE) {
            if let Err(error) = self
                .batch(service_user_id, token, ids, deadline, &mut people)
                .await
            {
                let error = match error {
                    SourceError::Unavailable if !people.is_empty() => {
                        SourceError::IncompleteListing
                    }
                    other => other,
                };
                return Listing {
                    people,
                    error: Some(error),
                };
            }
        }
        Listing {
            people,
            error: None,
        }
    }
}
