//! The two issue trackers a ticket can go to. Each is asked for four things only: the teams or
//! projects to choose from, one new issue in the chosen one, and that issue's status. A create is
//! never repeated on its own, because a tracker that did not answer may still have made the issue.

use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use open_compliance_connectors::http_support::{
    RedactedHeaderToken, build_hardened_client, read_bounded_body,
};
use open_compliance_core::http_defaults::REQUEST_TIMEOUT;
use reqwest::{Client, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::Instant;
use url::{Host, Url};
use utoipa::ToSchema;

use super::text;
use crate::{limits, secret_wipe::WipedString};

/// Longest name, key or identifier kept from a tracker, in characters.
const NAME_MAX: usize = 200;
/// Teams Linear returns in one page, its documented most.
const LINEAR_PAGE_SIZE: usize = 250;
/// Projects Jira returns in one page, its documented most.
const JIRA_PAGE_SIZE: usize = 50;
/// Pages of teams or projects read for the form: 1,000 projects are enough to choose from.
const TARGET_PAGES: usize = 20;
/// Most bytes read from one answer. A page of projects with their issue types is the largest.
const ANSWER_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Issues have to be created within this time, or the outcome counts as unknown.
const CREATE_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = TicketProvider)]
pub enum Provider {
    Linear,
    Jira,
}

impl Provider {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Linear => "linear",
            Self::Jira => "jira",
        }
    }
}

/// Where the trackers answer. Only a test names other addresses than the official ones.
#[derive(Clone, Debug)]
pub struct Origins {
    pub linear: Url,
    pub jira_gateway: Url,
    /// Replaces the customer's own `https://<site>.atlassian.net` when its cloud ID is looked up.
    pub jira_site: Option<Url>,
}

impl Default for Origins {
    fn default() -> Self {
        let parse = |address| Url::parse(address).expect("a fixed address parses");
        Self {
            linear: parse("https://api.linear.app"),
            jira_gateway: parse("https://api.atlassian.com"),
            jira_site: None,
        }
    }
}

/// Why a tracker did not do what was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Failure {
    /// The key is wrong, has ended, or lacks the permission.
    KeyRefused,
    /// The tracker refused the issue itself, for example a required field of the project.
    IssueRefused,
    /// Nothing was created: the tracker could not be reached or turned the request away.
    Unavailable,
    /// The request was sent and no usable answer came back, so the issue may exist.
    Unknown,
}

/// One kind of issue a Jira project takes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TicketIssueType)]
pub struct IssueType {
    pub(super) id: String,
    pub(super) name: String,
}

/// A Linear team or a Jira project tickets can go to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TicketTarget)]
pub struct Target {
    pub(super) id: String,
    /// The key in front of its issue numbers, such as `ENG`.
    pub(super) key: String,
    pub(super) name: String,
    /// What a Jira issue can be, without sub-tasks; empty for Linear.
    pub(super) issue_types: Vec<IssueType>,
}

/// The account a key opens and the places it can create issues in.
pub(super) struct Account {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) targets: Vec<Target>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Status {
    pub(super) name: Option<String>,
    pub(super) closed: bool,
}

#[derive(Debug)]
pub(super) struct Created {
    pub(super) id: String,
    pub(super) key: String,
    pub(super) url: String,
    pub(super) status: Option<Status>,
}

/// What a new issue says and where it goes.
pub(super) struct NewIssue<'a> {
    /// A UUID chosen here. Linear takes it as the issue's own, so an unanswered create can be
    /// looked up instead of guessed at.
    pub(super) id: &'a str,
    pub(super) target_id: &'a str,
    pub(super) issue_type_id: Option<&'a str>,
    pub(super) title: &'a str,
    pub(super) description: &'a str,
}

pub(super) enum Tracker {
    Linear(Linear),
    Jira(Jira),
}

/// `value` as one printable line of at most [`NAME_MAX`] characters.
fn named(value: &Value) -> Option<String> {
    let text: String = value
        .as_str()?
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(NAME_MAX)
        .collect();
    (!text.is_empty()).then_some(text)
}

/// An identifier or key, which later stands in an address.
fn identifier(value: &Value) -> Option<String> {
    named(value).filter(|text| {
        text.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    })
}

/// The host of `https://<site>.atlassian.net`, also when only the host or a page of it was pasted.
pub(super) fn jira_site(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let address = if raw.contains("://") {
        raw.to_owned()
    } else {
        format!("https://{raw}")
    };
    let url = Url::parse(&address).ok()?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let Host::Domain(host) = url.host()? else {
        return None;
    };
    let name = host.strip_suffix(".atlassian.net")?;
    (url.port().is_none()
        && !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
    .then(|| host.to_owned())
}

pub(super) fn valid_email(value: &str) -> bool {
    value.len() <= limits::EMAIL_MAX
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b':')
        && value
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
}

struct Http {
    client: Client,
    auth: header::HeaderValue,
}

impl Http {
    fn new(origin: &Url, timeout: Duration, auth: &RedactedHeaderToken) -> Result<Self, Failure> {
        Ok(Self {
            client: build_hardened_client(origin.scheme() == "https", timeout)
                .map_err(|_| Failure::Unavailable)?,
            auth: auth.header_value().ok_or(Failure::KeyRefused)?,
        })
    }

    /// Sends one request once. `unanswered` is what a request that left without an answer means.
    async fn send(
        &self,
        request: reqwest::RequestBuilder,
        unanswered: Failure,
    ) -> Result<(StatusCode, Value), Failure> {
        let response = request
            .header(header::AUTHORIZATION, self.auth.clone())
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|error| {
                if error.is_connect() || error.is_builder() {
                    Failure::Unavailable
                } else {
                    unanswered
                }
            })?;
        let status = response.status();
        match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => return Err(Failure::KeyRefused),
            StatusCode::TOO_MANY_REQUESTS => return Err(Failure::Unavailable),
            _ if status.is_server_error() => return Err(unanswered),
            _ => {}
        }
        let body = read_bounded_body(response, Instant::now() + REQUEST_TIMEOUT, ANSWER_MAX_BYTES)
            .await
            .map_err(|_| unanswered)?;
        Ok((status, serde_json::from_slice(&body).unwrap_or(Value::Null)))
    }
}

pub(super) struct Linear {
    http: Http,
    endpoint: Url,
}

const LINEAR_ISSUE: &str = "id identifier url trashed state { name type }";

impl Linear {
    async fn query(
        &self,
        query: &str,
        variables: Value,
        unanswered: Failure,
    ) -> Result<Value, Failure> {
        let request = self
            .http
            .client
            .post(self.endpoint.clone())
            .json(&json!({"query": query, "variables": variables}));
        let (status, mut answer) = self.http.send(request, unanswered).await?;
        if let Some(error) = answer["errors"].get(0) {
            let kind = [&error["extensions"]["code"], &error["extensions"]["type"]]
                .into_iter()
                .filter_map(Value::as_str)
                .collect::<String>()
                .to_lowercase();
            return Err(
                if kind.contains("auth") || kind.contains("forbidden") || kind.contains("scope") {
                    Failure::KeyRefused
                } else if kind.contains("ratelimit") {
                    Failure::Unavailable
                } else if kind.contains("internal") {
                    unanswered
                } else {
                    Failure::IssueRefused
                },
            );
        }
        if !status.is_success() || !answer["data"].is_object() {
            return Err(unanswered);
        }
        Ok(answer["data"].take())
    }

    async fn account(&self) -> Result<Account, Failure> {
        let mut targets = Vec::new();
        let mut after = Value::Null;
        for _ in 0..TARGET_PAGES {
            let data = self
                .query(
                    "query Teams($first: Int!, $after: String) {
                       organization { id name }
                       teams(first: $first, after: $after) {
                         nodes { id key name }
                         pageInfo { hasNextPage endCursor }
                       }
                     }",
                    json!({"first": LINEAR_PAGE_SIZE, "after": after}),
                    Failure::Unavailable,
                )
                .await?;
            let teams = &data["teams"];
            targets.extend(
                teams["nodes"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|team| {
                        Some(Target {
                            id: identifier(&team["id"])?,
                            key: identifier(&team["key"])?,
                            name: named(&team["name"])?,
                            issue_types: Vec::new(),
                        })
                    }),
            );
            after = teams["pageInfo"]["endCursor"].clone();
            if teams["pageInfo"]["hasNextPage"] != true || !after.is_string() {
                return Ok(Account {
                    id: identifier(&data["organization"]["id"]).ok_or(Failure::Unavailable)?,
                    name: named(&data["organization"]["name"]).ok_or(Failure::Unavailable)?,
                    targets,
                });
            }
        }
        Err(Failure::Unavailable)
    }

    fn issue(value: &Value) -> Option<Created> {
        let url = value["url"].as_str().and_then(|url| Url::parse(url).ok())?;
        if url.scheme() != "https" || url.host_str() != Some("linear.app") {
            return None;
        }
        Some(Created {
            id: identifier(&value["id"])?,
            key: identifier(&value["identifier"])?,
            url: url.into(),
            status: Some(Status {
                name: named(&value["state"]["name"]),
                closed: matches!(
                    value["state"]["type"].as_str(),
                    Some("completed" | "canceled" | "duplicate")
                ),
            }),
        })
    }

    /// The issue, or nothing when the tracker does not show it or it is in the trash.
    async fn find(&self, id: &str) -> Result<Option<Created>, Failure> {
        let data = self
            .query(
                &format!(
                    "query Issue($id: ID!) {{
                       issues(filter: {{id: {{eq: $id}}}}, includeArchived: true, first: 1) {{
                         nodes {{ {LINEAR_ISSUE} }}
                       }}
                     }}"
                ),
                json!({"id": id}),
                Failure::Unavailable,
            )
            .await?;
        let Some(nodes) = data["issues"]["nodes"].as_array() else {
            return Err(Failure::Unavailable);
        };
        match nodes.first() {
            Some(node) if node["trashed"] != true => {
                Self::issue(node).map(Some).ok_or(Failure::Unavailable)
            }
            _ => Ok(None),
        }
    }

    async fn create(&self, issue: &NewIssue<'_>) -> Result<Created, Failure> {
        let sent = self
            .query(
                &format!(
                    "mutation Open($input: IssueCreateInput!) {{
                       issueCreate(input: $input) {{ success issue {{ {LINEAR_ISSUE} }} }}
                     }}"
                ),
                json!({"input": {
                    "id": issue.id, "teamId": issue.target_id, "title": issue.title,
                    "description": text::markdown(issue.description),
                }}),
                Failure::Unknown,
            )
            .await
            .and_then(|data| Self::issue(&data["issueCreate"]["issue"]).ok_or(Failure::Unknown));
        match sent {
            Err(Failure::Unknown) => match self.find(issue.id).await {
                Ok(Some(created)) => Ok(created),
                _ => Err(Failure::Unknown),
            },
            answered => answered,
        }
    }
}

pub(super) struct Jira {
    http: Http,
    gateway: Url,
    cloud_id: String,
    site: String,
}

impl Jira {
    fn address(&self, segments: &[&str]) -> Result<Url, Failure> {
        let mut url = self.gateway.clone();
        url.path_segments_mut()
            .map_err(|()| Failure::Unavailable)?
            .clear()
            .extend(["ex", "jira", &self.cloud_id, "rest", "api", "3"])
            .extend(segments);
        Ok(url)
    }

    async fn account(&self) -> Result<Account, Failure> {
        let mut targets = Vec::new();
        for page in 0..TARGET_PAGES {
            let mut url = self.address(&["project", "search"])?;
            url.query_pairs_mut()
                .append_pair("action", "create")
                .append_pair("expand", "issueTypes")
                .append_pair("maxResults", &JIRA_PAGE_SIZE.to_string())
                .append_pair("startAt", &(page * JIRA_PAGE_SIZE).to_string());
            let (status, answer) = self
                .http
                .send(self.http.client.get(url), Failure::Unavailable)
                .await?;
            let Some(projects) = answer["values"].as_array().filter(|_| status.is_success()) else {
                return Err(Failure::Unavailable);
            };
            targets.extend(projects.iter().filter_map(|project| {
                let issue_types: Vec<IssueType> = project["issueTypes"]
                    .as_array()?
                    .iter()
                    .filter(|kind| kind["subtask"] != true)
                    .filter_map(|kind| {
                        Some(IssueType {
                            id: identifier(&kind["id"])?,
                            name: named(&kind["name"])?,
                        })
                    })
                    .collect();
                Some(Target {
                    id: identifier(&project["id"])?,
                    key: identifier(&project["key"])?,
                    name: named(&project["name"])?,
                    issue_types,
                })
                .filter(|target| !target.issue_types.is_empty())
            }));
            if answer["isLast"] != false || projects.is_empty() {
                return Ok(Account {
                    id: self.cloud_id.clone(),
                    name: self.site.clone(),
                    targets,
                });
            }
        }
        Err(Failure::Unavailable)
    }

    async fn find(&self, id: &str) -> Result<Option<Status>, Failure> {
        let mut url = self.address(&["issue", id])?;
        url.query_pairs_mut().append_pair("fields", "status");
        let (status, answer) = self
            .http
            .send(self.http.client.get(url), Failure::Unavailable)
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let state = &answer["fields"]["status"];
        let category = state["statusCategory"]["key"].as_str();
        match category {
            Some(category) if status.is_success() => Ok(Some(Status {
                name: named(&state["name"]),
                closed: category == "done",
            })),
            _ => Err(Failure::Unavailable),
        }
    }

    async fn create(&self, issue: &NewIssue<'_>) -> Result<Created, Failure> {
        let request = self
            .http
            .client
            .post(self.address(&["issue"])?)
            .json(&json!({
                "fields": {
                    "project": {"id": issue.target_id},
                    "issuetype": {"id": issue.issue_type_id},
                    "summary": issue.title,
                    "description": text::atlassian_document(issue.description),
                },
            }));
        let (status, answer) = self.http.send(request, Failure::Unknown).await?;
        if status.is_client_error() {
            return Err(Failure::IssueRefused);
        }
        let (Some(id), Some(key)) = (identifier(&answer["id"]), identifier(&answer["key"])) else {
            return Err(Failure::Unknown);
        };
        // The issue exists whatever this read says; its status is read again later.
        let status = self.find(&id).await.ok().flatten();
        Ok(Created {
            url: format!("https://{}/browse/{key}", self.site),
            id,
            key,
            status,
        })
    }
}

/// The cloud ID of a Jira site, which its own server gives without a sign-in.
pub(super) async fn cloud_id(origins: &Origins, site: &str) -> Result<String, Failure> {
    let mut url = match &origins.jira_site {
        Some(url) => url.clone(),
        None => Url::parse(&format!("https://{site}")).map_err(|_| Failure::Unavailable)?,
    };
    url.set_path("/_edge/tenant_info");
    let client = build_hardened_client(url.scheme() == "https", REQUEST_TIMEOUT)
        .map_err(|_| Failure::Unavailable)?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|_| Failure::Unavailable)?;
    let body = read_bounded_body(response, Instant::now() + REQUEST_TIMEOUT, ANSWER_MAX_BYTES)
        .await
        .map_err(|_| Failure::Unavailable)?;
    serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|answer| identifier(&answer["cloudId"]))
        .ok_or(Failure::Unavailable)
}

impl Tracker {
    pub(super) fn linear(origins: &Origins, token: &str) -> Result<Self, Failure> {
        // Linear takes a personal key bare and an OAuth token as a bearer.
        let auth = if token.starts_with("lin_api_") {
            RedactedHeaderToken::raw(token)
        } else {
            RedactedHeaderToken::with_scheme("Bearer", token)
        }
        .ok_or(Failure::KeyRefused)?;
        let mut endpoint = origins.linear.clone();
        endpoint.set_path("/graphql");
        Ok(Self::Linear(Linear {
            http: Http::new(&endpoint, CREATE_TIMEOUT, &auth)?,
            endpoint,
        }))
    }

    pub(super) fn jira(
        origins: &Origins,
        cloud_id: &str,
        site: &str,
        email: &str,
        token: &str,
    ) -> Result<Self, Failure> {
        let pair = WipedString::new(format!("{email}:{token}"));
        let encoded = WipedString::new(STANDARD.encode(pair.as_bytes()));
        let auth = RedactedHeaderToken::with_scheme("Basic", encoded.as_str())
            .ok_or(Failure::KeyRefused)?;
        Ok(Self::Jira(Jira {
            http: Http::new(&origins.jira_gateway, CREATE_TIMEOUT, &auth)?,
            gateway: origins.jira_gateway.clone(),
            cloud_id: cloud_id.to_owned(),
            site: site.to_owned(),
        }))
    }

    pub(super) async fn account(&self) -> Result<Account, Failure> {
        match self {
            Self::Linear(linear) => linear.account().await,
            Self::Jira(jira) => jira.account().await,
        }
    }

    pub(super) async fn create(&self, issue: &NewIssue<'_>) -> Result<Created, Failure> {
        match self {
            Self::Linear(linear) => linear.create(issue).await,
            Self::Jira(jira) => jira.create(issue).await,
        }
    }

    /// The status of the issue `id`, or nothing when the tracker no longer shows it.
    pub(super) async fn status(&self, id: &str) -> Result<Option<Status>, Failure> {
        match self {
            Self::Linear(linear) => Ok(linear.find(id).await?.and_then(|issue| issue.status)),
            Self::Jira(jira) => jira.find(id).await,
        }
    }
}
