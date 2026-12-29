//! What a workspace of Open Compliance adds to the check with `--server`: the backup limit of its
//! test, and the exceptions approved for the running account. And with `--report`, what the check
//! said about a pull request, sent to that workspace: a result for each test and the addresses of
//! the first resources that do not pass. Nothing else of the plan or the code is sent.

use std::{collections::BTreeMap, env, time::Duration};

use chrono::{DateTime, Utc};
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    Refused, identity::Identity, report, report::Line, settings::BACKUP_DAYS_OF_AWS,
    verdict::Verdict,
};

const PATH: &str = "code-check-settings";
const RESULTS_PATH: &str = "code-check-results";
/// The most resources a result names, and the longest address, as the server takes them.
const RESOURCES_NAMED: usize = 3;
const RESOURCE_CHARS: usize = 300;
/// How long the server may take to answer.
const TIMEOUT: Duration = Duration::from_secs(30);
/// The largest answer read.
const MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Workspace {
    pub backup_days: u16,
    pub exceptions: Vec<Approved>,
}

/// An exception approved for a test on one AWS account.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Approved {
    pub id: String,
    pub test: String,
    account: String,
    whole_test: bool,
    resources: Vec<String>,
    expires_at: DateTime<Utc>,
}

impl Approved {
    pub fn ends(&self) -> DateTime<Utc> {
        self.expires_at
    }

    /// Whether it accepts that `running` fails its test. It was approved for a running account, so
    /// it covers only what is known to run there.
    pub fn covers(&self, running: &Identity) -> bool {
        let here = running
            .account
            .as_deref()
            .map(|account| account == self.account);
        if self.whole_test {
            return here == Some(true);
        }
        here != Some(false)
            && !running.resources.is_empty()
            && running
                .resources
                .iter()
                .all(|id| self.resources.contains(id))
    }
}

/// The server's address, a client for it and the token.
fn connect() -> Result<(String, Client, String), Refused> {
    let api = env::var("OPEN_COMPLIANCE_URL")
        .map_err(|_| "url")
        .and_then(|url| crate::origin(&url))?;
    let token = env::var("OPEN_COMPLIANCE_API_TOKEN").unwrap_or_default();
    if token.trim().is_empty() {
        return Err("token".into());
    }
    let client = crate::client(&api, TIMEOUT)?;
    Ok((api, client, token))
}

/// Reads the settings of the workspace the token belongs to. Whatever goes wrong stops the check:
/// without the workspace's limit it could pass what the workspace does not allow.
pub async fn read() -> Result<Workspace, Refused> {
    let (api, client, token) = connect()?;
    let unread = |why: String| Refused::with("checkServer", why);
    let mut response = client
        .get(format!("{api}/{PATH}"))
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|_| Refused::from("network"))?;
    let status = response.status();
    if status != StatusCode::OK {
        let key = match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => "checkServerRefused",
            // A server from before this route has it nowhere.
            StatusCode::NOT_FOUND => "checkServerOld",
            _ => "checkServer",
        };
        return Err(Refused::with(key, format!("HTTP {}", status.as_u16())));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| Refused::from("network"))?
    {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_BYTES {
            return Err(unread(String::new()));
        }
    }
    let workspace: Workspace = serde_json::from_slice(&body).map_err(|_| unread(String::new()))?;
    if !BACKUP_DAYS_OF_AWS.contains(&workspace.backup_days) {
        return Err(unread(String::new()));
    }
    Ok(workspace)
}

/// The pull request a job of GitHub Actions runs for.
pub struct PullRequest {
    url: String,
    run: i64,
}

impl PullRequest {
    /// None when this is no such job, as after a merge.
    pub fn of_job() -> Option<Self> {
        let text = |name: &str| env::var(name).ok().filter(|value| !value.is_empty());
        let named = text("GITHUB_REF")?;
        let number = named.strip_prefix("refs/pull/")?.split_once('/')?.0;
        let (server, repository) = (text("GITHUB_SERVER_URL")?, text("GITHUB_REPOSITORY")?);
        Some(Self {
            url: format!("{server}/{repository}/pull/{number}"),
            run: text("GITHUB_RUN_ID")?.parse().ok()?,
        })
    }
}

/// What the lines of one test come to: a fault that counts first, then an open question, then what
/// exceptions cover.
fn result(test: &str, lines: &[&Line]) -> Value {
    let having = |wanted: Verdict, excepted: bool| -> Vec<&&Line> {
        let mut found: Vec<_> = lines
            .iter()
            .filter(|line| line.verdict == wanted && line.is_excepted() == excepted)
            .collect();
        found.sort_by_key(|line| !line.is_new());
        found
    };
    let (outcome, excepted, found) = [
        (Verdict::Broken, false),
        (Verdict::Undecided, false),
        (Verdict::Broken, true),
        (Verdict::Undecided, true),
    ]
    .into_iter()
    .map(|(wanted, excepted)| (wanted, excepted, having(wanted, excepted)))
    .find(|(_, _, found)| !found.is_empty())
    .unwrap_or((Verdict::InOrder, false, Vec::new()));
    let named = found.iter().take(RESOURCES_NAMED).map(|line| {
        let address: String = report::plain(&line.address)
            .chars()
            .take(RESOURCE_CHARS)
            .collect();
        address.trim().to_owned()
    });
    json!({
        "test": test,
        "result": match outcome {
            Verdict::Broken => "failed",
            Verdict::Undecided => "insufficient_evidence",
            Verdict::InOrder => "passed",
        },
        "isNew": found.iter().any(|line| line.is_new()),
        "isExcepted": excepted,
        "resources": named.collect::<Vec<_>>(),
        "resourceCount": found.len(),
    })
}

/// Sends what the check said about `plan` of a pull request. False when the server holds the
/// answer of a later run already.
pub async fn send(pull_request: &PullRequest, plan: &str, lines: &[Line]) -> Result<bool, Refused> {
    let (api, client, token) = connect()?;
    let mut tests: BTreeMap<&str, Vec<&Line>> = BTreeMap::new();
    for line in lines {
        tests.entry(line.rule).or_default().push(line);
    }
    let results: Vec<Value> = tests
        .iter()
        .map(|(test, lines)| result(test, lines))
        .collect();
    let response = client
        .post(format!("{api}/{RESULTS_PATH}"))
        .bearer_auth(&token)
        .json(&json!({
            "url": pull_request.url, "plan": plan, "run": pull_request.run, "results": results,
        }))
        .send()
        .await
        .map_err(|_| Refused::from("checkUnsent"))?;
    let status = response.status();
    if status != StatusCode::OK {
        let key = match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => "checkUnsentRefused",
            _ => "checkUnsent",
        };
        return Err(Refused::with(key, format!("HTTP {}", status.as_u16())));
    }
    let answer: Value = response
        .json()
        .await
        .map_err(|_| Refused::from("checkUnsent"))?;
    answer["stored"]
        .as_bool()
        .ok_or_else(|| "checkUnsent".into())
}
