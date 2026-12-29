//! What a workspace of Open Compliance adds to the check with `--server`: the backup limit of its
//! test, and the exceptions approved for the running account. Only these are read. Nothing about
//! the plan or the code is sent.

use std::{env, time::Duration};

use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use serde::Deserialize;

use super::{Refused, identity::Identity, settings::BACKUP_DAYS_OF_AWS};

const PATH: &str = "code-check-settings";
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

/// Reads the settings of the workspace the token belongs to. Whatever goes wrong stops the check:
/// without the workspace's limit it could pass what the workspace does not allow.
pub async fn read() -> Result<Workspace, Refused> {
    let api = env::var("OPEN_COMPLIANCE_URL")
        .map_err(|_| "url")
        .and_then(|url| crate::origin(&url))?;
    let token = env::var("OPEN_COMPLIANCE_API_TOKEN").unwrap_or_default();
    if token.trim().is_empty() {
        return Err("token".into());
    }
    let unread = |why: String| Refused::with("checkServer", why);
    let request = crate::client(&api, TIMEOUT)?.get(format!("{api}/{PATH}"));
    let mut response = request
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
