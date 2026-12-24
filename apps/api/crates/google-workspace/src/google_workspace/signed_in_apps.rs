//! The apps people of the organization let use their Google account, read only to suggest vendors
//! for the vendor register. The scope is optional and asked for on its own, so leaving it out
//! changes no check and no health. Google is asked for the names of the apps and for nothing about
//! the people: who used an app never reaches this server.

use std::collections::BTreeSet;

use serde::Deserialize;
use tokio::time::Instant;

use super::{Directory, MAX_BODY, MAX_TOKEN_LENGTH, SourceError, bearer};

/// Optional read-only scope for the token audit activity of the Reports API:
/// <https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list>.
pub const SCOPE: &str = "https://www.googleapis.com/auth/admin.reports.audit.readonly";
/// Sign-in approvals of every account, newest first.
const PATH: &str = "admin/reports/v1/activity/users/all/applications/token";
/// Where every Reports API path starts. A refusal under it changes no check.
pub(super) const PATH_PREFIX: &str = "/admin/reports/";
/// Someone let an app use their account:
/// <https://developers.google.com/workspace/admin/reports/v1/appendix/activity/token>.
const EVENT: &str = "authorize";
const APP_NAME: &str = "app_name";
/// Leaves out the actor, the address and the time of each approval, so Google never sends them.
const FIELDS: &str = "nextPageToken,items(events(name,parameters(name,value)))";
/// The page size Google uses by default.
const PAGE_SIZE: &str = "1000";
/// The newest approvals one run reads, in pages: a large organization has far more than a
/// suggestion needs.
const PAGES_MAX: usize = 10;
const MAX_PAGE_BYTES: usize = 1_000 * MAX_BODY;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    #[serde(default)]
    items: Vec<Activity>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct Activity {
    #[serde(default)]
    events: Vec<Event>,
}

#[derive(Deserialize)]
struct Event {
    name: String,
    #[serde(default)]
    parameters: Vec<Parameter>,
}

#[derive(Deserialize)]
struct Parameter {
    name: String,
    /// Absent for a parameter that holds a list, such as the scopes.
    #[serde(default)]
    value: Option<String>,
}

impl Directory {
    /// The name of every app in the newest sign-in approvals, each once.
    pub(super) async fn list_signed_in_apps(
        &self,
        access_token: &str,
        deadline: Instant,
    ) -> Result<BTreeSet<String>, SourceError> {
        let authorization = bearer(access_token)?;
        let url = self
            .endpoint
            .join(PATH)
            .map_err(|_| SourceError::Configuration)?;
        let mut names = BTreeSet::new();
        let mut token: Option<String> = None;
        for _ in 0..PAGES_MAX {
            let mut query = vec![
                ("eventName", EVENT),
                ("maxResults", PAGE_SIZE),
                ("fields", FIELDS),
            ];
            if let Some(token) = &token {
                query.push(("pageToken", token));
            }
            let body = self
                .fetch(
                    url.clone(),
                    &query,
                    &authorization,
                    MAX_PAGE_BYTES,
                    deadline,
                )
                .await?
                .ok_or(SourceError::Unavailable)?;
            let page: Page =
                serde_json::from_slice(&body).map_err(|_| SourceError::InvalidResponse)?;
            names.extend(
                page.items
                    .into_iter()
                    .flat_map(|activity| activity.events)
                    .filter(|event| event.name == EVENT)
                    .flat_map(|event| event.parameters)
                    .filter(|parameter| parameter.name == APP_NAME)
                    .filter_map(|parameter| parameter.value),
            );
            match page.next_page_token.filter(|next| !next.is_empty()) {
                None => break,
                Some(next) if next.len() > MAX_TOKEN_LENGTH => {
                    return Err(SourceError::InvalidResponse);
                }
                Some(next) => token = Some(next),
            }
        }
        Ok(names)
    }
}
