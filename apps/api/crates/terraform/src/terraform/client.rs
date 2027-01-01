//! Bounded GET requests to one Terraform address. Never follow redirects or response links, and
//! never ask for state, variables, runs or plans.
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use chrono::Utc;
use open_compliance_connectors::{
    http::retry_after_header, http_support::build_accounts_client, saved_settings, secret_file,
};
use open_compliance_core::{
    http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT, USER_AGENT},
    net_guard::{ServerResolver, is_refused_address},
};
use reqwest::{Certificate, Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use url::Url;

use super::{
    CA_FILE,
    constants::{
        ADMIN_ACCESS, CHANGING_PERMISSIONS, EUROPE_HOST, HOSTED, ID_MAX, MAX_PAGES, MEDIA_TYPE,
        NAME_MAX, ORGANIZATIONS_PATH, OWNERS_TEAM, PAGE_SIZE, PROJECTS_PATH, SECRET_PERMISSIONS,
        TEAM_CHANGING_PERMISSIONS, TOKEN_MARK,
    },
    rules::{Parameters, SourceError, production},
};
use crate::connector_contract::Provider;

/// A Terraform API token held in memory only for one run; never prints and is wiped on drop.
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
    /// Trims surrounding whitespace; `None` when empty or holding whitespace, control characters
    /// or non-ASCII bytes.
    pub fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        Some(Self(format!("Bearer {trimmed}")))
    }

    fn secret(&self) -> &str {
        self.0.trim_start_matches("Bearer ")
    }

    fn header_value(&self) -> Result<header::HeaderValue, SourceError> {
        let mut value =
            header::HeaderValue::from_str(&self.0).map_err(|_| SourceError::Authentication)?;
        value.set_sensitive(true);
        Ok(value)
    }
}

/// The certificates of a PEM bundle, or `None` when it holds none.
pub fn certificates(pem: &str) -> Option<Vec<Certificate>> {
    Certificate::from_pem_bundle(pem.as_bytes())
        .ok()
        .filter(|certificates| !certificates.is_empty())
}

/// One Terraform address and the organization read there.
#[derive(Clone)]
pub struct Terraform {
    origin: Url,
    organization: String,
    ca_file: Option<PathBuf>,
    /// The client the workspaces of a shared installation read HashiCorp's own services with. None
    /// where each run makes its own, with the certificate as it is then.
    shared: Option<Client>,
}

/// One run's connection.
pub(super) struct Session<'a> {
    client: Client,
    terraform: &'a Terraform,
    token: &'a AuthToken,
    deadline: Instant,
    backoff_unit: Duration,
}

/// Whether HashiCorp runs the server at `origin`, on the usual HTTPS port.
pub(super) fn hosted(origin: &Url) -> bool {
    origin.port().is_none() && origin.host_str().is_some_and(|host| HOSTED.contains(&host))
}

fn plain_text(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && !value.contains(char::is_control)
        && !value.contains(TOKEN_MARK)
}

fn plain_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= ID_MAX
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl Terraform {
    /// The Terraform at `origin`, which may be a Terraform Enterprise server.
    pub(super) fn new(origin: Url, ca_file: Option<PathBuf>) -> Self {
        Self {
            origin,
            organization: String::new(),
            ca_file,
            shared: None,
        }
    }

    /// HashiCorp's own service at `origin`. [`Self::at`] picks the one in Europe.
    pub(super) fn for_own_service(origin: Url) -> reqwest::Result<Self> {
        let client = build_accounts_client(&origin, REQUEST_TIMEOUT)?;
        Ok(Self {
            shared: Some(client),
            ..Self::new(origin, None)
        })
    }

    pub(super) fn of(self, organization: String) -> Self {
        Self {
            organization,
            ..self
        }
    }

    /// The same organization name at `host`, which comes from a valid address.
    pub(super) fn at(mut self, host: &str) -> Self {
        // It is a host name, so this never fails.
        let _ = self.origin.set_host(Some(host));
        self
    }

    pub(super) fn organization_name(&self) -> &str {
        &self.organization
    }

    fn in_europe(&self) -> bool {
        self.origin.domain() == Some(EUROPE_HOST)
    }

    pub(super) fn ca_file(&self) -> Option<&std::path::Path> {
        self.ca_file.as_deref()
    }

    async fn client(&self) -> Result<Client, SourceError> {
        if let Some(client) = &self.shared {
            return Ok(client.clone());
        }
        let mut client = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(USER_AGENT);
        if !hosted(&self.origin) {
            let host = self.origin.domain().ok_or(SourceError::AddressRefused)?;
            client = client.dns_resolver(Arc::new(ServerResolver::new(host)));
            if let Some(file) = &self.ca_file {
                let roots =
                    saved_settings::credential(Provider::Terraform, CA_FILE, file, certificates)
                        .await
                        .ok_or(SourceError::CertificateUnreadable)?;
                for root in roots {
                    client = client.add_root_certificate(root);
                }
            }
        }
        client.build().map_err(|_| SourceError::Unavailable)
    }

    pub(super) async fn session<'a>(
        &'a self,
        token: &'a AuthToken,
        deadline: Instant,
    ) -> Result<Session<'a>, SourceError> {
        Ok(Session {
            client: self.client().await?,
            terraform: self,
            token,
            deadline,
            backoff_unit: BACKOFF_UNIT,
        })
    }
}

impl Session<'_> {
    async fn fetch_page(&self, url: Url) -> Result<Vec<u8>, SourceError> {
        use open_compliance_core::connector_response_limit::{BodyReadError, read_response_body};
        let deadline = self.deadline;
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
                .header(header::ACCEPT, MEDIA_TYPE)
                .header(header::AUTHORIZATION, self.token.header_value()?);
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(error)) if is_refused_address(&error) => {
                    return Err(SourceError::AddressRefused);
                }
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) => return Err(ran_out(rate_limited)),
            };
            match response.status() {
                StatusCode::OK => {
                    return match read_response_body(response, Some(deadline), None).await {
                        Ok(bytes) => Ok(bytes),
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

    /// Reads `path` below the organization.
    async fn read<T: serde::de::DeserializeOwned>(
        &self,
        path: &[&str],
        query: &[(&str, String)],
    ) -> Result<T, SourceError> {
        let mut segments = vec![self.terraform.organization.as_str()];
        segments.extend(path);
        self.read_below(ORGANIZATIONS_PATH, &segments, query).await
    }

    async fn read_below<T: serde::de::DeserializeOwned>(
        &self,
        root: &str,
        path: &[&str],
        query: &[(&str, String)],
    ) -> Result<T, SourceError> {
        let mut url = self.terraform.origin.clone();
        url.set_path(root);
        url.path_segments_mut()
            .map_err(|()| SourceError::InvalidResponse)?
            .extend(path);
        for (key, value) in query {
            url.query_pairs_mut().append_pair(key, value);
        }
        let bytes = self.fetch_page(url).await?;
        let body = std::str::from_utf8(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        if body.contains(self.token.secret()) {
            return Err(SourceError::InvalidResponse);
        }
        serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)
    }

    /// Reads every page of a listing and hands each record to `take`, together with the records
    /// that came beside its page. Complete only when each page names itself as the one asked for,
    /// every page counts the same total, no record repeats and as many records came as that total.
    /// What an incomplete listing handed over stays with the caller. `check` sees each record as
    /// its page arrives, so a page or a record that fails later cannot hide a right.
    async fn list<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        include: Option<&str>,
        check: impl Fn(&T) -> Result<(), SourceError>,
        mut take: impl FnMut(Resource<T>, Vec<serde_json::Value>) -> Result<(), SourceError>,
    ) -> Result<(), SourceError> {
        let mut seen = BTreeSet::new();
        let mut counted = None;
        // A record that is no use is not the end: a later one can still show a failure.
        let mut unusable = None;
        for number in 1..=MAX_PAGES {
            let mut query = vec![
                ("page[number]", number.to_string()),
                ("page[size]", PAGE_SIZE.to_string()),
            ];
            if let Some(include) = include {
                query.push(("include", include.to_owned()));
            }
            let page: Page<T> = self.read(&[path], &query).await?;
            let Pagination {
                current_page,
                next_page,
                total_count,
            } = page.meta.pagination;
            if current_page != number {
                return Err(SourceError::PaginationGap);
            }
            for item in &page.data {
                check(&item.attributes)?;
            }
            let mut included = page.included;
            for item in page.data {
                if !seen.insert(item.id.clone()) {
                    return Err(SourceError::PaginationGap);
                }
                let taken = if plain_id(&item.id) {
                    take(item, std::mem::take(&mut included))
                } else {
                    Err(SourceError::InvalidResponse)
                };
                if let Err(error) = taken {
                    unusable.get_or_insert(error);
                }
            }
            // Another total than on the first page means something was created or deleted between
            // two pages. A deletion moves the records after it, so one may be on neither page.
            if *counted.get_or_insert(total_count) != total_count {
                return Err(SourceError::PaginationGap);
            }
            match next_page {
                None if seen.len() == total_count => return unusable.map_or(Ok(()), Err),
                Some(next) if next == number + 1 => {}
                _ => return Err(SourceError::PaginationGap),
            }
        }
        Err(SourceError::PaginationGap)
    }

    /// Reads the organization and refuses a token that could change it.
    pub(super) async fn organization(&self) -> Result<Organization, SourceError> {
        let one: One<OrganizationFields> = self.read(&[], &[]).await?;
        let fields = one.data.attributes;
        if !fields
            .name
            .eq_ignore_ascii_case(&self.terraform.organization)
        {
            return Err(SourceError::NotFound);
        }
        read_only(&fields.permissions)?;
        Ok(Organization {
            sign_in_policy: fields
                .collaborator_auth_policy
                .filter(|policy| plain_id(policy)),
            sso: fields.saml_enabled,
        })
    }

    /// Reads every workspace the token's team sees and refuses a token that could change one or
    /// read its variables or state.
    pub(super) async fn workspaces(&self) -> Listing<Workspace> {
        let mut items = Vec::new();
        let read = self.list::<WorkspaceFields>(
            "workspaces",
            None,
            |fields| read_only(&fields.permissions),
            |item, _| {
                let fields = item.attributes;
                let project = item
                    .relationships
                    .get("project")
                    .and_then(|project| project.pointer("/data/id"))
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| plain_id(id))
                    .map(str::to_owned);
                if !plain_text(&fields.name, NAME_MAX) {
                    return Err(SourceError::InvalidResponse);
                }
                items.push(Workspace {
                    id: item.id,
                    name: fields.name,
                    project,
                    execution: fields.execution_mode.filter(|mode| plain_id(mode)),
                    auto_apply: fields.auto_apply,
                    auto_apply_run_trigger: fields.auto_apply_run_trigger,
                    // A date or a period of inactivity alone is enough.
                    auto_destroy: match (
                        fields.auto_destroy_at,
                        fields.auto_destroy_activity_duration,
                    ) {
                        (Some(true), _) | (_, Some(true)) => Some(true),
                        (Some(false), Some(false)) => Some(false),
                        _ => None,
                    },
                    inherits_auto_destroy: fields.inherits_project_auto_destroy,
                });
                Ok(())
            },
        );
        let error = read.await.err();
        Listing { items, error }
    }

    /// Reads every project the token's team sees, by ID. With an error it holds those read before.
    pub(super) async fn projects(&self) -> (BTreeMap<String, Project>, Option<SourceError>) {
        let mut projects = BTreeMap::new();
        let read = self.list::<ProjectFields>(
            "projects",
            None,
            |fields| read_only(&fields.permissions),
            |item, _| {
                let fields = item.attributes;
                if !plain_text(&fields.name, NAME_MAX) {
                    return Err(SourceError::InvalidResponse);
                }
                projects.insert(
                    item.id,
                    Project {
                        name: fields.name,
                        workspaces: fields.workspace_count,
                        auto_destroy: fields.auto_destroy_activity_duration,
                    },
                );
                Ok(())
            },
        );
        let error = read.await.err();
        (projects, error)
    }

    /// Reads the automatic destroy setting of each project that hands it to a production workspace,
    /// where the listing left it out. One that cannot be read stays unknown.
    pub(super) async fn project_auto_destroy(
        &self,
        parameters: &Parameters,
        workspaces: &[Workspace],
        projects: &mut BTreeMap<String, Project>,
    ) -> Result<(), SourceError> {
        let inherited: BTreeSet<&String> = production(parameters, workspaces, projects)
            .0
            .into_iter()
            .filter(|workspace| workspace.inherits_auto_destroy != Some(false))
            .filter_map(|workspace| workspace.project.as_ref())
            .collect();
        for id in inherited {
            let Some(project) = projects.get_mut(id) else {
                continue;
            };
            if project.auto_destroy.is_some() {
                continue;
            }
            let read: Result<One<ProjectFields>, _> =
                self.read_below(PROJECTS_PATH, &[id], &[]).await;
            match read {
                Ok(one) if one.data.id == *id => {
                    read_only(&one.data.attributes.permissions)?;
                    project.auto_destroy = one.data.attributes.auto_destroy_activity_duration;
                }
                Err(SourceError::RateLimited) => break,
                _ => {}
            }
        }
        Ok(())
    }

    /// Reads the visible teams and keeps the owners and those with [`ADMIN_ACCESS`], with their
    /// members.
    pub(super) async fn admin_teams(&self) -> Listing<AdminTeam> {
        let mut users: BTreeMap<String, UserFields> = BTreeMap::new();
        let mut items = Vec::new();
        let read = self.list::<TeamFields>(
            "teams",
            Some("users"),
            |fields| {
                if holds(&fields.permissions, &TEAM_CHANGING_PERMISSIONS) {
                    Err(SourceError::TokenCanChange)
                } else {
                    Ok(())
                }
            },
            |item, included| {
                for user in included {
                    let user: Resource<UserFields> =
                        serde_json::from_value(user).map_err(|_| SourceError::InvalidResponse)?;
                    users.insert(user.id, user.attributes);
                }
                let (team, whole) = match admin_team(item, &users)? {
                    Some(read) => read,
                    None => return Ok(()),
                };
                items.push(team);
                if whole {
                    Ok(())
                } else {
                    Err(SourceError::PaginationGap)
                }
            },
        );
        let error = read.await.err();
        Listing { items, error }
    }
}

/// The team with its members when it owns or administers the organization, and whether every
/// member came. `users` are the people Terraform sent beside the teams.
fn admin_team(
    item: Resource<TeamFields>,
    users: &BTreeMap<String, UserFields>,
) -> Result<Option<(AdminTeam, bool)>, SourceError> {
    let fields = item.attributes;
    let owners = fields.name == OWNERS_TEAM;
    let administers = match &fields.organization_access {
        Some(access) => ADMIN_ACCESS
            .into_iter()
            .any(|key| access.get(key).and_then(serde_json::Value::as_bool) == Some(true)),
        None if owners => false,
        None => return Err(SourceError::InvalidResponse),
    };
    if !owners && !administers {
        return Ok(None);
    }
    if !plain_text(&fields.name, NAME_MAX) {
        return Err(SourceError::InvalidResponse);
    }
    let members: Vec<Reference> = item
        .relationships
        .get("users")
        .and_then(|related| related.get("data"))
        .and_then(|data| serde_json::from_value(data.clone()).ok())
        .ok_or(SourceError::InvalidResponse)?;
    let whole = members.len() >= fields.users_count;
    let members = members
        .into_iter()
        .map(|member| {
            let user = users.get(&member.id).ok_or(SourceError::InvalidResponse)?;
            if !plain_id(&member.id) {
                return Err(SourceError::InvalidResponse);
            }
            Ok(Person {
                name: user
                    .username
                    .clone()
                    .filter(|name| plain_text(name, NAME_MAX)),
                service_account: user.is_service_account,
                id: member.id,
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Some((
        AdminTeam {
            name: fields.name,
            owners,
            members,
        },
        whole,
    )))
}

type Permissions = BTreeMap<String, serde_json::Value>;

/// Whether one of the rights in `names` is on.
fn holds(permissions: &Permissions, names: &[&str]) -> bool {
    names
        .iter()
        .any(|name| permissions.get(*name).and_then(serde_json::Value::as_bool) == Some(true))
}

/// Whether a field has a value: `Some(false)` when Terraform says it is empty. With a default,
/// a field Terraform leaves out stays `None`.
fn has_value<'de, D: serde::Deserializer<'de>>(field: D) -> Result<Option<bool>, D::Error> {
    serde_json::Value::deserialize(field).map(|value| Some(!value.is_null()))
}

/// Refuses rights that change something or show what may hold secrets. Rights the connector does
/// not know are left alone, so a new right of the provider does not stop a read-only token.
fn read_only(permissions: &Permissions) -> Result<(), SourceError> {
    if holds(permissions, &CHANGING_PERMISSIONS) {
        Err(SourceError::TokenCanChange)
    } else if holds(permissions, &SECRET_PERMISSIONS) {
        Err(SourceError::TokenReadsSecrets)
    } else {
        Ok(())
    }
}

#[derive(Deserialize)]
struct One<T> {
    data: Resource<T>,
}

#[derive(Deserialize)]
struct Page<T> {
    data: Vec<Resource<T>>,
    #[serde(default)]
    included: Vec<serde_json::Value>,
    meta: Meta,
}

#[derive(Deserialize)]
struct Meta {
    pagination: Pagination,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Pagination {
    current_page: usize,
    next_page: Option<usize>,
    total_count: usize,
}

#[derive(Deserialize)]
struct Resource<T> {
    id: String,
    attributes: T,
    #[serde(default)]
    relationships: BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct Reference {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct OrganizationFields {
    name: String,
    #[serde(default)]
    collaborator_auth_policy: Option<String>,
    #[serde(default)]
    saml_enabled: Option<bool>,
    permissions: Permissions,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct WorkspaceFields {
    name: String,
    #[serde(default)]
    execution_mode: Option<String>,
    #[serde(default)]
    auto_apply: Option<bool>,
    #[serde(default)]
    auto_apply_run_trigger: Option<bool>,
    #[serde(default, deserialize_with = "has_value")]
    auto_destroy_at: Option<bool>,
    #[serde(default, deserialize_with = "has_value")]
    auto_destroy_activity_duration: Option<bool>,
    #[serde(default)]
    inherits_project_auto_destroy: Option<bool>,
    permissions: Permissions,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct ProjectFields {
    name: String,
    #[serde(default)]
    workspace_count: Option<usize>,
    #[serde(default, deserialize_with = "has_value")]
    auto_destroy_activity_duration: Option<bool>,
    permissions: Permissions,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct TeamFields {
    name: String,
    users_count: usize,
    #[serde(default)]
    organization_access: Option<BTreeMap<String, serde_json::Value>>,
    permissions: Permissions,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct UserFields {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    is_service_account: bool,
}

/// The organization's sign-in settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Organization {
    /// `two_factor_mandatory` or `password`; `None` when Terraform did not say.
    pub sign_in_policy: Option<String>,
    /// Whether SAML single sign-on is on.
    pub sso: Option<bool>,
}

/// One workspace and the settings that decide whether an apply waits for a person.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workspace {
    pub id: String,
    pub name: String,
    /// The ID of its project.
    pub project: Option<String>,
    /// `remote`, `agent` or `local`.
    pub execution: Option<String>,
    pub auto_apply: Option<bool>,
    pub auto_apply_run_trigger: Option<bool>,
    /// Whether a date or a period of inactivity is set after which Terraform destroys the
    /// resources without asking; `None` when Terraform did not say.
    pub auto_destroy: Option<bool>,
    /// Whether the project's period of inactivity counts for it; `None` when Terraform did not say.
    pub inherits_auto_destroy: Option<bool>,
}

/// One project and what it sets for its workspaces.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    pub name: String,
    /// How many workspaces Terraform says it has, which may be more than the token sees.
    pub workspaces: Option<usize>,
    /// Whether it destroys its workspaces' resources after a period of inactivity; `None` when
    /// Terraform did not say.
    pub auto_destroy: Option<bool>,
}

/// A team that administers the whole organization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminTeam {
    pub name: String,
    pub owners: bool,
    pub members: Vec<Person>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Person {
    pub id: String,
    pub name: Option<String>,
    /// The account behind a team's API token, not a person.
    pub service_account: bool,
}

/// What was read of a listing. With an error it may be only a part, which can show a failure but
/// never a pass.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

impl<T> Listing<T> {
    fn unread(error: SourceError) -> Self {
        Self {
            items: Vec::new(),
            error: Some(error),
        }
    }
}

/// Everything one run read. A part that could not be read carries its error, never only an empty
/// list.
#[derive(Serialize, Deserialize)]
pub struct Data {
    pub organization: Result<Organization, SourceError>,
    pub workspaces: Listing<Workspace>,
    pub projects: Result<BTreeMap<String, Project>, SourceError>,
    /// The projects read before `projects` failed, which can show a failure but never a pass: one
    /// without automatic destroy leaves the setting unknown.
    #[serde(default)]
    pub projects_before_error: BTreeMap<String, Project>,
    pub teams: Listing<AdminTeam>,
}

impl Data {
    /// Nothing was read, for one reason.
    pub fn unread(error: SourceError) -> Self {
        Self {
            organization: Err(error),
            workspaces: Listing::unread(error),
            projects: Err(error),
            projects_before_error: BTreeMap::new(),
            teams: Listing::unread(error),
        }
    }
}

/// Reads the organization with `token`. A token that is refused, or may do more than read
/// settings, reads nothing further, and what it read before is dropped. `parameters` name the
/// production projects to read once more where the listing left a setting out.
pub(super) async fn collect(
    terraform: &Terraform,
    token: &AuthToken,
    parameters: &Parameters,
    deadline: Instant,
) -> Data {
    let session = match terraform.session(token, deadline).await {
        Ok(session) => session,
        Err(error) => return Data::unread(error),
    };
    let organization = session.organization().await;
    if let Err(error) = organization {
        return Data::unread(error);
    }
    let workspaces = session.workspaces().await;
    if let Some(error @ (SourceError::TokenCanChange | SourceError::TokenReadsSecrets)) =
        workspaces.error
    {
        return Data::unread(error);
    }
    let (mut projects, projects_error) = session.projects().await;
    if let Some(error @ (SourceError::TokenCanChange | SourceError::TokenReadsSecrets)) =
        projects_error
    {
        return Data::unread(error);
    }
    // An organization in HCP Europe has groups in HashiCorp Cloud Platform instead of teams.
    let teams = if terraform.in_europe() {
        Listing {
            items: Vec::new(),
            error: None,
        }
    } else {
        session.admin_teams().await
    };
    if let Some(error @ SourceError::TokenCanChange) = teams.error {
        return Data::unread(error);
    }
    if let Err(error) = session
        .project_auto_destroy(parameters, &workspaces.items, &mut projects)
        .await
    {
        return Data::unread(error);
    }
    let (projects, projects_before_error) = match projects_error {
        None => (Ok(projects), BTreeMap::new()),
        Some(error) => {
            for project in projects.values_mut() {
                project.auto_destroy = project.auto_destroy.filter(|on| *on);
            }
            (Err(error), projects)
        }
    };
    Data {
        organization,
        workspaces,
        projects,
        projects_before_error,
        teams,
    }
}
