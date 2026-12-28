//! Microsoft Entra ID connector: an app registration reads, through Microsoft Graph, who holds a
//! privileged directory role in one tenant and whether each selected account can do multi-factor
//! authentication and is required to. One run records one check for the tenant through the
//! connector contract, with the outcome per account in its observations and on the run.

mod apps;
pub mod auth;
pub mod collect;
pub mod constants;
pub mod essential_eight;
pub mod leavers;
pub mod m365;
pub mod risk_detections;
pub mod roster;
pub mod routes;
pub mod rules;
pub mod run;
pub mod schedule;
pub mod source;
pub mod users_mfa;

use std::{io, path::PathBuf, sync::Arc};

pub use open_compliance_connectors::microsoft_graph::{Credentials, valid_guid};

use open_compliance_connectors::{microsoft_graph, people_source};

use crate::{access, config::setting};

/// Prefix of every Entra connector setting.
const SETTING_PREFIX: &str = "OPEN_COMPLIANCE_ENTRA_";

/// Retired environment setting formerly used to list administrator object IDs.
pub const LEGACY_ACCOUNTS_SETTING: &str = "OPEN_COMPLIANCE_ENTRA_ACCOUNTS";

pub struct Config {
    pub workspace: String,
    pub tenant_id: String,
    /// Legacy account object IDs from `OPEN_COMPLIANCE_ENTRA_ACCOUNTS`, carried over once at
    /// startup when a workspace has no roster yet and unused thereafter.
    accounts: Vec<String>,
    /// Whether `OPEN_COMPLIANCE_ENTRA_ACCOUNTS` was present (non-empty) when settings were loaded,
    /// regardless of whether any valid GUIDs parsed.
    legacy_accounts_set: bool,
    pub credentials: Credentials,
}

/// Whether the retired `OPEN_COMPLIANCE_ENTRA_ACCOUNTS` setting is present in the environment.
pub fn legacy_accounts_setting_present() -> bool {
    setting(LEGACY_ACCOUNTS_SETTING).is_some()
}

impl Config {
    /// Request access using the fixed tenant and application from this connection.
    pub async fn verify_credential(&self) -> bool {
        let Ok(client) = schedule::client() else {
            return false;
        };
        auth::token(&client, &self.tenant_id, &self.credentials)
            .await
            .is_ok_and(|token| !token.trim().is_empty())
    }

    /// Legacy account object IDs from `OPEN_COMPLIANCE_ENTRA_ACCOUNTS`, if any valid GUIDs parsed.
    pub fn legacy_accounts(&self) -> Option<&[String]> {
        (!self.accounts.is_empty()).then_some(self.accounts.as_slice())
    }

    /// Whether the retired `OPEN_COMPLIANCE_ENTRA_ACCOUNTS` setting was present (non-empty) when
    /// settings were loaded.
    pub fn legacy_accounts_set(&self) -> bool {
        self.legacy_accounts_set
    }

    /// Builds a connector configuration for tests without exposing the retired `accounts` field.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(
        workspace: String,
        tenant_id: String,
        accounts: Vec<String>,
        credentials: Credentials,
    ) -> Self {
        let legacy_accounts_set = !accounts.is_empty();
        Self {
            workspace,
            tenant_id,
            accounts,
            legacy_accounts_set,
            credentials,
        }
    }

    /// Reads the connector settings. None when nothing is set; an error when the settings are
    /// incomplete or malformed, or when the installation has no shared sign-in or is a public
    /// demo. The server then leaves the connector off and logs why, and Setup check fails with
    /// the reason. The secret or certificate itself is read only when a run starts.
    pub fn load(policy: &access::AccessPolicy, shared_oidc: bool) -> io::Result<Option<Arc<Self>>> {
        Self::from_settings(policy, shared_oidc, |key| {
            setting(&format!("{SETTING_PREFIX}{key}"))
        })
    }

    pub fn from_settings(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
        read: impl Fn(&str) -> Option<String>,
    ) -> io::Result<Option<Arc<Self>>> {
        let [
            workspace,
            tenant,
            accounts,
            client,
            secret_file,
            certificate_file,
        ] = [
            "WORKSPACE",
            "TENANT_ID",
            "ACCOUNTS",
            "CLIENT_ID",
            "CLIENT_SECRET_FILE",
            "CLIENT_CERTIFICATE_FILE",
        ]
        .map(&read);
        let active = [
            &workspace,
            &tenant,
            &client,
            &secret_file,
            &certificate_file,
        ];
        if active.iter().all(|value| value.is_none()) {
            return Ok(None);
        }
        if policy.public_demo {
            return Err(io::Error::other(
                "the Microsoft Entra ID connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Microsoft Entra ID connector",
            ));
        }
        let workspace = workspace
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid(
                    "WORKSPACE",
                    "must name the workspace that owns the connector",
                )
            })?;
        let tenant_id = tenant
            .map(|tenant| tenant.trim().to_ascii_lowercase())
            .filter(|tenant| valid_guid(tenant))
            .ok_or_else(|| invalid("TENANT_ID", "must be the tenant ID, a GUID"))?;
        let accounts = accounts.filter(|raw| !raw.is_empty());
        let legacy_accounts_set = accounts.is_some();
        let accounts = match accounts {
            None => Vec::new(),
            Some(raw) => {
                let tokens: Vec<String> = raw.split(',').map(str::to_owned).collect();
                crate::admin_roster::normalize_account_ids(&tokens, valid_guid, true)
            }
        };
        let credentials = credentials(client, secret_file, certificate_file)?;
        Ok(Some(Arc::new(Self {
            workspace,
            tenant_id,
            accounts,
            legacy_accounts_set,
            credentials,
        })))
    }
}

/// A refusal that names the setting at fault.
fn invalid(key: &str, problem: &str) -> io::Error {
    io::Error::other(format!("{SETTING_PREFIX}{key} {problem}"))
}

/// The app registration: a client ID with exactly one of a secret or a certificate file.
fn credentials(
    client: Option<String>,
    secret_file: Option<String>,
    certificate_file: Option<String>,
) -> io::Result<Credentials> {
    let file = |key: &str, value: String| {
        let value = value.trim();
        (!value.is_empty())
            .then(|| PathBuf::from(value))
            .ok_or_else(|| invalid(key, "must name a file on the server"))
    };
    let client_id = client
        .map(|client| client.trim().to_ascii_lowercase())
        .filter(|client| valid_guid(client))
        .ok_or_else(|| {
            invalid(
                "CLIENT_ID",
                "must be the application (client) ID of the app registration, a GUID",
            )
        })?;
    match (secret_file, certificate_file) {
        (Some(_), Some(_)) => Err(invalid(
            "CLIENT_SECRET_FILE",
            "and OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE are both set; set only one",
        )),
        (Some(secret), None) => Ok(Credentials::ClientSecret {
            client_id,
            file: file("CLIENT_SECRET_FILE", secret)?,
        }),
        (None, Some(certificate)) => Ok(Credentials::ClientCertificate {
            client_id,
            file: file("CLIENT_CERTIFICATE_FILE", certificate)?,
        }),
        (None, None) => Err(invalid(
            "CLIENT_SECRET_FILE",
            "or OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE must name the app's credential file",
        )),
    }
}

#[cfg(test)]
mod tests;

pub async fn review_accounts(
    config: &Config,
) -> Option<Vec<open_compliance_connectors::ReviewIdentity>> {
    use source::{GRAPH, Graph, list_all};
    let client = schedule::client().ok()?;
    let token = auth::token_raw(&client, &config.tenant_id, &config.credentials)
        .await
        .ok()?;
    let graph = Graph::new(client, token);
    let url = format!(
        "{GRAPH}/users?$select=id,displayName,mail,userPrincipalName,userType,accountEnabled"
    );
    let mut users = list_all(&graph, format!("{url},signInActivity")).await;
    if users.gap.is_some() {
        users = list_all(&graph, url).await;
    }
    if users.gap.is_some() {
        return None;
    }
    let registrations = list_all(
        &graph,
        format!("{GRAPH}/reports/authenticationMethods/userRegistrationDetails"),
    )
    .await;
    let mfa: std::collections::HashMap<_, _> = registrations
        .items
        .iter()
        .filter_map(|v| Some((v["id"].as_str()?, v["isMfaRegistered"].as_bool()?)))
        .collect();
    let assignments = list_all(&graph, collect::active_url()).await;
    let definitions = list_all(&graph, collect::roles_url()).await;
    // A user type is not a substitute for a missing privileged role.
    if assignments.gap.is_some() || definitions.gap.is_some() {
        return None;
    }
    let mut names = std::collections::HashMap::new();
    for definition in &definitions.items {
        let id = definition["id"].as_str()?.to_ascii_lowercase();
        let name = definition["displayName"].as_str()?;
        if id.is_empty() || name.trim().is_empty() || names.insert(id, name).is_some() {
            return None;
        }
    }
    let mut grants = std::collections::HashMap::<_, Vec<String>>::new();
    for assignment in &assignments.items {
        let principal = collect::object_id(assignment, "principalId")?;
        let role = assignment["roleDefinitionId"]
            .as_str()?
            .to_ascii_lowercase();
        let name = *names.get(&role)?;
        match assignment["principal"]["@odata.type"].as_str()? {
            "#microsoft.graph.user" => grants.entry(principal).or_default().push(name.to_owned()),
            "#microsoft.graph.group" => {
                let members = list_all(&graph, collect::members_url(&principal)).await;
                if members.gap.is_some() {
                    return None;
                }
                for member in members.items {
                    let id = collect::object_id(&member, "id")?;
                    grants.entry(id).or_default().push(name.to_owned());
                }
            }
            "#microsoft.graph.servicePrincipal" => continue,
            _ => return None,
        }
    }
    users
        .items
        .iter()
        .map(|v| {
            let id = v["id"].as_str()?;
            let mut roles = grants.remove(&id.to_ascii_lowercase()).unwrap_or_default();
            if let Some(kind) = v["userType"].as_str() {
                roles.push(kind.to_owned());
            }
            Some(open_compliance_connectors::ReviewIdentity {
                subject: Some(id.to_owned()),
                account: v["userPrincipalName"].as_str().unwrap_or(id).to_owned(),
                user_name: None,
                display_name: v["displayName"].as_str().map(str::to_owned),
                email: v["mail"].as_str().map(str::to_owned),
                roles,
                mfa: mfa.get(id).copied(),
                last_activity: v
                    .pointer("/signInActivity/lastSuccessfulSignInDateTime")
                    .and_then(|t| t.as_str()?.parse().ok()),
                blocked: v["accountEnabled"].as_bool() == Some(false),
                ..Default::default()
            })
        })
        .collect()
}

/// The fields of a user the people list keeps, all covered by `User.Read.All`.
const PEOPLE_FIELDS: &str = "id,displayName,mail,userPrincipalName,userType,accountEnabled,department,jobTitle,createdDateTime,employeeHireDate";

/// How the user principal name of a guest from another tenant is marked.
const EXTERNAL_USER_MARK: &str = "#EXT#";

/// The most users Microsoft Graph returns on one page of `GET /users`.
const PEOPLE_PAGE_SIZE: &str = "999";

/// The first year a hire date is believed: Entra ID answers year 1 for one that was cleared.
const FIRST_HIRE_YEAR: i32 = 1900;

/// Every account of the connected tenant, for the people list, read with `client`
/// ([`schedule::client`]).
pub async fn directory_people(
    client: &reqwest::Client,
    config: &Config,
) -> Result<Vec<people_source::DirectoryAccount>, people_source::ReadFailure> {
    use people_source::ReadFailure;
    use source::{GRAPH, Graph, SourceError, list_all};
    let token = auth::token_raw(client, &config.tenant_id, &config.credentials)
        .await
        .map_err(|error| match error {
            microsoft_graph::auth::AuthError::Unavailable
            | microsoft_graph::auth::AuthError::ResponseTooLarge => ReadFailure::Unavailable,
            _ => ReadFailure::Refused,
        })?;
    let users = list_all(
        &Graph::new(client.clone(), token),
        format!("{GRAPH}/users?$select={PEOPLE_FIELDS}&$top={PEOPLE_PAGE_SIZE}"),
    )
    .await;
    match users.gap {
        None => {}
        Some(SourceError::Refused | SourceError::Unauthorized) => return Err(ReadFailure::Refused),
        Some(SourceError::RateLimited) => return Err(ReadFailure::RateLimited),
        Some(_) => return Err(ReadFailure::Unavailable),
    }
    users
        .items
        .iter()
        .map(|user| directory_account(user).ok_or(ReadFailure::Unavailable))
        .collect()
}

/// `None` when Microsoft Graph left out the ID or whether the account is enabled.
fn directory_account(user: &serde_json::Value) -> Option<people_source::DirectoryAccount> {
    use people_source::AccountState;
    let text = |field: &str| user[field].as_str().map(str::to_owned);
    let day = |field: &str| {
        user[field]
            .as_str()?
            .parse::<chrono::DateTime<chrono::Utc>>()
            .ok()
            .map(|at| at.date_naive())
    };
    let principal = text("userPrincipalName");
    let enabled = user["accountEnabled"].as_bool()?;
    Some(people_source::DirectoryAccount {
        id: text("id")?,
        guest: user["userType"].as_str() == Some("Guest")
            || principal
                .as_deref()
                .is_some_and(|name| name.contains(EXTERNAL_USER_MARK)),
        email: text("mail").or(principal),
        display_name: text("displayName"),
        department: text("department"),
        title: text("jobTitle"),
        state: if enabled {
            AccountState::Active
        } else {
            AccountState::Suspended
        },
        source_status: if enabled { "ENABLED" } else { "DISABLED" }.to_owned(),
        start_date: day("employeeHireDate")
            .filter(|day| chrono::Datelike::year(day) >= FIRST_HIRE_YEAR),
        created_on: day("createdDateTime"),
        state_since: None,
    })
}
