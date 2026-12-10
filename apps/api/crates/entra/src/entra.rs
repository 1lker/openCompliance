//! Microsoft Entra ID connector: an app registration reads, through Microsoft Graph, who holds a
//! privileged directory role in one tenant and whether each selected account can do multi-factor
//! authentication and is required to. One run records one check for the tenant through the
//! connector contract, with the outcome per account in its observations and on the run.

pub mod auth;
pub mod collect;
pub mod constants;
pub mod essential_eight;
pub mod m365;
pub mod risk_detections;
pub mod roster;
pub mod routes;
pub mod rules;
pub mod run;
pub mod schedule;
pub mod source;

use std::{io, path::PathBuf, sync::Arc};

use crate::{access, config::setting};

/// Prefix of every Entra connector setting.
const SETTING_PREFIX: &str = "OPEN_COMPLIANCE_ENTRA_";

/// Retired environment setting formerly used to list administrator object IDs.
pub const LEGACY_ACCOUNTS_SETTING: &str = "OPEN_COMPLIANCE_ENTRA_ACCOUNTS";

/// Where the server gets a Microsoft Graph token: an app registration in the tenant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credentials {
    /// A client secret read from a server-side file.
    ClientSecret { client_id: String, file: PathBuf },
    /// A certificate and its private key in a PEM file on the server.
    ClientCertificate { client_id: String, file: PathBuf },
}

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

/// A GUID as Microsoft prints tenant, client and object IDs.
pub fn valid_guid(value: &str) -> bool {
    let groups: Vec<&str> = value.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(group, length)| group.len() == length)
        && groups
            .iter()
            .all(|group| group.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl Config {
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
    /// demo, so the server does not start with a connector it must not run. The secret or
    /// certificate itself is read only when a run starts.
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
