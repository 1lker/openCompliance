//! Slack connector: a read-only Slack app installed by an operator, whose user token is sealed
//! at rest, and the Slack tests that run on its schedule.

mod client;
pub(crate) mod routes;
pub(crate) mod rules;
pub(crate) mod schedule;
mod store;

#[cfg(test)]
pub(crate) mod tests;

use std::{fmt, io, sync::Arc};

use ring::aead::LessSafeKey;

use self::client::{Slack, UserToken};
use crate::{
    access,
    notifications::config::secret_file,
    oidc_routes::setting,
    server_secret::{self, EncryptionSecret, Purpose},
};

/// Path of the install callback under the app origin.
pub(crate) const CALLBACK: &str = "/api/connectors/slack/callback";
const WORKSPACE: &str = "OPEN_COMPLIANCE_SLACK_WORKSPACE";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_SLACK_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE";
const TEAM_ID: &str = "OPEN_COMPLIANCE_SLACK_TEAM_ID";
const TOKEN_FILE: &str = "OPEN_COMPLIANCE_SLACK_TOKEN_FILE";
/// The first character of a Slack Enterprise organization ID.
const ORGANIZATION_ID_PREFIX: char = 'E';
/// Every Slack setting, as Setup check names them.
pub(crate) const SETTINGS: [&str; 5] = [
    WORKSPACE,
    CLIENT_ID,
    CLIENT_SECRET_FILE,
    TEAM_ID,
    TOKEN_FILE,
];

/// The key that seals Slack user tokens. Its bytes never leave this value.
pub(crate) struct TokenSeal(LessSafeKey);

impl fmt::Debug for TokenSeal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TokenSeal(..)")
    }
}

fn aad(workspace: &str, team: &str) -> Vec<u8> {
    let mut aad = workspace.as_bytes().to_vec();
    aad.push(0);
    aad.extend_from_slice(team.as_bytes());
    aad
}

impl TokenSeal {
    pub(crate) fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::SlackUserToken))
    }

    fn seal(&self, workspace: &str, team: &str, token: &UserToken) -> Option<Vec<u8>> {
        server_secret::seal(&self.0, &aad(workspace, team), token.sealable()).ok()
    }

    fn open(&self, workspace: &str, team: &str, sealed: &[u8]) -> Option<UserToken> {
        server_secret::open(
            &self.0,
            &aad(workspace, team),
            sealed,
            UserToken::from_opened,
        )
    }
}

/// The Slack app's client secret. Its value never prints.
pub(crate) struct ClientSecret(String);

impl fmt::Debug for ClientSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClientSecret(..)")
    }
}

impl ClientSecret {
    pub(crate) fn new(value: String) -> Self {
        Self(value)
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

/// How the connector gets its token. Neither the client secret nor the token prints.
#[derive(Debug)]
pub(crate) enum Install {
    /// OAuth v2 from the app origin, with the app's client ID and secret.
    OAuth {
        client_id: String,
        client_secret: ClientSecret,
        redirect_uri: String,
    },
    /// A user token from "Install to workspace" on the app's settings page, read from a file,
    /// for installs without a public HTTPS origin (Slack refuses plain HTTP redirect URLs).
    TokenFile(UserToken),
}

/// The Slack connection settings of this installation.
pub(crate) struct Config {
    workspace: String,
    team_id: String,
    install: Install,
    seal: TokenSeal,
    slack: Slack,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("team_id", &self.team_id)
            .finish_non_exhaustive()
    }
}

/// A Slack team or organization ID: upper-case letters and digits.
fn valid_team(value: &str) -> bool {
    (1..=32).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

impl Config {
    pub(crate) fn workspace(&self) -> &str {
        &self.workspace
    }

    pub(crate) fn team_id(&self) -> &str {
        &self.team_id
    }

    pub(crate) fn install(&self) -> &Install {
        &self.install
    }

    /// Whether the accepted team ID is the Enterprise organization's, the only configuration
    /// under which an org-level install can be accepted. Once connected, `auth.test` names the
    /// organization (`enterprise_id`); before that, the ID's form does: Slack organization IDs
    /// start with `E`, workspace IDs with `T`.
    pub(crate) fn accepts_organization(&self, connection: Option<&store::Stored>) -> bool {
        match connection {
            Some(stored) => stored.enterprise_id.as_deref() == Some(self.team_id.as_str()),
            None => self.team_id.starts_with(ORGANIZATION_ID_PREFIX),
        }
    }

    /// Reads the settings at startup. `None` when no Slack setting is present. A connector that
    /// holds provider credentials refuses to start without shared OIDC sign-in, in public demo
    /// mode, or without the server encryption secret that seals its token.
    pub(crate) fn load(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
    ) -> io::Result<Option<Arc<Self>>> {
        Self::load_with(policy, shared_oidc, &setting, server_secret::configure)
    }

    fn load_with(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
        lookup: crate::notifications::config::Lookup<'_>,
        secret: impl FnOnce() -> io::Result<Option<EncryptionSecret>>,
    ) -> io::Result<Option<Arc<Self>>> {
        if SETTINGS.iter().all(|key| lookup(key).is_none()) {
            return Ok(None);
        }
        let invalid = |reason: &str| {
            io::Error::other(format!("Invalid Slack connector configuration: {reason}"))
        };
        let (Some(workspace), Some(team_id)) = (lookup(WORKSPACE), lookup(TEAM_ID)) else {
            return Err(invalid(
                "set OPEN_COMPLIANCE_SLACK_WORKSPACE and OPEN_COMPLIANCE_SLACK_TEAM_ID",
            ));
        };
        if !shared_oidc {
            return Err(invalid("shared OIDC sign-in is required"));
        }
        if policy.public_demo {
            return Err(invalid("the public demo cannot hold Slack credentials"));
        }
        if !crate::valid_id(&workspace) || workspace == access::DEMO_WORKSPACE {
            return Err(invalid(
                "OPEN_COMPLIANCE_SLACK_WORKSPACE is not a private workspace",
            ));
        }
        if !valid_team(&team_id) {
            return Err(invalid(
                "OPEN_COMPLIANCE_SLACK_TEAM_ID is not a Slack team ID",
            ));
        }
        let install = match (
            lookup(CLIENT_ID),
            lookup(CLIENT_SECRET_FILE),
            lookup(TOKEN_FILE),
        ) {
            (_, _, Some(_)) => Install::TokenFile(
                UserToken::parse(&secret_file(lookup, TOKEN_FILE)?).ok_or_else(|| {
                    invalid("OPEN_COMPLIANCE_SLACK_TOKEN_FILE does not hold a Slack user token")
                })?,
            ),
            (Some(client_id), Some(_), None) if !client_id.trim().is_empty() => {
                let redirect_uri = format!("{}{CALLBACK}", policy.origin());
                if !redirect_uri.starts_with("https://") {
                    return Err(invalid(
                        "Slack needs an HTTPS redirect URL; set OPEN_COMPLIANCE_SLACK_TOKEN_FILE instead",
                    ));
                }
                Install::OAuth {
                    client_id: client_id.trim().to_owned(),
                    client_secret: ClientSecret::new(secret_file(lookup, CLIENT_SECRET_FILE)?),
                    redirect_uri,
                }
            }
            _ => {
                return Err(invalid(
                    "set OPEN_COMPLIANCE_SLACK_CLIENT_ID and OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE, or OPEN_COMPLIANCE_SLACK_TOKEN_FILE",
                ));
            }
        };
        let Some(secret) = secret()? else {
            return Err(invalid(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE is required to seal the Slack token",
            ));
        };
        Ok(Some(Arc::new(Self {
            workspace,
            team_id,
            install,
            seal: TokenSeal::new(&secret),
            slack: Slack::production().map_err(|_| invalid("no HTTPS client"))?,
        })))
    }

    #[cfg(test)]
    pub(crate) fn fixture(workspace: String, install: Install, slack: Slack) -> Arc<Self> {
        Self::fixture_for_team(workspace, "T0NORTHWIND", install, slack)
    }

    #[cfg(test)]
    pub(crate) fn fixture_for_team(
        workspace: String,
        team_id: &str,
        install: Install,
        slack: Slack,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace,
            team_id: team_id.to_owned(),
            install,
            seal: TokenSeal::new(&EncryptionSecret::from_bytes(&[7; 32])),
            slack,
        })
    }
}
