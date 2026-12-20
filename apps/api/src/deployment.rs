//! Installation policy comes only from the process environment. Connector settings saved by
//! a workspace administrator must never be able to enable hosting or choose the key file.
use std::io;

use crate::{config, notifications};

const MODE: &str = "OPEN_COMPLIANCE_DEPLOYMENT_MODE";
const SIGNUP: &str = "OPEN_COMPLIANCE_WORKSPACE_SIGNUP";
const SIGNUP_MAIL_LIMIT: &str = "OPEN_COMPLIANCE_SIGNUP_CONFIRMATION_EMAILS_PER_HOUR";
const KEY_FILE: &str = "OPEN_COMPLIANCE_PLATFORM_KEY_FILE";

pub(crate) struct Settings {
    pub(crate) mode: &'static str,
    pub(crate) signup: &'static str,
    signup_set: bool,
}

impl Settings {
    // Only fixed labels reach diagnostics, even for a non-Unicode or misspelled value.
    pub(crate) fn read() -> Self {
        let mode = config::environment_os(MODE);
        let signup = config::environment_os(SIGNUP);
        Self {
            mode: match mode.as_deref().and_then(|s| s.to_str()) {
                None if mode.is_none() => "single",
                Some("single") => "single",
                Some("multi") => "multi",
                _ => "invalid",
            },
            signup: match signup.as_deref().and_then(|s| s.to_str()) {
                None if signup.is_none() => "invite",
                Some("invite") => "invite",
                Some("approval") => "approval",
                Some("open") => "open",
                _ => "invalid",
            },
            signup_set: signup.is_some(),
        }
    }

    pub(crate) fn signup_mail_limit(&self) -> io::Result<u32> {
        let default = open_compliance_core::signin_throttle::DEFAULT_SIGNUP_MAIL_PER_HOUR;
        if self.mode != "multi" || self.signup == "invite" {
            return Ok(default);
        }
        match config::environment_os(SIGNUP_MAIL_LIMIT) {
            None => Ok(default),
            Some(value) => value
                .to_str()
                .and_then(|value| value.parse::<u32>().ok())
                .filter(|n| *n > 0)
                .ok_or_else(|| config::invalid(SIGNUP_MAIL_LIMIT)),
        }
    }

    pub(crate) fn workspace_budget(&self) -> io::Result<Option<i32>> {
        const KEY: &str = "OPEN_COMPLIANCE_WORKSPACE_REQUESTS_PER_MINUTE";
        if self.mode != "multi" {
            return Ok(None);
        }
        config::environment_os(KEY)
            .map(|value| {
                value
                    .to_str()
                    .and_then(|s| s.parse().ok())
                    .filter(|n| *n > 0)
                    .ok_or_else(|| config::invalid(KEY))
            })
            .transpose()
    }

    pub(crate) fn validate(&self) -> io::Result<Option<open_compliance_core::platform::Platform>> {
        match self.mode {
            "single" if self.signup_set => {
                return Err(config::invalid_setting(SIGNUP, "requires multi mode"));
            }
            "single" => return Ok(None),
            "multi" => (),
            _ => return Err(config::invalid(MODE)),
        }
        self.workspace_budget()?;
        require_unbound_connectors()?;
        if self.signup == "invalid" {
            return Err(config::invalid(SIGNUP));
        }
        self.signup_mail_limit()?;
        let path = config::environment(KEY_FILE).ok_or_else(|| config::invalid(KEY_FILE))?;
        if !std::fs::metadata(&path).is_ok_and(|file| file.is_file() && file.len() <= 258) {
            return Err(config::invalid(KEY_FILE));
        }
        let key = config::secret_file_wiped(&|_| Some(path.clone()), KEY_FILE)?;
        if !(32..=256).contains(&key.len()) || !key.as_bytes().iter().all(u8::is_ascii_graphic) {
            return Err(config::invalid(KEY_FILE));
        }
        if self.signup != "invite"
            && notifications::config::configure_runtime_with(&config::setting, "", None)?
                .smtp
                .is_none()
        {
            return Err(config::invalid_setting(SIGNUP, "requires outgoing email"));
        }
        Ok(Some(open_compliance_core::platform::Platform::new(
            key.as_str(),
            open_compliance_core::signin_throttle::configure()?,
        )))
    }
}

// The connection registry covers the form fields and each workspace selector. These
// server-only inputs also select identities, legacy rosters, collection scope or a site.
const SERVER_ONLY: &[&str] = &[
    "OPEN_COMPLIANCE_TRUST_CENTER_WORKSPACE",
    "OPEN_COMPLIANCE_AWS_PASSWORD_MAX_AGE_DAYS",
    "OPEN_COMPLIANCE_AWS_PASSWORD_MINIMUM_LENGTH",
    "OPEN_COMPLIANCE_AWS_PASSWORD_REUSE_PREVENTION",
    "OPEN_COMPLIANCE_AWS_PROFILE",
    "OPEN_COMPLIANCE_AZURE_ACTIVITY_LOG_CATEGORIES",
    "OPEN_COMPLIANCE_AZURE_ACTIVITY_LOG_DESTINATIONS",
    "OPEN_COMPLIANCE_AZURE_ALERT_ROLES",
    "OPEN_COMPLIANCE_AZURE_ALERT_SEVERITIES",
    "OPEN_COMPLIANCE_AZURE_DEFENDER_PLANS",
    "OPEN_COMPLIANCE_AZURE_DEVOPS_DELEGATED_TOKEN_FILE",
    "OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY",
    "OPEN_COMPLIANCE_AZURE_INTERNET_SOURCES",
    "OPEN_COMPLIANCE_AZURE_MAX_SUBSCRIPTION_OWNERS",
    "OPEN_COMPLIANCE_AZURE_MIN_TLS_VERSION",
    "OPEN_COMPLIANCE_AZURE_RDP_PORTS",
    "OPEN_COMPLIANCE_AZURE_SQL_AZURE_SERVICES_EXCEPTIONS",
    "OPEN_COMPLIANCE_AZURE_SSH_PORTS",
    "OPEN_COMPLIANCE_AZURE_USE_AZURE_CLI",
    "OPEN_COMPLIANCE_ENTRA_ACCOUNTS",
    "OPEN_COMPLIANCE_GCP_ALLOWED_PUBLIC_PROTOCOL_PORTS",
    "OPEN_COMPLIANCE_GCP_CLOUD_RUN_NON_PUBLIC_INGRESS",
    "OPEN_COMPLIANCE_GCP_EXEMPT_FIREWALL_RULES",
    "OPEN_COMPLIANCE_GCP_FUNCTIONS_NON_PUBLIC_INGRESS",
    "OPEN_COMPLIANCE_GCP_MAX_KEY_AGE_DAYS",
    "OPEN_COMPLIANCE_GCP_PUBLIC_BUCKETS",
    "OPEN_COMPLIANCE_GCP_PUBLIC_CLOUD_RUN_SERVICES",
    "OPEN_COMPLIANCE_GCP_PUBLIC_FUNCTIONS",
    "OPEN_COMPLIANCE_GCP_PUBLIC_SOURCE_RANGES",
    "OPEN_COMPLIANCE_GCP_REQUIRED_AUDIT_LOG_TYPES",
    "OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT",
    "OPEN_COMPLIANCE_GCP_SQL_MIN_RETAINED_BACKUPS",
    "OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY",
    "OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY",
    "OPEN_COMPLIANCE_GITHUB_REPOSITORY",
    "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE",
    "OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_DELEGATED_ADMIN",
    "OPEN_COMPLIANCE_GOOGLE_USER_IDS",
    "OPEN_COMPLIANCE_PROWLER_AWS_ACCOUNT",
    "OPEN_COMPLIANCE_PROWLER_WORKSPACE",
    "OPEN_COMPLIANCE_TASK_SYNC_CONFIG_FILE",
    "OPEN_COMPLIANCE_TRUST_CENTER_BIND",
    "OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN",
];

fn connector_keys() -> impl Iterator<Item = &'static str> {
    open_compliance_connectors::saved_settings::CONNECTIONS
        .iter()
        .flat_map(|connection| connection.keys())
        .chain(SERVER_ONLY.iter().copied())
}

pub(crate) fn bound_connector_setting() -> Option<&'static str> {
    // Check the environment before a disabled provider can mask a setting. Compose
    // passes empty strings for unset options. Even non-Unicode values count if nonempty.
    connector_keys().find(|key| config::environment_os(key).is_some())
}

pub(crate) fn require_unbound_connectors() -> io::Result<()> {
    if let Some(key) = bound_connector_setting() {
        return Err(config::invalid_setting(key, "is unavailable in multi mode"));
    }
    Ok(())
}

// A setting without a workspace was saved for the whole installation, and nothing says which
// workspace it belongs to. Never open its sealed value or install a process-wide override in
// multi mode, including on reload after a mode change. A workspace's own settings are no reason
// to refuse.
pub(crate) async fn saved_connector_setting(
    db: impl sqlx::PgExecutor<'_>,
) -> Result<Option<&'static str>, sqlx::Error> {
    let setting: Option<String> = sqlx::query_scalar(
        "SELECT setting FROM connector_settings WHERE workspace_id IS NULL
          ORDER BY provider, setting LIMIT 1",
    )
    .fetch_optional(db)
    .await?;
    Ok(setting.map(|name| {
        connector_keys()
            .find(|key| *key == name)
            .unwrap_or("connector_settings")
    }))
}
