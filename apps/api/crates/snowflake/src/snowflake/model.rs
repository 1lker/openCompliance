//! Domain types, role/privilege identifiers, and SQL API query normalization for Snowflake.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;
use utoipa::ToSchema;

/// Read-only Snowflake database role granting access to `ACCOUNT_USAGE.USERS`,
/// `GRANTS_TO_USERS`, and `LOGIN_HISTORY`.
pub const ROLE_SECURITY_VIEWER: &str = "SNOWFLAKE.SECURITY_VIEWER";

/// Read-only Snowflake database role granting access to governance and policy views.
pub const ROLE_GOVERNANCE_VIEWER: &str = "SNOWFLAKE.GOVERNANCE_VIEWER";

/// Read-only Snowflake database role granting access to account object metadata views.
pub const ROLE_OBJECT_VIEWER: &str = "SNOWFLAKE.OBJECT_VIEWER";

/// Warehouse privilege required to execute `ACCOUNT_USAGE` SQL statements.
pub const PRIVILEGE_WAREHOUSE_USAGE: &str = "USAGE on warehouse";

/// Default custom read-only Snowflake role name when omitted by configuration.
pub const DEFAULT_ROLE: &str = "OPEN_COMPLIANCE_READER";

/// Ordered list of narrowest read-only database roles and privileges documented by the connector.
pub const PERMISSIONS: [&str; 4] = [
    ROLE_SECURITY_VIEWER,
    ROLE_GOVERNANCE_VIEWER,
    ROLE_OBJECT_VIEWER,
    PRIVILEGE_WAREHOUSE_USAGE,
];

/// Snowflake system roles considered administrative for reporting admin role holders.
pub const ADMIN_ROLES: [&str; 5] = [
    "ACCOUNTADMIN",
    "SECURITYADMIN",
    "USERADMIN",
    "SYSADMIN",
    "ORGADMIN",
];

/// Snowflake `ACCOUNT_USAGE` views read by the connector.
pub const VIEW_USERS: &str = "SNOWFLAKE.ACCOUNT_USAGE.USERS";
pub const VIEW_GRANTS_TO_USERS: &str = "SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_USERS";
pub const VIEW_LOGIN_HISTORY: &str = "SNOWFLAKE.ACCOUNT_USAGE.LOGIN_HISTORY";

/// Normalizes an upper-case Snowflake identifier (account, user, role, or warehouse).
pub fn normalize_identifier(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed
            .chars()
            .any(|ch| ch.is_ascii_control() || ch == '"' || ch == ';')
    {
        return None;
    }
    if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        return None;
    }
    Some(trimmed.to_ascii_uppercase())
}

/// Extracts the uppercase account locator segment expected in Snowflake `KEYPAIR_JWT` `iss`/`sub`
/// claims (for example `XY12345` from `xy12345.us-east-1`, or `MY-ORG-MY-ACCT` from
/// `my_org-my_acct`), replacing underscores with hyphens to match [`canonical_base_url`].
pub fn account_locator(normalized_account: &str) -> String {
    normalized_account
        .split('.')
        .next()
        .unwrap_or(normalized_account)
        .replace('_', "-")
        .to_ascii_uppercase()
}

/// Derives the canonical HTTPS Snowflake SQL API base URL (`https://<account>.snowflakecomputing.com`)
/// from a validated account identifier, rejecting empty or leading/trailing-hyphen DNS labels.
pub fn canonical_base_url(normalized_account: &str) -> Option<Url> {
    let host_label = normalized_account.to_ascii_lowercase().replace('_', "-");
    if host_label.is_empty()
        || host_label.len() > 230
        || host_label.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return None;
    }
    let raw = format!("https://{host_label}.snowflakecomputing.com");
    let parsed = Url::parse(&raw).ok()?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        return None;
    }
    Some(parsed)
}

/// Validates an operator-supplied Snowflake API base URL (`https://` outside local loopback tests).
pub fn validate_base_url(raw: &str, allow_loopback_http: bool) -> Option<Url> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed).ok()?;
    let host = parsed.host_str()?;
    let is_loopback = host.eq_ignore_ascii_case("127.0.0.1")
        || host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host == "[::1]";
    let allowed_scheme = parsed.scheme() == "https"
        || (allow_loopback_http && is_loopback && parsed.scheme() == "http");
    if !allowed_scheme || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    Some(parsed)
}

/// Whether `role` is one of Snowflake's built-in administrative roles.
pub fn is_admin_role(role: &str) -> bool {
    let normalized = role.trim().to_ascii_uppercase();
    ADMIN_ROLES.contains(&normalized.as_str())
}

/// Value of `SNOWFLAKE.ACCOUNT_USAGE.USERS.TYPE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SnowflakeUserType)]
pub enum SnowflakeUserType {
    Person,
    Service,
    LegacyService,
    Unset,
    Other(String),
}

impl SnowflakeUserType {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim).filter(|value| !value.is_empty()) {
            None => Self::Unset,
            Some(value) if value.eq_ignore_ascii_case("PERSON") => Self::Person,
            Some(value) if value.eq_ignore_ascii_case("SERVICE") => Self::Service,
            Some(value) if value.eq_ignore_ascii_case("LEGACY_SERVICE") => Self::LegacyService,
            Some(value) => Self::Other(value.to_ascii_uppercase()),
        }
    }

    /// Service accounts (`TYPE = 'SERVICE'`) authenticate non-interactively via key pair / OAuth
    /// and do not enroll interactive MFA.
    pub fn is_service(&self) -> bool {
        matches!(self, Self::Service)
    }

    /// People have `TYPE = 'PERSON'` or no type
    /// (https://docs.snowflake.com/en/sql-reference/sql/create-user).
    pub fn is_person(&self) -> bool {
        matches!(self, Self::Person | Self::Unset)
    }

    pub fn label(&self) -> &str {
        match self {
            Self::Person => "PERSON",
            Self::Service => "SERVICE",
            Self::LegacyService => "LEGACY_SERVICE",
            Self::Unset => "UNSET",
            Self::Other(other) => other.as_str(),
        }
    }
}

/// One row from `SNOWFLAKE.ACCOUNT_USAGE.USERS`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnowflakeUser {
    pub user_id: String,
    pub name: String,
    pub login_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub user_type: SnowflakeUserType,
    pub disabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_on: Option<DateTime<Utc>>,
    pub has_mfa: bool,
    pub ext_authn_duo: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass_mfa_until: Option<DateTime<Utc>>,
    pub has_password: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_login: Option<DateTime<Utc>>,
}

impl SnowflakeUser {
    /// Active means neither disabled nor soft-deleted in `ACCOUNT_USAGE.USERS`.
    pub fn is_active(&self) -> bool {
        !self.disabled && self.deleted_on.is_none()
    }

    /// The address a person is matched by: `EMAIL`, or the login name when it is an address.
    pub fn matchable_email(&self) -> Option<&str> {
        [self.email.as_deref(), Some(self.login_name.as_str())]
            .into_iter()
            .flatten()
            .map(str::trim)
            .find(|address| address.contains('@'))
    }

    /// Inactive descriptor for `connector_contract::leavers::Account`.
    pub fn inactive_reason(&self) -> Option<&'static str> {
        if self.deleted_on.is_some() {
            Some("deleted")
        } else if self.disabled {
            Some("disabled")
        } else {
            None
        }
    }

    /// True if MFA is enrolled and not currently bypassed at `observed_at`.
    pub fn mfa_active_at(&self, observed_at: DateTime<Utc>) -> bool {
        let bypassed = self
            .bypass_mfa_until
            .is_some_and(|until| until > observed_at);
        (self.has_mfa || self.ext_authn_duo) && !bypassed
    }
}

/// One active user role grant from `SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_USERS`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleGrant {
    pub role: String,
    pub grantee_name: String,
    pub granted_to: String,
}

/// One successful authentication factor summary from `SNOWFLAKE.ACCOUNT_USAGE.LOGIN_HISTORY`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoginEvent {
    pub user_name: String,
    pub event_timestamp: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_authentication_factor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_authentication_factor: Option<String>,
}

/// Membership status of the three required read-only Snowflake database roles reported by
/// `IS_DATABASE_ROLE_IN_SESSION(...)`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleCheckState {
    #[serde(default)]
    pub security_viewer: Option<bool>,
    #[serde(default)]
    pub governance_viewer: Option<bool>,
    #[serde(default)]
    pub object_viewer: Option<bool>,
}

impl RoleCheckState {
    pub fn missing_roles(&self) -> Vec<String> {
        let mut missing = Vec::new();
        if self.security_viewer == Some(false) {
            missing.push(ROLE_SECURITY_VIEWER.to_owned());
        }
        if self.governance_viewer == Some(false) {
            missing.push(ROLE_GOVERNANCE_VIEWER.to_owned());
        }
        if self.object_viewer == Some(false) {
            missing.push(ROLE_OBJECT_VIEWER.to_owned());
        }
        missing
    }

    pub fn has_all_required(&self) -> bool {
        self.security_viewer == Some(true)
            && self.governance_viewer == Some(true)
            && self.object_viewer == Some(true)
    }

    pub fn missing_any_required(&self) -> bool {
        self.security_viewer == Some(false)
            || self.governance_viewer == Some(false)
            || self.object_viewer == Some(false)
    }
}

/// Why one Snowflake SQL API statement or credential load failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SnowflakeSourceError)]
pub enum SourceError {
    /// Key-pair authentication or private key loading failed (`401` / JWT rejected / unreadable key).
    Authentication,
    /// Missing required `SNOWFLAKE.*_VIEWER` database role, role privilege, or warehouse `USAGE`.
    MissingPermission,
    /// Target Snowflake edition/plan does not include a queried `ACCOUNT_USAGE` view.
    OutOfLicence,
    /// HTTP `429` rate limit persisted past retry budget.
    RateLimit,
    /// SQL API result partitions exceeded `MAX_PAGES`.
    PageLimit,
    /// SQL API response exceeded `MAX_RESPONSE_BODY_BYTES`.
    ResponseTooLarge,
    /// SQL statement error, unreadable view, timeout, or transient upstream failure.
    SourceUnavailable,
}

impl SourceError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::MissingPermission => "missing_permission",
            Self::OutOfLicence => "out_of_licence",
            Self::RateLimit => "rate_limit",
            Self::PageLimit => "page_limit",
            Self::ResponseTooLarge => "response_too_large",
            Self::SourceUnavailable => "source_unavailable",
        }
    }
}

/// Everything collected from Snowflake during one collection run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CollectionOutput {
    pub role_check: RoleCheckState,
    pub users: Vec<SnowflakeUser>,
    pub grants: Vec<RoleGrant>,
    pub login_history: Vec<LoginEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_check_error: Option<SourceError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users_error: Option<SourceError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants_error: Option<SourceError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_history_error: Option<SourceError>,
    #[serde(default)]
    pub missing_roles: Vec<String>,
    #[serde(default)]
    pub unreadable_views: Vec<String>,
    #[serde(default)]
    pub plan_limited_views: Vec<String>,
    #[serde(default)]
    pub statements_executed: BTreeSet<String>,
}
