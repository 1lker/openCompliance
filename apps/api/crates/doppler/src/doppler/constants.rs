//! Doppler API facts the connector relies on, in one place.

/// The only origin the connector calls. Doppler has no regional or self-hosted API.
pub const API_ORIGIN: &str = "https://api.doppler.com";

/// The workplace, with `settings=true` for its SAML and SCIM flags (Audit API).
pub const WORKPLACE_PATH: &str = "/v3/workplace";

/// The workplace members, with `settings=true` for each member's MFA and SSO state (Audit API).
pub const USERS_PATH: &str = "/v3/workplace/users";

/// The token's own record, naming the workplace it belongs to.
pub const ME_PATH: &str = "/v3/me";

/// The workplace service accounts (needs the `service_accounts` workplace permission).
pub const SERVICE_ACCOUNTS_PATH: &str = "/v3/workplace/service_accounts";

/// The prefix of a Doppler Audit token, which is read-only and bound to one workplace.
pub const AUDIT_TOKEN_PREFIX: &str = "dp.audit.";

/// The prefix of a Doppler service account token.
pub const SERVICE_ACCOUNT_TOKEN_PREFIX: &str = "dp.sa.";

/// Doppler pages service account listings with `per_page`; 100 keeps the request count low
/// without relying on an undocumented larger maximum.
pub const PER_PAGE: usize = 100;

/// The most pages one listing reads before the run calls it a pagination gap.
pub const MAX_PAGES: usize = 200;

/// The longest member, service account or token name the connector keeps.
pub const NAME_MAX: usize = 200;

/// The prefixes of Doppler's token formats. A name or address carrying one of them looks like a
/// leaked token, so the run refuses it rather than store it in a receipt. A bare `dp.` is not
/// enough: addresses such as `anna.dp@gdp.org` are ordinary.
pub const TOKEN_PREFIXES: [&str; 6] = [
    AUDIT_TOKEN_PREFIX,
    SERVICE_ACCOUNT_TOKEN_PREFIX,
    "dp.st.",
    "dp.ct.",
    "dp.pt.",
    "dp.scim.",
];

/// The longest Doppler workplace ID, slug or role identifier the connector accepts.
pub const ID_MAX: usize = 128;
