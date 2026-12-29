//! API tokens: how a script or an internal tool calls the token routes. A workspace administrator
//! creates a token with a name, its scopes and an expiry, and its value is shown once. A token
//! route states the scope it requires where it is registered (`route_guard::Requirement::Token`);
//! `admit` applies it before the handler runs, and `guard` applies it again inside the handler's
//! transaction. A token is never a session and a session is never a token: the token routes read
//! only the `Authorization` header, and the session routes read only the session cookie.
//!
//! A token's value is `oct_<public part>_<secret part>`: 16 hex digits that find the token and may
//! be shown, then 64 hex digits, 256 random bits, that prove it. The server keeps the secret part's
//! HMAC-SHA256 under a fixed key of this one use and checks a presented secret with
//! `ring::hmac::verify`, which compares in constant time. A slow password hash protects guessable
//! secrets; against 256 random bits it adds nothing and would cost every request.

use std::{
    fmt::Write as _,
    io,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use chrono::{DateTime, Days, NaiveDate, Utc};
use ring::hmac;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    AppError, AppState, ErrorCode,
    access::Member,
    config::{Lookup, invalid_setting, setting},
    route_guard,
};

/// What every token value starts with, so a secret scanner can recognise one.
pub const VALUE_PREFIX: &str = "oct_";
/// Random bytes of the public part and of the secret part.
const PUBLIC_BYTES: usize = 8;
const SECRET_BYTES: usize = 32;
/// The key of the secret's HMAC. It is not a secret: it keeps a token digest from ever equalling a
/// digest the server keeps for another use, such as a session's.
const DIGEST_KEY: &[u8] = b"open-compliance/api-token-secret/v1";

/// What a token may do. Each token route requires one; a token holds one or more.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = ApiTokenScope)]
pub enum Scope {
    /// Read the workspace's check status: how many checks have each result, and when the latest
    /// was checked. No evidence, observation or record.
    ReadStatus,
    /// Report results for the custom rules the token names, and for no other rule. No read of
    /// status, evidence or any record.
    PushResults,
    /// Send the lists of own records the token names, and no other list. No read of a list, status,
    /// evidence or any record.
    PushRecords,
    /// Upload evidence files to the controls and evidence requests the token names, and to no
    /// other. No read of status, evidence or any record.
    UploadEvidence,
    /// Record non-code changes in the workspace's change register. No read of status, evidence
    /// or other records.
    RecordChanges,
    /// List and read records visible to the creator.
    ReadRecords,
    /// Read the test limits and approved exceptions that `oc check plan` applies to infrastructure
    /// code. No result, evidence or any other record.
    ReadCodeCheckSettings,
    /// Send what `oc check plan` said about a pull request. It reads nothing and is no evidence.
    PushCodeCheckResults,
    /// Submit a manual evidence reference on an accessible control.
    CreateEvidence,
    /// Trigger a configured connector without reading its settings.
    RunConnectorCheck,
    /// Download a signed handoff for an accessible engagement.
    ExportAuditHandoff,
    /// Read the workspace through the MCP server (`/api/v1/mcp`) as the member who created the
    /// token, with that member's role: an AI assistant sees what the member sees in the browser.
    /// Any member creates one for themselves; it holds no other scope but `AiAssistantWrite`.
    AiAssistant,
    /// Also call the MCP server's tools that change the workspace, as the member and through the
    /// routes that check the member's role. Held only beside `AiAssistant`, by a token whose member
    /// allowed changes. A token row shows it as `allowsChanges`, never among its scopes, so it
    /// cannot be named or granted as a scope.
    #[serde(skip)]
    AiAssistantWrite,
    Scim,
    /// Replace only this service account’s credential.
    RotateToken,
    ManageFrameworks,
    WriteControls,
    WriteRisks,
    WritePolicies,
    WriteVendors,
    WriteTasks,
    EmbedSignIn,
    ManageWebhooks,
}

/// Every scope, least first.
pub const SCOPES: [Scope; 23] = [
    Scope::ReadStatus,
    Scope::PushResults,
    Scope::PushRecords,
    Scope::UploadEvidence,
    Scope::RecordChanges,
    Scope::ReadRecords,
    Scope::ReadCodeCheckSettings,
    Scope::PushCodeCheckResults,
    Scope::CreateEvidence,
    Scope::RunConnectorCheck,
    Scope::ExportAuditHandoff,
    Scope::AiAssistant,
    Scope::AiAssistantWrite,
    Scope::Scim,
    Scope::RotateToken,
    Scope::ManageFrameworks,
    Scope::WriteControls,
    Scope::WriteRisks,
    Scope::WritePolicies,
    Scope::WriteVendors,
    Scope::WriteTasks,
    Scope::EmbedSignIn,
    Scope::ManageWebhooks,
];

impl Scope {
    /// Whether `member` may make a token with this scope. A provisioning token manages members, so
    /// making one asks for more than [`Self::grantable_by`], which every use of a token checks.
    pub fn creatable_by(self, member: &Member) -> bool {
        self.grantable_by(member)
            && (self != Self::Scim || route_guard::MANAGE_SIGN_IN.admits(member))
    }

    /// Additional grants required of an administrator. Each delegated route also
    /// checks its own capability and object visibility in the handler transaction.
    pub fn grantable_by(self, member: &Member) -> bool {
        match self {
            Self::CreateEvidence => route_guard::OWN_CONTROLS.admits(member),
            Self::WriteControls => {
                route_guard::MANAGE_PROGRAM.admits(member)
                    && route_guard::OWN_CONTROLS.admits(member)
            }
            Self::WriteTasks => {
                route_guard::MANAGE_PROGRAM.admits(member)
                    && route_guard::ASSIGNED_WORK.admits(member)
            }
            Self::ManageFrameworks
            | Self::WriteRisks
            | Self::WritePolicies
            | Self::WriteVendors
            | Self::RecordChanges
            | Self::PushRecords
            | Self::ReadCodeCheckSettings
            | Self::PushCodeCheckResults
            | Self::ExportAuditHandoff => route_guard::MANAGE_PROGRAM.admits(member),
            Self::ReadRecords
            | Self::RunConnectorCheck
            | Self::Scim
            | Self::EmbedSignIn
            | Self::RotateToken
            | Self::ManageWebhooks => route_guard::ADMINISTER.admits(member),
            Self::ReadStatus | Self::PushResults | Self::UploadEvidence => true,
            Self::AiAssistant | Self::AiAssistantWrite => false,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ManageFrameworks => "manage_frameworks",
            Self::WriteControls => "write_controls",
            Self::WriteRisks => "write_risks",
            Self::WritePolicies => "write_policies",
            Self::WriteVendors => "write_vendors",
            Self::WriteTasks => "write_tasks",
            Self::EmbedSignIn => "embed_sign_in",
            Self::ManageWebhooks => "manage_webhooks",
            Self::Scim => "scim",
            Self::RotateToken => "rotate_token",
            Self::ReadStatus => "read_status",
            Self::PushResults => "push_results",
            Self::PushRecords => "push_records",
            Self::UploadEvidence => "upload_evidence",
            Self::RecordChanges => "record_changes",
            Self::ReadRecords => "read_records",
            Self::ReadCodeCheckSettings => "read_code_check_settings",
            Self::PushCodeCheckResults => "push_code_check_results",
            Self::CreateEvidence => "create_evidence",
            Self::RunConnectorCheck => "run_connector_check",
            Self::ExportAuditHandoff => "export_audit_handoff",
            Self::AiAssistant => "ai_assistant",
            Self::AiAssistantWrite => "ai_assistant_write",
        }
    }

    /// The scope a stored name names.
    pub fn parse(value: &str) -> Option<Self> {
        SCOPES.into_iter().find(|scope| scope.as_str() == value)
    }
}

/// Whether `scopes` are an AI assistant token's, and if so whether its member allowed it to
/// change the workspace (`Some(true)`) or only to read (`Some(false)`). `None` for any other token.
pub fn ai_assistant_allows_changes(scopes: &[Scope]) -> Option<bool> {
    match scopes {
        [Scope::AiAssistant] => Some(false),
        [Scope::AiAssistant, Scope::AiAssistantWrite]
        | [Scope::AiAssistantWrite, Scope::AiAssistant] => Some(true),
        _ => None,
    }
}

/// A control a token with the upload scope may upload evidence files to.
#[derive(Debug, Deserialize, Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
#[schema(as = ApiTokenControl)]
pub struct TokenControl {
    pub id: String,
    /// The control's title in its current revision.
    pub title: String,
}

/// An evidence request a token with the upload scope may upload evidence files to.
#[derive(Debug, Deserialize, Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
#[schema(as = ApiTokenEvidenceRequest)]
pub struct TokenEvidenceRequest {
    pub id: String,
    pub control_id: String,
    /// The control's title in its current revision.
    pub control_title: String,
    /// What the request asks for.
    pub prompt: String,
}

/// The setting naming the expiry the create form offers, in days from today.
pub const DEFAULT_DAYS_SETTING: &str = "OPEN_COMPLIANCE_API_TOKEN_DEFAULT_DAYS";
/// The setting naming the latest expiry a token may have, in days from today.
pub const MAX_DAYS_SETTING: &str = "OPEN_COMPLIANCE_API_TOKEN_MAX_DAYS";
/// The setting naming how many requests one token may make in a minute.
pub const REQUESTS_PER_MINUTE_SETTING: &str = "OPEN_COMPLIANCE_API_TOKEN_REQUESTS_PER_MINUTE";
/// Interim values while the settings are unset. The product owner has not decided them yet;
/// docs/api.md names them.
const INTERIM_DEFAULT_DAYS: i32 = 30;
const INTERIM_MAX_DAYS: i32 = 366;
const INTERIM_REQUESTS_PER_MINUTE: i32 = 60;

/// The deployment's token settings: the expiry the create form offers, the latest expiry allowed,
/// and the requests one token may make in a minute. The router carries them as an extension; a
/// router built without them uses the interim values.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Settings {
    pub default_days: i32,
    pub max_days: i32,
    pub requests_per_minute: i32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            default_days: INTERIM_DEFAULT_DAYS,
            max_days: INTERIM_MAX_DAYS,
            requests_per_minute: INTERIM_REQUESTS_PER_MINUTE,
        }
    }
}

/// The token settings from the environment. An invalid value stops the server at startup.
pub fn configure() -> io::Result<Settings> {
    rotation_key()?;
    configure_from(&setting)
}

pub fn configure_from(lookup: Lookup<'_>) -> io::Result<Settings> {
    let read = |key: &str, interim: i32| -> io::Result<i32> {
        lookup(key).map_or(Ok(interim), |value| {
            value
                .parse::<i32>()
                .ok()
                .filter(|number| *number > 0)
                .ok_or_else(|| invalid_setting(key, "must be a whole number greater than zero"))
        })
    };
    let settings = Settings {
        default_days: read(DEFAULT_DAYS_SETTING, INTERIM_DEFAULT_DAYS)?,
        max_days: read(MAX_DAYS_SETTING, INTERIM_MAX_DAYS)?,
        requests_per_minute: read(REQUESTS_PER_MINUTE_SETTING, INTERIM_REQUESTS_PER_MINUTE)?,
    };
    if settings.default_days > settings.max_days {
        return Err(invalid_setting(
            DEFAULT_DAYS_SETTING,
            &format!("must not be more than {MAX_DAYS_SETTING}"),
        ));
    }
    if latest_expiry(today(), settings.max_days).is_none() {
        return Err(invalid_setting(
            MAX_DAYS_SETTING,
            &format!("must keep the latest expiry on or before {LAST_EXPIRY}"),
        ));
    }
    Ok(settings)
}

/// The last date an expiry can name: the API writes dates with a four-digit year (RFC 3339).
pub const LAST_EXPIRY: NaiveDate = NaiveDate::from_ymd_opt(9999, 12, 31).expect("a valid date");

/// Today's date, UTC, by the server's clock.
fn today() -> NaiveDate {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    i64::try_from(seconds)
        .ok()
        .and_then(|seconds| DateTime::<Utc>::from_timestamp(seconds, 0))
        .map_or(NaiveDate::MAX, |now| now.date_naive())
}

/// The latest expiry `max_days` allows from `today`, or `None` when no date can carry it.
fn latest_expiry(today: NaiveDate, max_days: i32) -> Option<NaiveDate> {
    today
        .checked_add_days(Days::new(u64::try_from(max_days).ok()?))
        .filter(|latest| *latest <= LAST_EXPIRY)
}

/// A new token: its value, shown once, and what the server keeps of it.
pub struct Minted {
    pub public_id: String,
    pub value: String,
    pub secret_digest: Vec<u8>,
}

/// Draws a new token value from the system's random source.
pub fn mint() -> Result<Minted, AppError> {
    let draw = || -> Result<(String, String), getrandom::Error> {
        Ok((random_hex::<PUBLIC_BYTES>()?, random_hex::<SECRET_BYTES>()?))
    };
    let (public_id, secret) = draw().map_err(|_| {
        tracing::error!("Could not draw an API token value");
        AppError::internal(ErrorCode::TokenUnavailable)
    })?;
    Ok(Minted {
        value: format!("{VALUE_PREFIX}{public_id}_{secret}"),
        secret_digest: secret_digest(&secret),
        public_id,
    })
}

/// A new credential of another kind than a token value (a sign-in's code or refresh token): a
/// public part that finds it, a secret part that proves it, and the digest the server keeps of
/// the secret, made as a token's is.
pub struct Drawn {
    pub public_id: String,
    pub secret: String,
    pub secret_digest: Vec<u8>,
}

/// Draws a credential's parts from the system's random source.
pub fn draw() -> Result<Drawn, AppError> {
    let (public_id, secret) = (|| -> Result<(String, String), getrandom::Error> {
        Ok((random_hex::<PUBLIC_BYTES>()?, random_hex::<SECRET_BYTES>()?))
    })()
    .map_err(|_| {
        tracing::error!("Could not draw a credential");
        AppError::internal(ErrorCode::TokenUnavailable)
    })?;
    Ok(Drawn {
        secret_digest: secret_digest(&secret),
        public_id,
        secret,
    })
}

/// The digest the server keeps of a drawn secret.
pub fn digest(secret: &str) -> Vec<u8> {
    secret_digest(secret)
}

/// Whether `secret` is the one `digest` was made from, compared in constant time.
pub fn proves(secret: &str, digest: &[u8]) -> bool {
    hmac::verify(&digest_key(), secret.as_bytes(), digest).is_ok()
}

/// Whether `value` is `length` lower-case hex digits, as a drawn part is.
pub fn is_drawn_part(value: &str, length: usize) -> bool {
    lower_hex(value, length)
}

/// Hex digits of a drawn public part and of a drawn secret part.
pub const PUBLIC_DIGITS: usize = PUBLIC_BYTES * 2;
pub const SECRET_DIGITS: usize = SECRET_BYTES * 2;

/// The part of a token's value that may be shown: its prefix and public part.
pub fn hint(public_id: &str) -> String {
    format!("{VALUE_PREFIX}{public_id}")
}

fn random_hex<const N: usize>() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)?;
    let mut hex = String::with_capacity(N * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").expect("Formatting into a string cannot fail");
    }
    Ok(hex)
}

fn digest_key() -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, DIGEST_KEY)
}

fn secret_digest(secret: &str) -> Vec<u8> {
    hmac::sign(&digest_key(), secret.as_bytes())
        .as_ref()
        .to_vec()
}

/// A token as a request presents it, split into its two parts.
struct Presented<'a> {
    public_id: &'a str,
    secret: &'a str,
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The token the request presents in its one `Authorization: Bearer` header.
fn presented(headers: &HeaderMap) -> Result<Presented<'_>, AppError> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(token_required());
    };
    let credentials = value
        .to_str()
        .ok()
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, credentials)| credentials.trim());
    credentials
        .and_then(|value| value.strip_prefix(VALUE_PREFIX))
        .and_then(|value| value.split_once('_'))
        .filter(|(public_id, secret)| {
            lower_hex(public_id, PUBLIC_BYTES * 2) && lower_hex(secret, SECRET_BYTES * 2)
        })
        .map(|(public_id, secret)| Presented { public_id, secret })
        .ok_or_else(invalid_token)
}

/// The token a request presented and the server holds.
#[derive(Clone, Debug)]
pub struct ApiToken {
    pub workspace_id: String,
    pub id: i64,
    pub name: String,
    pub service_account_id: Option<i64>,
    /// The acting principal, distinct from the administrator recorded on a service account.
    pub actor_id: String,
    /// The live personal creator or a service principal with its original reach.
    pub creator: Member,
    pub scopes: Vec<Scope>,
    /// Explicit MCP record consent, separate from the legacy comment and task grant.
    pub allows_record_changes: bool,
    pub allows_extended_records: bool,
}

impl ApiToken {
    /// Stable owner of object grants, idempotency keys and Activity history.
    pub fn principal_id(&self) -> i64 {
        self.service_account_id.unwrap_or(self.id)
    }
}

#[derive(sqlx::FromRow)]
struct Stored {
    workspace_id: String,
    id: i64,
    name: String,
    created_by_member_id: String,
    service_account_id: Option<i64>,
    scopes: Vec<String>,
    secret_digest: Vec<u8>,
    revoked: bool,
    expired: bool,
    /// The access token a sign-in drew has lapsed: its client draws the next with its refresh
    /// token. The connection itself is still current.
    secret_lapsed: bool,
    allows_record_changes: bool,
    allows_extended_records: bool,
}

impl Stored {
    /// The presented secret is this token's, compared in constant time.
    fn proves(&self, presented: &Presented<'_>) -> bool {
        hmac::verify(
            &digest_key(),
            presented.secret.as_bytes(),
            &self.secret_digest,
        )
        .is_ok()
    }

    fn token(self, creator: Member) -> ApiToken {
        ApiToken {
            scopes: self
                .scopes
                .iter()
                .filter_map(|scope| Scope::parse(scope))
                .collect(),
            workspace_id: self.workspace_id,
            id: self.id,
            name: self.name,
            service_account_id: self.service_account_id,
            actor_id: creator.member_id.clone(),
            creator,
            allows_record_changes: self.allows_record_changes,
            allows_extended_records: self.allows_extended_records,
        }
    }

    fn lapse(&self) -> Option<Lapse> {
        lapse(self.revoked, self.expired)
    }
}

fn lapse(revoked: bool, expired: bool) -> Option<Lapse> {
    if revoked {
        Some(Lapse::Revoked)
    } else if expired {
        Some(Lapse::Expired)
    } else {
        None
    }
}

/// Whether the token's creator still holds the workspace-level rights the token was made with.
/// Target-level rights (control ownership or evidence-request assignment) are checked on the
/// target itself. An AI assistant token needs only its creator's membership: it reads, and with
/// the write grant changes, what the creator's current role may, through the routes that check it.
fn creator_holds_rights(creator: &Member, scopes: &[Scope]) -> bool {
    if ai_assistant_allows_changes(scopes).is_some() {
        return true;
    }
    route_guard::ADMINISTER.admits(creator)
        && (!scopes.contains(&Scope::UploadEvidence) || route_guard::ASSIGNED_WORK.admits(creator))
        && scopes.iter().all(|scope| scope.grantable_by(creator))
}

/// Finds the token by its public part, checks the presented secret, and reads the creator's
/// current membership. A secret that does not match, a deactivated creator, or a creator who lost
/// the right the token was made with is refused like a token that does not exist, so nothing
/// leaks.
///
/// When `lock` is true (write transactions), locks the creator's membership row `FOR SHARE`
/// before locking the token row `FOR SHARE` (matching the lock order of membership and token
/// administration) and re-reads the token so a concurrent deactivation, role change or revocation
/// cannot commit between this check and the route's writes.
async fn found(
    connection: &mut PgConnection,
    presented: &Presented<'_>,
    lock: bool,
) -> Result<(Stored, Member), AppError> {
    let read_token = "SELECT workspace_id, id, name, created_by_member_id, service_account_id, scopes, secret_digest,
                             allows_record_changes, allows_extended_records,
                             revoked_at IS NOT NULL AS revoked, expires_at <= statement_timestamp() AS expired,
                             COALESCE(secret_expires_at <= statement_timestamp(), false) AS secret_lapsed
                      FROM api_tokens WHERE public_id = $1";
    let stored = sqlx::query_as::<_, Stored>(read_token)
        .bind(presented.public_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(token_unavailable)?;
    let stored = match stored {
        // A lapsed access token is answered like an unknown one and not recorded: its client
        // refreshes it, and Activity is no place for that routine.
        Some(stored) if stored.secret_lapsed && stored.proves(presented) => {
            return Err(invalid_token());
        }
        Some(stored) if stored.proves(presented) => stored,
        Some(stored) => {
            tracing::warn!(
                workspace = %stored.workspace_id,
                token = stored.id,
                "An API token was refused: the secret part does not match"
            );
            return Err(invalid_token());
        }
        None => {
            tracing::warn!("An API token was refused: no token has its public part");
            return Err(invalid_token());
        }
    };
    crate::platform::require_active(connection, &stored.workspace_id)
        .await
        .map_err(|_| invalid_token())?;
    // Take the same lock order as membership administration, including for service accounts.
    if lock
        && ADMISSION
            .try_with(|a| a.scope == Scope::EmbedSignIn)
            .unwrap_or(false)
    {
        crate::access::lock_workspace(connection, &stored.workspace_id)
            .await
            .map_err(token_unavailable)?;
    }
    if let Some(account) = stored.service_account_id {
        // Rotation and administrative changes take the workspace lock first.
        if lock
            && ADMISSION
                .try_with(|a| a.scope == Scope::RotateToken)
                .unwrap_or(false)
        {
            crate::access::lock_workspace(connection, &stored.workspace_id)
                .await
                .map_err(token_unavailable)?;
        }
        let stored = if lock {
            sqlx::query_as::<_, Stored>(sqlx::AssertSqlSafe(format!("{read_token} FOR SHARE")))
                .bind(presented.public_id)
                .fetch_optional(&mut *connection)
                .await
                .map_err(token_unavailable)?
                .filter(|current| {
                    current.id == stored.id
                        && current.service_account_id == Some(account)
                        && current.proves(presented)
                })
                .ok_or_else(invalid_token)?
        } else {
            stored
        };
        if stored.allows_record_changes
            || stored.scopes.iter().any(|s| {
                matches!(
                    Scope::parse(s),
                    None | Some(Scope::AiAssistant | Scope::AiAssistantWrite | Scope::Scim)
                )
            })
        {
            return Err(invalid_token());
        }
        let actor = sqlx::query_as::<_, Member>(
            "SELECT workspace_id, 'service:' || id AS member_id, 'operator'::workspace_role AS role,
                    ARRAY[]::member_preset[] AS presets, NULL::text AS custom_role_name,
                    capabilities AS custom_grants, name AS display_name
             FROM service_accounts WHERE workspace_id=$1 AND id=$2")
            .bind(&stored.workspace_id).bind(account).fetch_one(connection).await.map_err(token_unavailable)?;
        return Ok((stored, actor));
    }
    if lock && stored.scopes.iter().any(|s| s == Scope::Scim.as_str()) {
        // Membership administration takes the workspace lock before the creator row.
        crate::access::lock_workspace(connection, &stored.workspace_id)
            .await
            .map_err(token_unavailable)?;
    }
    let member_sql = format!(
        "SELECT * FROM effective_workspace_members
         WHERE workspace_id = $1 AND member_id = $2{}",
        if lock { " FOR SHARE" } else { "" }
    );
    let Some(creator) = sqlx::query_as::<_, Member>(sqlx::AssertSqlSafe(&member_sql[..]))
        .bind(&stored.workspace_id)
        .bind(&stored.created_by_member_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(token_unavailable)?
    else {
        tracing::warn!(
            workspace = %stored.workspace_id,
            token = stored.id,
            "An API token was refused: its creator is no longer an active member"
        );
        return Err(invalid_token());
    };
    let stored = if lock {
        let locked =
            sqlx::query_as::<_, Stored>(sqlx::AssertSqlSafe(format!("{read_token} FOR SHARE")))
                .bind(presented.public_id)
                .fetch_optional(connection)
                .await
                .map_err(token_unavailable)?;
        match locked {
            Some(locked)
                if locked.id == stored.id && !locked.secret_lapsed && locked.proves(presented) =>
            {
                locked
            }
            _ => return Err(invalid_token()),
        }
    } else {
        stored
    };
    let scopes: Vec<Scope> = stored
        .scopes
        .iter()
        .filter_map(|scope| Scope::parse(scope))
        .collect();
    if scopes.contains(&Scope::RotateToken) || !creator_holds_rights(&creator, &scopes) {
        tracing::warn!(
            workspace = %stored.workspace_id,
            token = stored.id,
            "An API token was refused: its creator no longer holds the rights it was made with"
        );
        return Err(invalid_token());
    }
    Ok((stored, creator))
}

/// Why a token that proved itself was refused anyway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lapse {
    Expired,
    Revoked,
    OutOfScope,
}

impl Lapse {
    fn recorded(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::OutOfScope => "out_of_scope",
        }
    }

    fn refusal(self) -> AppError {
        match self {
            Self::Expired => unauthorized_bearer(ErrorCode::ApiTokenExpired),
            Self::Revoked => unauthorized_bearer(ErrorCode::ApiTokenRevoked),
            Self::OutOfScope => AppError::new(SCOPE_NOT_GRANTED, ErrorCode::ScopeNotGranted),
        }
    }
}

/// The status a token gets on a route its scopes do not name.
pub const SCOPE_NOT_GRANTED: StatusCode = StatusCode::FORBIDDEN;

fn unauthorized_bearer(code: ErrorCode) -> AppError {
    AppError::unauthorized(code)
        .with_header(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"))
}

fn token_required() -> AppError {
    unauthorized_bearer(ErrorCode::ApiTokenRequired)
}

/// Builds the `401 api_token_invalid` response with a `WWW-Authenticate: Bearer` header.
pub fn invalid_token() -> AppError {
    unauthorized_bearer(ErrorCode::ApiTokenInvalid)
}

fn token_unavailable(error: sqlx::Error) -> AppError {
    AppError::database_unavailable(error, ErrorCode::AccessUnavailable)
}

fn token_rate_limited(retry_after: i32) -> AppError {
    AppError::too_many_requests(ErrorCode::RateLimited)
        .with_header(header::RETRY_AFTER, HeaderValue::from(retry_after))
}

/// The token route being served: the scope it requires, and whether it changes state.
#[derive(Clone, Copy)]
pub struct Admission {
    pub scope: Scope,
    pub write: bool,
}

tokio::task_local! {
    pub static ADMISSION: Admission;
}

#[derive(sqlx::FromRow, Clone, Copy)]
pub(crate) struct Budget {
    ceiling: i32,
    remaining: i64,
    reset: i32,
}

impl Budget {
    pub(crate) fn headers(self, headers: &mut HeaderMap) {
        headers.insert("ratelimit-limit", HeaderValue::from(self.ceiling));
        headers.insert(
            "ratelimit-remaining",
            HeaderValue::from(self.remaining.max(0)),
        );
        headers.insert("ratelimit-reset", HeaderValue::from(self.reset));
    }

    // Report the tighter constraint, using the longer reset to break ties.
    fn tighter(self, other: Self) -> Self {
        let priority = |b: Self| (b.remaining, std::cmp::Reverse(b.reset));
        if priority(self) <= priority(other) {
            self
        } else {
            other
        }
    }
}

// One statement charges the shared window and UTC day together. Concurrent servers
// serialize on this workspace's window, independently of every other workspace.
async fn charge_workspace(
    connection: &mut PgConnection,
    workspace: &str,
    default: i32,
) -> Result<Budget, AppError> {
    sqlx::query_as(
        "WITH charged AS (
            INSERT INTO workspace_request_windows AS w(workspace_id, started_at, requests)
            VALUES ($1, statement_timestamp(), 1)
            ON CONFLICT (workspace_id) DO UPDATE SET
              started_at = CASE WHEN w.started_at > statement_timestamp() - interval '1 minute'
                                THEN w.started_at ELSE statement_timestamp() END,
              requests = CASE WHEN w.started_at > statement_timestamp() - interval '1 minute'
                              THEN w.requests + 1 ELSE 1 END
            RETURNING started_at, requests
        ), daily AS (
            INSERT INTO workspace_daily_usage AS d(workspace_id, day, api_requests)
            SELECT $1, (statement_timestamp() AT TIME ZONE 'UTC')::date, 1 FROM charged
            ON CONFLICT (workspace_id, day) DO UPDATE SET api_requests = d.api_requests + 1
        )
        SELECT coalesce(requests_per_minute, $2) AS ceiling,
               coalesce(requests_per_minute, $2) - requests AS remaining,
               greatest(1, ceil(extract(epoch FROM started_at + interval '1 minute' - statement_timestamp())))::int AS reset
        FROM charged CROSS JOIN workspace_lifecycle WHERE workspace_id=$1")
        .bind(workspace).bind(default).fetch_one(connection).await.map_err(token_unavailable)
}

/// What counting a request in the token's current minute found.
#[derive(sqlx::FromRow)]
struct Counted {
    replaced: bool,
    requests: i32,
    /// Seconds until the current minute ends.
    retry_after: i32,
    revoked: bool,
    expired: bool,
}

/// Counts the request in the token's current minute, which starts with the first request after
/// the last one ended, and records the use of a token that is still current. Once the token is
/// revoked or expired, a minute that began while it was current ends: the requests refused from
/// then on are counted apart from the ones it made while it worked, so its first refusal is always
/// within the limit and recorded.
async fn count(connection: &mut PgConnection, stored: &Stored) -> Result<Counted, AppError> {
    const SAME_WINDOW: &str = "window_started_at > statement_timestamp() - interval '1 minute'
        AND (LEAST(revoked_at, expires_at) > statement_timestamp()
             OR window_started_at >= LEAST(revoked_at, expires_at))";
    sqlx::query_as::<_, Counted>(sqlx::AssertSqlSafe(format!(
        "UPDATE api_tokens SET
             window_started_at = CASE WHEN {SAME_WINDOW} THEN window_started_at
                                      ELSE statement_timestamp() END,
             window_requests = CASE WHEN {SAME_WINDOW} THEN window_requests + 1 ELSE 1 END,
             last_used_at = CASE WHEN revoked_at IS NULL AND expires_at > statement_timestamp()
                                 THEN statement_timestamp() ELSE last_used_at END
         WHERE workspace_id = $1 AND id = $2
         RETURNING replaced, window_requests AS requests,
                   GREATEST(1, CEIL(EXTRACT(EPOCH FROM
                       window_started_at + interval '1 minute' - statement_timestamp())))::integer
                       AS retry_after,
                   revoked_at IS NOT NULL AS revoked,
                   expires_at <= statement_timestamp() AS expired"
    )))
    .bind(&stored.workspace_id)
    .bind(stored.id)
    .fetch_one(connection)
    .await
    .map_err(token_unavailable)
}

/// The request's one idempotency key.
pub fn idempotency_key(headers: &HeaderMap) -> Result<String, AppError> {
    let mut keys = headers.get_all("idempotency-key").iter();
    keys.next()
        .filter(|_| keys.next().is_none())
        .and_then(|value| value.to_str().ok())
        .filter(|key| crate::valid_id(key))
        .map(str::to_owned)
        .ok_or_else(|| crate::errors::invalid_code(ErrorCode::IdempotencyKeyRequired))
}

/// Records in Activity that the token was refused, and why. The token's value is never recorded.
async fn record_refusal(connection: &mut PgConnection, token: &ApiToken, lapse: Lapse) {
    tracing::warn!(
        workspace = %token.workspace_id,
        token = token.principal_id(),
        reason = lapse.recorded(),
        "An API token was refused"
    );
    let recorded = sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, api_token_id, api_token_refusal)
         VALUES ($1, $2, 'api_token_refused', $3, $4)",
    )
    .bind(&token.workspace_id)
    .bind(&token.actor_id)
    .bind(token.principal_id())
    .bind(lapse.recorded())
    .execute(connection)
    .await;
    if recorded.is_err() {
        tracing::error!("A refused API token could not be recorded in Activity");
    }
}

/// The check `route_guard` applies before a token route's handler runs: private mode, a token
/// that proves itself, is current and within its rate limit, and holds the route's scope. A
/// refusal of a token that proved itself is recorded in Activity while the token is within its
/// rate limit, so a leaked token cannot fill Activity. A revoked or expired token's refusals are
/// counted in a minute of their own (`count`), so the requests it made before cannot hide them.
pub(crate) async fn admit(
    state: &AppState,
    headers: &HeaderMap,
    scope: Scope,
    settings: Settings,
    budget: &mut Option<Budget>,
) -> Result<ApiToken, AppError> {
    state.access.require_private_mode()?;
    let presented = presented(headers)?;
    let mut connection = crate::connection_wait::acquire(&state.pool)
        .await
        .map_err(token_unavailable)?;
    let (stored, creator) = found(&mut connection, &presented, false).await?;
    let counted = count(&mut connection, &stored).await?;
    let token = stored.token(creator);
    // Directory imports use several requests per user. Other scopes keep the normal budget.
    let limit = if token.scopes == [Scope::Scim] && scope == Scope::Scim {
        settings.requests_per_minute.saturating_mul(20)
    } else {
        settings.requests_per_minute
    };
    if state.access.multi_workspace {
        *budget = Some(Budget {
            ceiling: limit,
            remaining: i64::from(limit) - i64::from(counted.requests),
            reset: counted.retry_after,
        });
    }
    let within_limit = counted.requests <= limit;
    // Only the rotation handler can prove an exact retry from the body.
    // Ordinary guard() still rejects every revoked credential.
    let possible_retry = scope == Scope::RotateToken && counted.replaced && !counted.expired;
    if !possible_retry && let Some(lapse) = lapse(counted.revoked, counted.expired) {
        if within_limit {
            record_refusal(&mut connection, &token, lapse).await;
        }
        return Err(lapse.refusal());
    }
    if token.service_account_id.is_some() && counted.requests == limit.saturating_add(1) {
        // Bound Activity amplification to one rate-limit event per window.
        event(&mut connection, &token, "service_token_limited")
            .await
            .map_err(token_unavailable)?;
    }
    // A token that has exhausted its own allowance cannot spend another token's slot.
    if !within_limit {
        return Err(token_rate_limited(counted.retry_after));
    }
    if let Some(token_budget) = *budget {
        let shared = charge_workspace(
            &mut connection,
            &token.workspace_id,
            state.access.workspace_requests_per_minute,
        )
        .await?;
        *budget = Some(token_budget.tighter(shared));
        if shared.remaining < 0 {
            return Err(token_rate_limited(shared.reset));
        }
    }
    if !token.scopes.contains(&scope) {
        record_refusal(&mut connection, &token, Lapse::OutOfScope).await;
        return Err(Lapse::OutOfScope.refusal());
    }
    Ok(token)
}

fn undeclared() -> AppError {
    tracing::error!("A handler asked for an API token outside a declared token route");
    AppError::internal(ErrorCode::AccessUnavailable)
}

/// The one guard of a token route's transaction. It reads the token again inside the
/// transaction, applies the route's scope and, for a route that changes state, holds the token's
/// row until the transaction ends, so a revocation cannot commit between this check and the
/// route's writes. A token revoked or expired since `admit` is refused as `admit` refuses it:
/// with its `WWW-Authenticate` header, and recorded in Activity. `admit` counted the request, so
/// this records at most one refusal for each request within the limit.
pub async fn guard(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, ApiToken), AppError> {
    match guarded(state, headers, None).await? {
        Guarded::Current(tx, token) => Ok((tx, *token)),
        Guarded::Recovered(_) => Err(undeclared()),
    }
}

/// A recovered response never authorizes another write.
pub enum Guarded {
    Current(Transaction<'static, Postgres>, Box<ApiToken>),
    Recovered(String),
}

/// Rotation alone can replay a committed response. The normal guard and
/// delegated routes never receive the retired token as a current principal.
pub async fn guard_rotation(
    state: &AppState,
    headers: &HeaderMap,
    retry: Option<(&str, NaiveDate)>,
) -> Result<Guarded, AppError> {
    if !ADMISSION
        .try_with(|a| a.scope == Scope::RotateToken && a.write)
        .unwrap_or(false)
    {
        return Err(undeclared());
    }
    guarded(state, headers, retry).await
}

async fn guarded(
    state: &AppState,
    headers: &HeaderMap,
    retry: Option<(&str, NaiveDate)>,
) -> Result<Guarded, AppError> {
    let admission = ADMISSION
        .try_with(|admission| *admission)
        .map_err(|_| undeclared())?;
    state.access.require_private_mode()?;
    let presented = presented(headers)?;
    let mut tx = crate::connection_wait::begin(&state.pool)
        .await
        .map_err(token_unavailable)?;
    let (stored, creator) = found(&mut tx, &presented, admission.write).await?;
    let lapse = stored.lapse();
    let expired = stored.expired;
    let token = stored.token(creator);
    if let Some((request_id, expires_on)) = retry
        && lapse == Some(Lapse::Revoked)
        && !expired
        && token.scopes.contains(&Scope::RotateToken)
        && let Some(account) = token.service_account_id
        && let Some(value) =
            recover_rotation(&mut tx, &presented, &token, account, request_id, expires_on).await?
    {
        event(&mut tx, &token, "service_rotation_replayed")
            .await
            .map_err(token_unavailable)?;
        tx.commit().await.map_err(token_unavailable)?;
        return Ok(Guarded::Recovered(value));
    }
    let lapse =
        lapse.or_else(|| (!token.scopes.contains(&admission.scope)).then_some(Lapse::OutOfScope));
    if let Some(lapse) = lapse {
        record_refusal(&mut tx, &token, lapse).await;
        if tx.commit().await.is_err() {
            tracing::error!("A refused API token could not be recorded in Activity");
        }
        return Err(lapse.refusal());
    }
    Ok(Guarded::Current(tx, Box::new(token)))
}

// Replicas sharing the encryption secret can recover across restarts. Without
// a configured secret a retry must reach the same running process.
fn rotation_key() -> io::Result<&'static hmac::Key> {
    static KEY: std::sync::OnceLock<io::Result<hmac::Key>> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        if let Some(secret) = crate::server_secret::configure()? {
            return Ok(secret.hmac_key(crate::server_secret::HmacPurpose::ServiceRotation));
        }
        let mut bytes = [0u8; SECRET_BYTES];
        getrandom::fill(&mut bytes)
            .map_err(|_| io::Error::other("Could not initialize rotation recovery"))?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, &bytes);
        crate::secret_wipe::wipe_bytes(&mut bytes);
        Ok(key)
    })
    .as_ref()
    .map_err(|err| io::Error::new(err.kind(), err.to_string()))
}

// The issuer retains only a random salt and the usual verifier. The caller
// supplies both the original bearer secret and an independent random nonce.
// The salt is never returned, even in the administrator's register.
fn replacement_secret(
    old: &Presented<'_>,
    request_id: &str,
    salt: &str,
    expires_on: NaiveDate,
) -> Result<String, AppError> {
    let server = rotation_key().map_err(|_| AppError::internal(ErrorCode::TokenUnavailable))?;
    let binding = hmac::sign(server, old.secret.as_bytes());
    let key = hmac::Key::new(hmac::HMAC_SHA256, binding.as_ref());
    let message = format!(
        "open-compliance/service-rotation/v1/{}/{request_id}/{salt}/{expires_on}",
        old.public_id
    );
    Ok(crate::canonical_json::hex_lower(hmac::sign(
        &key,
        message.as_bytes(),
    )))
}

pub fn mint_recoverable(
    headers: &HeaderMap,
    request_id: &str,
    expires_on: NaiveDate,
) -> Result<(Minted, String), AppError> {
    let old = presented(headers)?;
    let Drawn {
        public_id,
        secret: salt,
        ..
    } = draw()?;
    let secret = replacement_secret(&old, request_id, &salt, expires_on)?;
    Ok((
        Minted {
            value: format!("{VALUE_PREFIX}{public_id}_{secret}"),
            secret_digest: secret_digest(&secret),
            public_id,
        },
        salt,
    ))
}

/// The access token and refresh token an AI assistant connection's refresh token is traded for.
pub struct Successors {
    pub access: Minted,
    pub refresh: Drawn,
}

/// Derives the pair a refresh token is traded for from the token itself, the server's key and
/// `salt`, so the same trade can be answered again without keeping either value. The public parts
/// are the caller's: drawn for a new trade, read back for a repeated one.
pub fn successors(
    used_public_id: &str,
    used_secret: &str,
    salt: &str,
    access_public_id: String,
    refresh_public_id: String,
) -> Result<Successors, AppError> {
    let server = rotation_key().map_err(|_| AppError::internal(ErrorCode::TokenUnavailable))?;
    let binding = hmac::sign(server, used_secret.as_bytes());
    let key = hmac::Key::new(hmac::HMAC_SHA256, binding.as_ref());
    let derive = |part: &str| {
        let message = format!("open-compliance/oauth-refresh/v1/{part}/{used_public_id}/{salt}");
        crate::canonical_json::hex_lower(hmac::sign(&key, message.as_bytes()))
    };
    let (access, refresh) = (derive("access"), derive("refresh"));
    Ok(Successors {
        access: Minted {
            value: format!("{VALUE_PREFIX}{access_public_id}_{access}"),
            secret_digest: secret_digest(&access),
            public_id: access_public_id,
        },
        refresh: Drawn {
            secret_digest: secret_digest(&refresh),
            public_id: refresh_public_id,
            secret: refresh,
        },
    })
}

async fn recover_rotation(
    conn: &mut PgConnection,
    old: &Presented<'_>,
    token: &ApiToken,
    account: i64,
    request_id: &str,
    expires_on: NaiveDate,
) -> Result<Option<String>, AppError> {
    // found() holds the workspace lock shared by revocation and rotation.
    let next = sqlx::query_as::<_, (String, Vec<u8>, String)>(
        "SELECT public_id, secret_digest, rotation_salt FROM api_tokens
         WHERE workspace_id=$1 AND service_account_id=$2 AND request_id='rotation:' || $3::bigint
           AND rotation_salt IS NOT NULL AND NOT replaced AND revoked_at IS NULL
           AND expires_at=($4::date)::timestamp AT TIME ZONE 'UTC'
           AND expires_at > statement_timestamp()
           AND created_at > statement_timestamp() - interval '5 minutes'
         FOR SHARE",
    )
    .bind(&token.workspace_id)
    .bind(account)
    .bind(token.id)
    .bind(expires_on)
    .fetch_optional(conn)
    .await
    .map_err(token_unavailable)?;
    let Some((public_id, verifier, salt)) = next else {
        return Ok(None);
    };
    let secret = replacement_secret(old, request_id, &salt, expires_on)?;
    Ok(proves(&secret, &verifier).then(|| format!("{VALUE_PREFIX}{public_id}_{secret}")))
}

/// Refuses a token that holds the route's scope for a record the scope does not name, such as a
/// custom rule the token may not report for. It is answered and recorded in Activity as a scope
/// the token does not hold, so the answer is the same whether or not the record exists.
pub async fn refuse_out_of_scope(
    mut tx: Transaction<'static, Postgres>,
    token: &ApiToken,
) -> AppError {
    record_refusal(&mut tx, token, Lapse::OutOfScope).await;
    if tx.commit().await.is_err() {
        tracing::error!("A refused API token could not be recorded in Activity");
    }
    Lapse::OutOfScope.refusal()
}

/// Records in Activity what the token did, under its name.
pub async fn event(
    connection: &mut PgConnection,
    token: &ApiToken,
    kind: &str,
) -> Result<(), sqlx::Error> {
    event_for_record(connection, token, kind, None).await
}

pub(crate) async fn event_for_record(
    connection: &mut PgConnection,
    token: &ApiToken,
    kind: &str,
    record: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, api_token_id, sync_record)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&token.workspace_id)
    .bind(&token.actor_id)
    .bind(kind)
    .bind(token.principal_id())
    .bind(record)
    .execute(connection)
    .await?;
    Ok(())
}

// Keep credentials out of internal request headers. Re-prove the token, scope and
// live administrator membership in the transaction doing the actual work.
tokio::task_local! {
    pub(crate) static DELEGATED: (HeaderMap, Scope);
}

pub(crate) fn delegated() -> bool {
    DELEGATED.try_with(|_| ()).is_ok()
}

pub(crate) async fn delegated_member(connection: &mut PgConnection) -> Result<Member, AppError> {
    let (headers, scope) = DELEGATED.try_with(Clone::clone).map_err(|_| undeclared())?;
    let (stored, member) = found(connection, &presented(&headers)?, true).await?;
    if stored.lapse().is_some() || !stored.scopes.iter().any(|name| name == scope.as_str()) {
        return Err(invalid_token());
    }
    Ok(member)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bearer(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        headers
    }

    #[test]
    fn a_minted_value_is_found_by_its_public_part_and_proved_by_its_secret_part() {
        let Ok(minted) = mint() else {
            panic!("no token value was drawn")
        };
        let headers = bearer(&format!("Bearer {}", minted.value));
        let presented = presented(&headers).unwrap();
        assert_eq!(presented.public_id, minted.public_id);
        let stored = |digest: Vec<u8>| Stored {
            workspace_id: "w".to_owned(),
            id: 1,
            name: "n".to_owned(),
            created_by_member_id: "m".to_owned(),
            service_account_id: None,
            scopes: vec!["read_status".to_owned()],
            secret_digest: digest,
            revoked: false,
            expired: false,
            secret_lapsed: false,
            allows_record_changes: false,
            allows_extended_records: false,
        };
        assert!(stored(minted.secret_digest.clone()).proves(&presented));
        let Ok(other) = mint() else {
            panic!("no token value was drawn")
        };
        assert!(!stored(other.secret_digest).proves(&presented));
        // What may be shown and what is stored hold nothing of the secret part.
        assert!(!hint(&minted.public_id).contains(presented.secret));
        assert_ne!(minted.secret_digest, presented.secret.as_bytes());
        assert_eq!(minted.secret_digest.len(), 32);
    }

    #[test]
    fn only_one_well_formed_bearer_token_is_read() {
        let Ok(Minted { value, .. }) = mint() else {
            panic!("no token value was drawn")
        };
        assert!(
            presented(&HeaderMap::new()).is_err_and(|r| r.code() == ErrorCode::ApiTokenRequired)
        );
        assert!(presented(&bearer(&format!("bearer {value}"))).is_ok());
        for malformed in [
            value.clone(),
            format!("Basic {value}"),
            format!("Bearer {}", value.to_uppercase()),
            format!("Bearer {}", &value[..value.len() - 1]),
            format!("Bearer {value}0"),
            format!("Bearer {}", value.replacen(VALUE_PREFIX, "", 1)),
        ] {
            assert!(
                presented(&bearer(&malformed))
                    .is_err_and(|r| r.code() == ErrorCode::ApiTokenInvalid),
                "{malformed:?} was read"
            );
        }
        let mut twice = bearer(&format!("Bearer {value}"));
        twice.append(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {value}")).unwrap(),
        );
        assert!(presented(&twice).is_err());
    }

    #[test]
    fn unset_settings_take_the_interim_values_and_invalid_ones_stop_the_server() {
        let unset = |_: &str| None;
        assert_eq!(configure_from(&unset).unwrap(), Settings::default());
        let set = |key: &str| (key == REQUESTS_PER_MINUTE_SETTING).then(|| "5".to_owned());
        assert_eq!(configure_from(&set).unwrap().requests_per_minute, 5);
        for invalid in ["0", "-1", "ten", "2147483648", "2147483647", "100000000"] {
            let lookup = |key: &str| (key == MAX_DAYS_SETTING).then(|| invalid.to_owned());
            assert!(configure_from(&lookup).is_err(), "{invalid} was accepted");
        }
        let longer_default = |key: &str| match key {
            DEFAULT_DAYS_SETTING => Some("10".to_owned()),
            MAX_DAYS_SETTING => Some("5".to_owned()),
            _ => None,
        };
        assert!(configure_from(&longer_default).is_err());
        let today = NaiveDate::from_ymd_opt(2026, 12, 6).unwrap();
        let to_the_end = i32::try_from((LAST_EXPIRY - today).num_days()).unwrap();
        assert_eq!(latest_expiry(today, to_the_end), Some(LAST_EXPIRY));
        assert_eq!(latest_expiry(today, to_the_end + 1), None);
        assert_eq!(latest_expiry(today, i32::MAX), None);
    }
}
