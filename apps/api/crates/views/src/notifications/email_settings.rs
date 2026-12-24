//! The relay the server sends email through, set up by an administrator in Settings instead of
//! the server's environment. The password is sealed with the server encryption secret and never
//! sent back. When the environment sets any `OPEN_COMPLIANCE_SMTP_*` setting the environment
//! owns email sending and Settings shows it read-only.
//!
//! A relay saved here must use TLS or STARTTLS on port 465, 587 or 2525 and answer on a public
//! address (`net_guard::validate_ui_smtp_config`); every message resolves and checks the host
//! again. A relay on a private network stays an environment setting.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use futures_util::future::join;
use open_compliance_core::{
    config,
    net_guard::{self, SmtpSecurity as GuardSecurity},
    server_secret::{self, EncryptionSecret, Purpose},
};
use open_compliance_email_domain::{
    email_domain::resolver::DnsResolver, public_signals::email::read_sender,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;

use super::{
    config::{SMTP_SETTINGS, Smtp, SmtpSecurity, install_saved_smtp},
    notice_mail, store,
    transport::{self, Failure},
};
use open_compliance_core::{
    account_mail,
    email_page::{Email, Page},
    outbound_mail::UNTRANSLATED,
};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors,
};

const MAX_TEXT: usize = 320;
const MAX_PASSWORD: usize = 4096;
/// Test emails one workspace may send in an hour.
const TESTS_PER_HOUR: usize = 10;

/// Where the server's email settings come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EmailSource {
    /// The server's environment sets them; Settings cannot change them.
    Environment,
    /// An administrator saved them in Settings.
    App,
    /// Nothing is set up: the server sends no email.
    None,
}

/// The relay as Settings shows it, without its password.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EmailRelay {
    host: String,
    port: u16,
    /// tls, starttls or none.
    security: &'static str,
    /// The sender address, as `Name <address>` or a bare address.
    from: String,
    #[schema(required = true)]
    username: Option<String>,
    has_password: bool,
    /// False when a saved password no longer opens (the encryption secret changed): it has to
    /// be entered again.
    password_opens: bool,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EmailSettings {
    access: Member,
    source: EmailSource,
    /// An administrator can change the relay here: the environment does not set it and this is
    /// not an example or read-only server.
    can_change: bool,
    /// The server can seal a password (it has an encryption secret).
    can_save_secrets: bool,
    #[schema(required = true)]
    relay: Option<EmailRelay>,
}

/// A relay to save or try. Omit `password` to keep the saved one, which is kept only while the
/// host and user name stay the same.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EmailRelayInput {
    host: String,
    /// 465 (TLS), 587 or 2525 (STARTTLS).
    port: u16,
    from: String,
    username: Option<String>,
    #[schema(write_only)]
    password: Option<String>,
}

/// One DNS record of the sender's domain that receiving servers check.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SenderDomainRecord {
    /// spf, dmarc or dkim.
    record: &'static str,
    /// passed, failed or insufficient_evidence.
    outcome: &'static str,
}

/// What happened to a test email, and what the sender's domain publishes.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EmailTestResult {
    access: Member,
    sent: bool,
    /// Why it was not sent: unreachable, rejected, timeout, blocked_destination,
    /// not_configured or no_contact_address.
    #[schema(required = true)]
    failure: Option<&'static str>,
    /// The signed-in administrator's address the test went to.
    #[schema(required = true)]
    recipient: Option<String>,
    /// The domain of the sender address.
    domain: String,
    records: Vec<SenderDomainRecord>,
}

#[derive(sqlx::FromRow)]
struct Row {
    workspace_id: String,
    host: String,
    port: i32,
    security: String,
    from_address: String,
    username: Option<String>,
    sealed_password: Option<Vec<u8>>,
}

const COLUMNS: &str = "workspace_id, host, port, security, from_address, username, sealed_password";

fn aad(workspace: &str) -> Vec<u8> {
    format!("{workspace}\0smtp").into_bytes()
}

fn encryption_secret() -> Option<EncryptionSecret> {
    server_secret::configure().ok().flatten()
}

fn open_password(secret: &EncryptionSecret, workspace: &str, sealed: &[u8]) -> Option<String> {
    secret.open_for(
        Purpose::NotificationSmtpPassword,
        &aad(workspace),
        sealed,
        |plain| std::str::from_utf8(plain).ok().map(str::to_owned),
    )
}

fn environment_owns_email() -> bool {
    SMTP_SETTINGS
        .iter()
        .any(|key| config::set_in_environment(key))
}

const fn security_name(security: SmtpSecurity) -> &'static str {
    match security {
        SmtpSecurity::Tls => "tls",
        SmtpSecurity::StartTls => "starttls",
        SmtpSecurity::None => "none",
    }
}

/// Port 465 speaks TLS from the first byte; 587 and 2525 upgrade with STARTTLS.
const fn security_for(port: u16) -> SmtpSecurity {
    if port == 465 {
        SmtpSecurity::Tls
    } else {
        SmtpSecurity::StartTls
    }
}

impl Row {
    fn into_smtp(self, secret: Option<&EncryptionSecret>) -> Option<Smtp> {
        let credentials = match (self.username, self.sealed_password) {
            (Some(username), Some(sealed)) => Some((
                username,
                open_password(secret?, &self.workspace_id, &sealed)?,
            )),
            (None, None) => None,
            _ => return None,
        };
        Some(Smtp {
            port: u16::try_from(self.port).ok()?,
            security: match self.security.as_str() {
                "tls" => SmtpSecurity::Tls,
                "starttls" => SmtpSecurity::StartTls,
                _ => return None,
            },
            host: self.host,
            from: self.from_address,
            credentials,
            from_app: true,
        })
    }
}

/// Reads the relay saved in Settings and installs it for the notification settings. A server
/// that hosts several workspaces, a second saved relay or a password that does not open leaves
/// email to the environment. The server calls this before it serves and before each reload.
pub async fn apply_saved(
    pool: &PgPool,
    secret: Option<&EncryptionSecret>,
    multi_workspace: bool,
) -> Result<(), sqlx::Error> {
    if multi_workspace {
        install_saved_smtp(None);
        return Ok(());
    }
    let mut rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM workspace_smtp_config WHERE enabled ORDER BY workspace_id LIMIT 2"
    )))
    .fetch_all(pool)
    .await?;
    let smtp = match (rows.pop(), rows.is_empty()) {
        (Some(row), true) => {
            let smtp = row.into_smtp(secret);
            if smtp.is_none() {
                tracing::warn!("The email relay saved in Settings could not be opened");
            }
            smtp
        }
        (Some(_), false) => {
            tracing::warn!("Email from Settings is off: more than one workspace saved a relay");
            None
        }
        (None, _) => None,
    };
    install_saved_smtp(smtp);
    Ok(())
}

fn require_changeable(state: &AppState) -> Result<(), AppError> {
    if state.access.approval_example || state.access.read_only || state.access.public_demo {
        return Err(errors::conflict(ErrorCode::ConnectorUnavailable));
    }
    if environment_owns_email() {
        return Err(errors::conflict(
            ErrorCode::ConnectorSettingSetByEnvironment,
        ));
    }
    Ok(())
}

async fn saved_row(
    db: &mut sqlx::PgConnection,
    workspace: &str,
    lock: bool,
) -> Result<Option<Row>, AppError> {
    // A read shows only the relay the server uses; a save locks whatever row is there.
    let (enabled, lock) = if lock {
        ("", " FOR UPDATE")
    } else {
        (" AND enabled", "")
    };
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM workspace_smtp_config WHERE workspace_id = $1{enabled}{lock}"
    )))
    .bind(workspace)
    .fetch_optional(db)
    .await
    .map_err(errors::database_unavailable)
}

async fn view(
    db: &mut sqlx::PgConnection,
    state: &AppState,
    member: Member,
) -> Result<EmailSettings, AppError> {
    let secret = encryption_secret();
    let mut settings = EmailSettings {
        access: member,
        source: EmailSource::None,
        can_change: require_changeable(state).is_ok(),
        can_save_secrets: secret.is_some(),
        relay: None,
    };
    if environment_owns_email() {
        settings.source = EmailSource::Environment;
        // The server would not have started with invalid settings.
        let configured = super::config::configure_runtime_with(&config::environment, "", None)
            .ok()
            .and_then(|config| config.smtp);
        settings.relay = configured.map(|smtp| EmailRelay {
            security: security_name(smtp.security),
            has_password: smtp.credentials.is_some(),
            password_opens: true,
            username: smtp.credentials.map(|(username, _)| username),
            host: smtp.host,
            port: smtp.port,
            from: smtp.from,
        });
        return Ok(settings);
    }
    let workspace = settings.access.workspace_id.clone();
    if let Some(row) = saved_row(db, &workspace, false).await? {
        settings.source = EmailSource::App;
        let password_opens = row.sealed_password.as_ref().is_none_or(|sealed| {
            secret
                .as_ref()
                .and_then(|secret| open_password(secret, &workspace, sealed))
                .is_some()
        });
        settings.relay = Some(EmailRelay {
            port: u16::try_from(row.port).unwrap_or_default(),
            security: if row.security == "tls" {
                "tls"
            } else {
                "starttls"
            },
            has_password: row.sealed_password.is_some(),
            password_opens,
            host: row.host,
            from: row.from_address,
            username: row.username,
        });
    }
    Ok(settings)
}

/// One line of printable text within `max` characters, or nothing.
fn line(value: Option<String>, max: usize) -> Result<Option<String>, AppError> {
    let Some(value) = value else { return Ok(None) };
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.chars().count() > max || value.chars().any(char::is_control) {
        return Err(errors::invalid());
    }
    Ok(Some(value.to_owned()))
}

/// The form's relay, checked: host, port and sender as Settings may save them, and the
/// password to use (typed now, or the saved one while host and user name are unchanged).
struct Checked {
    host: String,
    port: u16,
    security: SmtpSecurity,
    from: String,
    username: Option<String>,
    password: Option<String>,
    /// The password typed now, which a save seals; `None` keeps the saved one.
    typed: bool,
}

fn check(input: EmailRelayInput, saved: Option<&Row>) -> Result<Checked, AppError> {
    let host = line(Some(input.host), 253)?.ok_or_else(errors::invalid)?;
    let security = security_for(input.port);
    let guard_security = match security {
        SmtpSecurity::Tls => GuardSecurity::Tls,
        _ => GuardSecurity::Starttls,
    };
    let host = net_guard::validate_ui_smtp_config(&host, input.port, guard_security)
        .map_err(|_| errors::invalid())?
        .to_ascii_lowercase();
    let from = line(Some(input.from), MAX_TEXT)?
        .filter(|from| from.parse::<lettre::message::Mailbox>().is_ok())
        .ok_or_else(errors::invalid)?;
    let username = line(input.username, MAX_TEXT)?;
    let typed = match input.password {
        Some(password) if !password.is_empty() => {
            if password.len() > MAX_PASSWORD || password.chars().any(char::is_control) {
                return Err(errors::invalid());
            }
            Some(password)
        }
        _ => None,
    };
    if username.is_none() {
        // A relay that takes no sign-in takes no password.
        if typed.is_some() {
            return Err(errors::invalid());
        }
        return Ok(Checked {
            host,
            port: input.port,
            security,
            from,
            username,
            password: None,
            typed: false,
        });
    }
    let is_typed = typed.is_some();
    // A saved password goes only to the host and user name it was saved for.
    let kept = saved
        .filter(|row| row.host == host && row.username == username)
        .and_then(|row| {
            let sealed = row.sealed_password.as_ref()?;
            open_password(&encryption_secret()?, &row.workspace_id, sealed)
        });
    let password = typed.or(kept).ok_or_else(errors::invalid)?;
    Ok(Checked {
        host,
        port: input.port,
        security,
        from,
        username,
        password: Some(password),
        typed: is_typed,
    })
}

/// Loads the saved relay again and reloads the server, so the mailer, the notification worker
/// and the sign-in page all use the new relay.
async fn reload(state: &AppState) {
    if apply_saved(&state.pool, encryption_secret().as_ref(), false)
        .await
        .is_err()
    {
        tracing::warn!("The email relay saved in Settings could not be read again");
    }
    open_compliance_connectors::saved_settings::request_reload();
}

#[utoipa::path(
    get,
    path = "/api/email-settings",
    operation_id = "readEmailSettings",
    responses(
        (status = 200, description = "Where the server's email settings come from and the relay without its password", body = EmailSettings),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Workspace administration access is required", body = ApiError),
        (status = 404, description = "Unavailable on a server that hosts several workspaces", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EmailSettings>, AppError> {
    state.access.require_single_workspace()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let settings = view(&mut tx, &state, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(settings))
}

#[utoipa::path(
    put,
    path = "/api/email-settings",
    operation_id = "saveEmailSettings",
    request_body = EmailRelayInput,
    responses(
        (status = 200, description = "Saved; the server sends email through this relay from now on", body = EmailSettings),
        (status = 400, description = "A value is missing or invalid, the relay is not TLS on 465, 587 or 2525 at a public address, or a password is needed", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "The Administrator permissions are required, or the request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable on a server that hosts several workspaces", body = ApiError),
        (status = 409, description = "The environment sets email, the server has no encryption secret, or this server cannot change it", body = ApiError)
    )
)]
pub async fn save(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<EmailRelayInput>, JsonRejection>,
) -> Result<Json<EmailSettings>, AppError> {
    state.access.require_single_workspace()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    require_changeable(&state)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let workspace = member.workspace_id.clone();
    let saved = saved_row(&mut tx, &workspace, true).await?;
    let checked = check(input, saved.as_ref())?;
    let sealed = match (&checked.password, checked.typed) {
        (None, _) => None,
        (Some(password), true) => Some(
            encryption_secret()
                .ok_or_else(|| errors::conflict(ErrorCode::EncryptionNotConfigured))?
                .seal_for(
                    Purpose::NotificationSmtpPassword,
                    &aad(&workspace),
                    password.as_bytes(),
                )
                .map_err(|_| errors::conflict(ErrorCode::EncryptionNotConfigured))?,
        ),
        (Some(_), false) => saved.and_then(|row| row.sealed_password),
    };
    sqlx::query(
        "INSERT INTO workspace_smtp_config (workspace_id, host, port, security, from_address,
                username, sealed_password, enabled, updated_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, true, $8)
         ON CONFLICT (workspace_id) DO UPDATE SET
            host = $2, port = $3, security = $4, from_address = $5, username = $6,
            sealed_password = $7, enabled = true, updated_by_member_id = $8,
            updated_at = statement_timestamp()",
    )
    .bind(&workspace)
    .bind(&checked.host)
    .bind(i32::from(checked.port))
    .bind(security_name(checked.security))
    .bind(&checked.from)
    .bind(&checked.username)
    .bind(sealed)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    access::event(
        &mut tx,
        &workspace,
        &member.member_id,
        "email_settings_saved",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let settings = view(&mut tx, &state, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    reload(&state).await;
    Ok(Json(settings))
}

#[utoipa::path(
    delete,
    path = "/api/email-settings",
    operation_id = "removeEmailSettings",
    responses(
        (status = 200, description = "Removed; the server sends no email until a relay is set up again", body = EmailSettings),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "The Administrator permissions are required, or the request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable on a server that hosts several workspaces", body = ApiError),
        (status = 409, description = "The environment sets email, or this server cannot change it", body = ApiError)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EmailSettings>, AppError> {
    state.access.require_single_workspace()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    require_changeable(&state)?;
    let removed = sqlx::query("DELETE FROM workspace_smtp_config WHERE workspace_id = $1")
        .bind(&member.workspace_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .rows_affected();
    if removed > 0 {
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "email_settings_removed",
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    let settings = view(&mut tx, &state, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    if removed > 0 {
        reload(&state).await;
    }
    Ok(Json(settings))
}

static TESTS: Mutex<Option<HashMap<String, Vec<Instant>>>> = Mutex::new(None);

/// Admits one more test email for `workspace` within the hourly allowance.
fn admit_test(workspace: &str) -> bool {
    let mut tests = TESTS.lock().unwrap_or_else(PoisonError::into_inner);
    let tests = tests.get_or_insert_with(HashMap::new);
    let now = Instant::now();
    let hour = Duration::from_secs(3600);
    tests.retain(|_, sent| {
        sent.retain(|at| now.duration_since(*at) < hour);
        !sent.is_empty()
    });
    let sent = tests.entry(workspace.to_owned()).or_default();
    if sent.len() >= TESTS_PER_HOUR {
        return false;
    }
    sent.push(now);
    true
}

/// The DKIM selectors a known provider signs with, by its SMTP host.
fn known_selectors(host: &str) -> &'static [&'static str] {
    match host {
        "smtp.resend.com" => &["resend"],
        "smtp.gmail.com" | "smtp-relay.gmail.com" => &["google"],
        "smtp.office365.com" => &["selector1"],
        "smtp.sendgrid.net" => &["s1", "s2"],
        _ => &[],
    }
}

fn sender_domain(from: &str) -> Option<String> {
    let mailbox = from.parse::<lettre::message::Mailbox>().ok()?;
    let domain = mailbox
        .email
        .domain()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    open_compliance_email_domain::email_domain::records::domain_valid(&domain).then_some(domain)
}

#[utoipa::path(
    post,
    path = "/api/email-settings/test",
    operation_id = "testEmailSettings",
    request_body = EmailRelayInput,
    responses(
        (status = 200, description = "Whether a test email reached the relay for the signed-in administrator's address, and the SPF, DMARC and DKIM records of the sender's domain. Nothing is saved", body = EmailTestResult),
        (status = 400, description = "A value is missing or invalid, or a password is needed", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "The Administrator permissions are required, or the request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable on a server that hosts several workspaces", body = ApiError),
        (status = 409, description = "The environment sets email, or this server cannot change it", body = ApiError),
        (status = 429, description = "Ten test emails were sent in the last hour", body = ApiError)
    )
)]
pub async fn test(
    State(state): State<AppState>,
    headers: HeaderMap,
    resolver: Option<Extension<Arc<dyn DnsResolver>>>,
    payload: Result<Json<EmailRelayInput>, JsonRejection>,
) -> Result<Json<EmailTestResult>, AppError> {
    state.access.require_single_workspace()?;
    state.access.require_origin(&headers)?;
    require_changeable(&state)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    // Read what the test needs, then send with no transaction open.
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let saved = saved_row(&mut tx, &member.workspace_id, false).await?;
    let recipient = store::contact(&mut tx, &member.workspace_id, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?
        .flatten();
    let language = store::mail_language(&mut tx, &member.workspace_id, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?;
    let language = account_mail::language(language.as_deref().unwrap_or(UNTRANSLATED));
    tx.rollback().await.map_err(errors::database_unavailable)?;
    let checked = check(input, saved.as_ref())?;
    let domain = sender_domain(&checked.from).ok_or_else(errors::invalid)?;
    // Without an address nothing is sent, so the allowance is not spent.
    if recipient.is_some() && !admit_test(&member.workspace_id) {
        return Err(AppError::too_many_requests(ErrorCode::RateLimited));
    }
    let smtp = Smtp {
        credentials: checked.username.clone().zip(checked.password.clone()),
        host: checked.host.clone(),
        port: checked.port,
        security: checked.security,
        from: checked.from.clone(),
        from_app: true,
    };
    let send = async {
        let Some(to) = recipient.as_deref() else {
            return Err(Failure::NoContactAddress);
        };
        let words = notice_mail::words(language);
        transport::send_email(
            &smtp,
            to,
            language,
            Email {
                subject: words.relay_subject.clone(),
                text: words.relay_body.clone(),
                page: Page {
                    heading: words.relay_subject.clone(),
                    paragraphs: vec![words.relay_body.clone()],
                    ..Page::default()
                },
                logo: None,
            },
            None,
        )
        .await
        .result
    };
    let records = async {
        match &resolver {
            Some(Extension(resolver)) => {
                read_sender(resolver.as_ref(), &domain, known_selectors(&checked.host)).await
            }
            None => Vec::new(),
        }
    };
    let (sent, records) = join(send, records).await;
    Ok(Json(EmailTestResult {
        access: member,
        sent: sent.is_ok(),
        failure: sent.err().map(Failure::as_str),
        recipient,
        domain,
        records: records
            .into_iter()
            .map(|record| SenderDomainRecord {
                record: record.record,
                outcome: record.outcome,
            })
            .collect(),
    }))
}
