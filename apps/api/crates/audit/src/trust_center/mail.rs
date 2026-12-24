//! One independent outbox entry per recipient. Claim a due message in a short transaction,
//! commit the token digest before sending, and never hold a database lock while calling SMTP.
use std::{sync::LazyLock, time::Duration};

use super::*;

#[derive(Deserialize)]
pub(super) struct MailCopy {
    pub(super) updates: String,
    confirm: String,
    instructions: String,
    ignore: String,
    unsubscribe: String,
    pub(super) access: AccessCopy,
}

/// The words of the email that carries an access link.
#[derive(Deserialize)]
pub(super) struct AccessCopy {
    pub(super) subject: String,
    pub(super) body: String,
    pub(super) replaced: String,
    pub(super) terms: String,
    pub(super) ignore: String,
}

/// The words of each language in the web catalogues, read once.
macro_rules! mail_copy {
    ($($name:ident = $language:literal;)+) => {$(
        pub(super) static $name: LazyLock<MailCopy> = LazyLock::new(|| {
            serde_json::from_str(include_str!(concat!(
                "../../../../../web/src/i18n/",
                $language,
                "/trust-mail.json"
            )))
            .expect(concat!("Trust Center messages in ", $language))
        });
    )+};
}

mail_copy! {
    ENGLISH = "en";
    TURKISH = "tr";
    GERMAN = "de";
    FRENCH = "fr";
    SPANISH = "es";
    ITALIAN = "it";
    BRAZILIAN_PORTUGUESE = "pt-BR";
    DUTCH = "nl";
    JAPANESE = "ja";
}

/// The words for a visitor's stored language, English when it has none.
pub(super) fn mail_words(language: &str) -> &'static MailCopy {
    match language {
        "tr" => &TURKISH,
        "de" => &GERMAN,
        "fr" => &FRENCH,
        "es" => &SPANISH,
        "it" => &ITALIAN,
        "pt-BR" => &BRAZILIAN_PORTUGUESE,
        "nl" => &DUTCH,
        "ja" => &JAPANESE,
        _ => &ENGLISH,
    }
}

#[derive(FromRow)]
struct Delivery {
    id: i64,
    workspace_id: String,
    language: String,
    email: String,
    site: String,
    title: Option<String>,
    body: Option<String>,
}

impl Delivery {
    fn message(&self, policy: &access::AccessPolicy, token: &str) -> (String, String) {
        let copy = mail_words(&self.language);
        let url = public_url(policy, &self.workspace_id);
        let site = &self.site;
        if let (Some(title), Some(body)) = (&self.title, &self.body) {
            (
                format!("{site} — {title}"),
                format!(
                    "{title}\n\n{body}\n\n{site}\n{url}\n\n{}\n{url}#unsubscribe={token}\n",
                    copy.unsubscribe
                ),
            )
        } else {
            (
                format!("{site} — {}", copy.confirm),
                format!(
                    "{site}\n\n{}\n\n{url}#confirm={token}\n\n{}\n",
                    copy.instructions, copy.ignore
                ),
            )
        }
    }
}

/// Deliver one message. A stalled worker's lease expires and another process can retry.
/// The digest comparison prevents an old completion from cancelling a newer request.
async fn deliver_one(state: &AppState, mailer: &Mailer) -> Result<bool, AppError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Ok(false);
    }
    let token =
        access::random_token().map_err(|_| AppError::internal(ErrorCode::EntropyUnavailable))?;
    let digest =
        access::digest_token(&token).ok_or(AppError::internal(ErrorCode::EntropyUnavailable))?;
    // SMTP may accept a message just before the worker loses its connection. Keep every
    // issued digest for the seven bounded attempts so the first email still works.
    let delivery: Option<Delivery> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH due AS (
            SELECT m.id, s.email, s.language, COALESCE(t.title, $1) AS site, u.title, u.body
            FROM trust_center_mail m
            JOIN trust_center_subscribers s ON (s.workspace_id, s.id) = (m.workspace_id, m.subscriber_id)
            LEFT JOIN trust_center_settings t ON t.workspace_id = m.workspace_id
            LEFT JOIN trust_center_updates u ON (u.workspace_id, u.id) = (m.workspace_id, m.update_id)
            WHERE m.next_attempt <= statement_timestamp() AND {}
              AND ((m.update_id IS NOT NULL AND s.confirmed_at IS NOT NULL)
                OR (m.update_id IS NULL AND s.confirmed_at IS NULL
                    AND s.requested_at > statement_timestamp() - interval '24 hours'))
            ORDER BY m.next_attempt, m.id LIMIT 1 FOR UPDATE OF m SKIP LOCKED
         )
         UPDATE trust_center_mail m
         SET attempts = attempts + 1, token_digests = array_append(token_digests, $2::bytea),
             next_attempt = CASE WHEN attempts < 6
                 THEN statement_timestamp() + interval '1 minute' * (1 << attempts) END
         FROM due WHERE m.id = due.id
         RETURNING m.id, m.workspace_id, due.language, due.email, due.site, due.title, due.body",
        super::is_public_sql("m.workspace_id")
    )))
    .bind(DEFAULT_TITLE)
    .bind(digest.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let logo = match &delivery {
        Some(delivery) => {
            open_compliance_core::workspace_logo::load(&mut tx, &delivery.workspace_id)
                .await
                .map_err(errors::database_unavailable)?
        }
        None => None,
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    let Some(delivery) = delivery else {
        return Ok(false);
    };
    let (subject, body) = delivery.message(&state.access, &token);
    // The workspace's logo, decoded with the transaction ended.
    let logo = match logo {
        Some(stored) => stored.print().await,
        None => None,
    };
    if mailer
        .send(&delivery.email, &delivery.language, subject, body, logo)
        .await
        .is_ok()
    {
        sqlx::query(
            "UPDATE trust_center_mail SET next_attempt = NULL WHERE id = $1 AND token_digests @> ARRAY[$2::bytea]",
        )
        .bind(delivery.id)
        .bind(digest.as_slice())
        .execute(&state.pool)
        .await
        .map_err(errors::database_unavailable)?;
    }
    Ok(true)
}

pub async fn run(state: AppState, mailer: Option<Mailer>) {
    let mut cleanup = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tokio::select! {
            _ = cleanup.tick() => {
                if sqlx::query(
                    "DELETE FROM trust_center_subscribers
                     WHERE confirmed_at IS NULL AND requested_at <= statement_timestamp() - interval '24 hours'",
                ).execute(&state.pool).await.is_err() {
                    tracing::warn!("Could not expire unconfirmed Trust Center subscriptions");
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(5)), if mailer.is_some() => {
                if let Some(mailer) = &mailer {
                    for _ in 0..50 {
                        match deliver_one(&state, mailer).await {
                            Ok(true) => (),
                            Ok(false) => break,
                            Err(_) => {
                                tracing::warn!("Could not process Trust Center mail");
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}
