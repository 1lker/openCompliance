//! One independent outbox entry per recipient. Claim a due message in a short transaction,
//! commit the token digest before sending, and never hold a database lock while calling SMTP.
use std::{sync::LazyLock, time::Duration};

use open_compliance_core::{
    email_page::{Email, Link, Page},
    outbound_mail::{MailFailure, OUTSIDE_RETRY_WAITS_MINUTES},
    workspace_logo::PrintLogo,
};

use super::*;

#[derive(Deserialize)]
pub(super) struct MailCopy {
    pub(super) updates: String,
    confirm: String,
    instructions: String,
    ignore: String,
    unsubscribe: String,
    request: RequestCopy,
    pub(super) access: AccessCopy,
    page: PageCopy,
}

/// The words of the subscription emails as pages.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PageCopy {
    confirm_text: String,
    confirm_button: String,
    confirm_note: String,
    update_button: String,
    update_why: String,
}

/// The words of the email that asks a visitor to confirm their document request.
#[derive(Deserialize)]
struct RequestCopy {
    confirm: String,
    instructions: String,
    text: String,
    button: String,
    note: String,
    ignore: String,
}

/// The words of the email that carries an access link.
#[derive(Deserialize)]
pub(super) struct AccessCopy {
    pub(super) subject: String,
    pub(super) body: String,
    pub(super) replaced: String,
    pub(super) terms: String,
    pub(super) ignore: String,
    pub(super) page: AccessPageCopy,
}

/// The words of the same email as a page.
#[derive(Deserialize)]
pub(super) struct AccessPageCopy {
    pub(super) heading: String,
    pub(super) text: String,
    pub(super) button: String,
    pub(super) note: String,
    pub(super) why: String,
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
    /// No attempt follows this one.
    is_last: bool,
}

impl Delivery {
    fn message(
        &self,
        policy: &access::AccessPolicy,
        token: &str,
        logo: Option<PrintLogo>,
    ) -> Email {
        let copy = mail_words(&self.language);
        let url = public_url(policy, &self.workspace_id);
        let site = &self.site;
        let fill =
            |template: &str| open_compliance_core::account_mail::fill(template, &[("site", site)]);
        if let (Some(title), Some(body)) = (&self.title, &self.body) {
            Email {
                subject: format!("{site} — {title}"),
                text: format!(
                    "{title}\n\n{body}\n\n{site}\n{url}\n\n{}\n{url}#unsubscribe={token}\n",
                    copy.unsubscribe
                ),
                page: Page {
                    heading: title.clone(),
                    paragraphs: body
                        .replace("\r\n", "\n")
                        .split("\n\n")
                        .map(|paragraph| paragraph.trim_matches('\n'))
                        .filter(|paragraph| !paragraph.trim().is_empty())
                        .map(str::to_owned)
                        .collect(),
                    prose: true,
                    button: Some(Link::new(&copy.page.update_button, &url)),
                    why: Some(fill(&copy.page.update_why)),
                    choices: vec![Link::new(
                        &copy.unsubscribe,
                        format!("{url}#unsubscribe={token}"),
                    )],
                    from: Some(site.clone()),
                    ..Page::default()
                },
                logo,
            }
        } else {
            let link = format!("{url}#confirm={token}");
            Email {
                subject: format!("{site} — {}", copy.confirm),
                text: format!(
                    "{site}\n\n{}\n\n{link}\n\n{}\n",
                    copy.instructions, copy.ignore
                ),
                page: Page {
                    heading: copy.confirm.clone(),
                    paragraphs: vec![fill(&copy.page.confirm_text)],
                    button: Some(Link::new(&copy.page.confirm_button, link)),
                    note: Some(copy.page.confirm_note.clone()),
                    why: Some(copy.ignore.clone()),
                    from: Some(site.clone()),
                    ..Page::default()
                },
                logo,
            }
        }
    }
}

/// The email that asks for the confirmation of a document request. The address is not proven yet, so
/// it repeats nothing the visitor wrote.
fn request_confirmation(language: &str, site: &str, link: &str, logo: Option<PrintLogo>) -> Email {
    let copy = &mail_words(language).request;
    let fill =
        |template: &str| open_compliance_core::account_mail::fill(template, &[("site", site)]);
    Email {
        subject: format!("{site} — {}", copy.confirm),
        text: format!(
            "{site}\n\n{}\n\n{link}\n\n{}\n",
            fill(&copy.instructions),
            copy.ignore
        ),
        page: Page {
            heading: copy.confirm.clone(),
            paragraphs: vec![fill(&copy.text)],
            button: Some(Link::new(&copy.button, link)),
            note: Some(copy.note.clone()),
            why: Some(copy.ignore.clone()),
            from: Some(site.to_owned()),
            ..Page::default()
        },
        logo,
    }
}

/// How long the last attempt to send a confirmation may run before the request goes to the team,
/// also when the server stopped during it.
const LAST_ATTEMPT_LEASE_MINUTES: i32 = 5;

/// Asks one visitor to confirm their document request, by the same rules as [`deliver_one`].
async fn confirm_one(state: &AppState, mailer: &Mailer) -> Result<bool, AppError> {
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
    let due: Option<(i64, String, String, String, String, bool)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "WITH due AS (
                SELECT r.workspace_id, r.id, COALESCE(t.title, $1) AS site
                FROM trust_center_unconfirmed_requests r
                LEFT JOIN trust_center_settings t ON t.workspace_id = r.workspace_id
                WHERE r.next_attempt <= statement_timestamp() AND r.attempts < $5 AND {}
                ORDER BY r.next_attempt, r.id LIMIT 1 FOR UPDATE OF r SKIP LOCKED
             )
             UPDATE trust_center_unconfirmed_requests r
             SET attempts = attempts + 1, token_digests = array_append(token_digests, $2::bytea),
                 next_attempt = statement_timestamp()
                     + make_interval(mins => coalesce(($4::integer[])[attempts + 1], $6))
             FROM due WHERE (r.workspace_id, r.id) = (due.workspace_id, due.id)
             RETURNING r.id, r.workspace_id, r.requester_email,
                 COALESCE(r.request->>'language', $3), due.site,
                 r.attempts >= $5 AS is_last",
            super::is_public_sql("r.workspace_id")
        )))
        .bind(DEFAULT_TITLE)
        .bind(digest.as_slice())
        .bind(open_compliance_core::outbound_mail::UNTRANSLATED)
        .bind(OUTSIDE_RETRY_WAITS_MINUTES.as_slice())
        .bind(access_requests::CONFIRMATION_ATTEMPTS)
        .bind(LAST_ATTEMPT_LEASE_MINUTES)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let Some((id, workspace, email, language, site, is_last)) = due else {
        return Ok(false);
    };
    let logo = open_compliance_core::workspace_logo::load(&mut tx, &workspace)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let logo = match logo {
        Some(stored) => stored.print().await,
        None => None,
    };
    let link = format!("{}#request={token}", public_url(&state.access, &workspace));
    let message = request_confirmation(&language, &site, &link, logo);
    let sent = mailer.send(&email, &language, message).await;
    if sent == Err(MailFailure::NotSent) && !is_last {
        return Ok(true);
    }
    if sent.is_err() {
        tracing::warn!(
            workspace = %workspace,
            "The confirmation of a Trust Center document request could not be sent, so the team gets the request unconfirmed"
        );
    }
    // The link is valid for 24 hours from its email, however late the relay took it. A request whose
    // email was given up is due at once for `access_requests::hand_over`.
    sqlx::query(
        "UPDATE trust_center_unconfirmed_requests
         SET next_attempt = CASE WHEN $3 THEN NULL ELSE statement_timestamp() END,
             attempts = CASE WHEN $3 THEN attempts ELSE $4 END,
             requested_at = CASE WHEN $3 THEN statement_timestamp() ELSE requested_at END
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(id)
    .bind(sent.is_ok())
    .bind(access_requests::CONFIRMATION_ATTEMPTS)
    .execute(&state.pool)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(true)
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
    // issued digest for the bounded attempts (the table holds seven) so the first email still works.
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
             next_attempt =
                 statement_timestamp() + make_interval(mins => ($3::integer[])[attempts + 1])
         FROM due WHERE m.id = due.id
         RETURNING m.id, m.workspace_id, due.language, due.email, due.site, due.title, due.body,
                   m.next_attempt IS NULL AS is_last",
        super::is_public_sql("m.workspace_id")
    )))
    .bind(DEFAULT_TITLE)
    .bind(digest.as_slice())
    .bind(OUTSIDE_RETRY_WAITS_MINUTES.as_slice())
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
    // The workspace's logo, decoded with the transaction ended.
    let logo = match logo {
        Some(stored) => stored.print().await,
        None => None,
    };
    let sent = mailer
        .send(
            &delivery.email,
            &delivery.language,
            delivery.message(&state.access, &token, logo),
        )
        .await;
    if sent == Err(MailFailure::NotSent) {
        if delivery.is_last {
            tracing::warn!(
                workspace = %delivery.workspace_id,
                mail = delivery.id,
                "A Trust Center email was given up after its last attempt"
            );
        }
        return Ok(true);
    }
    if sent.is_err() {
        tracing::warn!(
            workspace = %delivery.workspace_id,
            mail = delivery.id,
            "The mail server refused a Trust Center email, so it is not sent again"
        );
    }
    // A confirmation link is valid for 24 hours from its email, however late the relay took it.
    sqlx::query(
        "WITH ended AS (
             UPDATE trust_center_mail SET next_attempt = NULL
             WHERE id = $1 AND token_digests @> ARRAY[$2::bytea]
             RETURNING workspace_id, subscriber_id, update_id)
         UPDATE trust_center_subscribers s SET requested_at = statement_timestamp()
         FROM ended
         WHERE $3 AND ended.update_id IS NULL AND s.confirmed_at IS NULL
           AND (s.workspace_id, s.id) = (ended.workspace_id, ended.subscriber_id)",
    )
    .bind(delivery.id)
    .bind(digest.as_slice())
    .bind(sent.is_ok())
    .execute(&state.pool)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(true)
}

pub async fn run(state: AppState, mailer: Option<Mailer>) {
    let mut cleanup = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tokio::select! {
            _ = cleanup.tick() => {
                // First, so that a server that was off for long shows the team what it kept before
                // that expires.
                let handed_over = access_requests::hand_over_due(&state, mailer.is_some()).await;
                if handed_over.is_err() {
                    tracing::warn!("Could not look for unconfirmed Trust Center requests");
                }
                if sqlx::query(
                    "DELETE FROM trust_center_subscribers
                     WHERE confirmed_at IS NULL AND requested_at <= statement_timestamp() - interval '24 hours'",
                ).execute(&state.pool).await.is_err() {
                    tracing::warn!("Could not expire unconfirmed Trust Center subscriptions");
                }
                if sqlx::query(sqlx::AssertSqlSafe(format!(
                    // One whose email was never sent waits for the team, unless its page is hidden,
                    // but not for ever. One still being emailed is the mailer's. In a workspace
                    // whose requests could not be handed over, they wait longer for that; $4 names
                    // these, and is null, so that none matches, when that is not known. A copy for
                    // a restore drill never hands over, so there the usual limit holds.
                    "DELETE FROM trust_center_unconfirmed_requests u
                     WHERE u.requested_at <= statement_timestamp() - interval '24 hours'
                       AND (u.next_attempt IS NULL
                            OR u.requested_at <= statement_timestamp() - make_interval(days => $5)
                            OR (u.requested_at <= statement_timestamp() - make_interval(days => $3)
                                AND (({} AND u.workspace_id <> ALL($4))
                                     OR EXISTS (SELECT FROM installation_identity WHERE mode = 'drill')))
                            OR (u.requested_at <= statement_timestamp() - interval '5 days'
                                AND NOT {}))",
                    access_requests::UNSENT_SQL,
                    super::is_public_sql("u.workspace_id")
                )))
                .bind(mailer.is_some())
                .bind(access_requests::CONFIRMATION_ATTEMPTS)
                .bind(access_requests::KEPT_DAYS)
                .bind(handed_over.ok())
                .bind(access_requests::KEPT_DAYS_AT_MOST)
                .execute(&state.pool)
                .await
                .is_err()
                {
                    tracing::warn!("Could not expire unconfirmed Trust Center requests");
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(5)) => {
                if access_requests::hand_over_due(&state, mailer.is_some()).await.is_err() {
                    tracing::warn!("Could not look for unconfirmed Trust Center requests");
                }
                if let Some(mailer) = &mailer {
                    for _ in 0..50 {
                        let sent = async {
                            // Both are asked each time, so neither queue holds up the other.
                            let confirmed = confirm_one(&state, mailer).await?;
                            Ok::<_, AppError>(deliver_one(&state, mailer).await? || confirmed)
                        };
                        match sent.await {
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
