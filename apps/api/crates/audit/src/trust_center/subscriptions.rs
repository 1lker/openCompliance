//! Email ownership is proved by an expiring, single-use link. Visiting a link never writes.
//! Neither the public API nor the operator response reveals any subscriber address.
use super::*;
use crate::validation::{mailbox_spellings, valid_mailbox};

/// A language the Trust Center's emails are written in.
#[derive(Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub(super) enum SubscriptionLanguage {
    En,
    Tr,
    De,
    Fr,
    Es,
    It,
    #[serde(rename = "pt-BR")]
    PtBr,
    Nl,
    Ja,
}

impl SubscriptionLanguage {
    /// The code the database keeps and the message catalogues go by.
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Tr => "tr",
            Self::De => "de",
            Self::Fr => "fr",
            Self::Es => "es",
            Self::It => "it",
            Self::PtBr => "pt-BR",
            Self::Nl => "nl",
            Self::Ja => "ja",
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustCenterSubscription {
    email: String,
    language: SubscriptionLanguage,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionToken {
    token: String,
}

#[utoipa::path(
    post, path = "/api/public/trust-center/{slug}/subscriptions", operation_id = "subscribeToTrustCenter",
    params(("slug" = String, Path, description = "Trust Center workspace slug")),
    request_body = TrustCenterSubscription,
    responses(
        (status = 202, description = "Request accepted, including repeat requests"),
        (status = 400, description = "Invalid address or language", body = ApiError),
        (status = 404, description = "Trust Center not found", body = ApiError),
        (status = 429, description = "Too many requests arrived at this workspace in the last hour, or came from this address in the last hour or day", body = ApiError),
        (status = 503, description = "Outgoing email is not configured", body = ApiError)
    )
)]
pub async fn subscribe(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    mailer: Option<Extension<Mailer>>,
    visitor: Visitor,
    payload: Result<Json<TrustCenterSubscription>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let Json(input) = payload.map_err(|_| invalid())?;
    let email = valid_mailbox(&input.email).ok_or_else(invalid)?;
    let mut tx = public_intake(&state, &slug).await?;
    limit_intake(&mut tx, &slug, IntakeForm::Subscription, &visitor).await?;
    if mailer.is_none() {
        return Err(AppError::service_unavailable(ErrorCode::AccessUnavailable));
    }
    if is_blocked(&mut tx, &slug, &email).await? {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(StatusCode::ACCEPTED);
    }
    let asked: Vec<(String, i32)> = sqlx::query_as(
        "SELECT email, confirmations_sent FROM trust_center_subscribers
         WHERE workspace_id = $1 AND confirmed_at IS NULL",
    )
    .bind(&slug)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mailbox = mailbox_key(&email);
    let sent: usize = asked
        .iter()
        .filter(|(asked, _)| mailbox_key(asked) == mailbox)
        .map(|(_, sent)| usize::try_from(*sent).unwrap_or_default())
        .sum();
    if sent >= access_requests::MAX_UNCONFIRMED_MAILS {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(StatusCode::ACCEPTED);
    }
    // The address keeps the spelling it was first stored in, so nobody stands in the list twice.
    let stored: Option<String> = sqlx::query_scalar(
        "SELECT email FROM trust_center_subscribers
         WHERE workspace_id = $1 AND lower(email)
               = ANY(SELECT lower(spelling) FROM unnest($2::text[]) spelling)
         ORDER BY confirmed_at, id LIMIT 1",
    )
    .bind(&slug)
    .bind(mailbox_spellings(&email))
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let email = stored.unwrap_or(email);
    // A repeat request cannot change an active subscription or continually invalidate links.
    // Renewing a pending request discards its old confirmation and creates a fresh one, a few times
    // at most, so the form cannot fill a stranger's mailbox.
    let pending: Option<i64> = sqlx::query_scalar(
        "INSERT INTO trust_center_subscribers AS s (workspace_id, email, language)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id, lower(email)) DO UPDATE SET
             language = EXCLUDED.language, requested_at = statement_timestamp(),
             confirmations_sent = s.confirmations_sent + 1
         WHERE s.confirmed_at IS NULL AND s.requested_at < statement_timestamp() - interval '15 minutes'
         RETURNING id",
    )
    .bind(&slug)
    .bind(email)
    .bind(input.language.code())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    if let Some(id) = pending {
        sqlx::query(
            "INSERT INTO trust_center_mail (workspace_id, subscriber_id) VALUES ($1, $2)
             ON CONFLICT (workspace_id, subscriber_id, update_id) DO UPDATE SET
                 token_digests = '{}', next_attempt = statement_timestamp(), attempts = 0",
        )
        .bind(&slug)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::ACCEPTED)
}

fn token_digest(
    state: &AppState,
    slug: &str,
    payload: Result<Json<SubscriptionToken>, JsonRejection>,
) -> Result<[u8; 32], AppError> {
    state.access.require_private_mode()?;
    if !valid_id(slug) || slug == access::DEMO_WORKSPACE {
        return Err(not_found());
    }
    let Json(input) = payload.map_err(|_| invalid())?;
    access::digest_token(&input.token).ok_or_else(not_found)
}

#[utoipa::path(
    post, path = "/api/public/trust-center/{slug}/subscriptions/confirm",
    operation_id = "confirmTrustCenterSubscription",
    params(("slug" = String, Path, description = "Trust Center workspace slug")),
    request_body = SubscriptionToken,
    responses(
        (status = 204, description = "Email address confirmed"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 404, description = "Unknown, expired or used link", body = ApiError)
    )
)]
pub async fn confirm(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    payload: Result<Json<SubscriptionToken>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let digest = token_digest(&state, &slug, payload)?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    if !is_visible(&mut tx, &slug).await? {
        return Err(not_found());
    }
    let id: i64 = sqlx::query_scalar(
        "UPDATE trust_center_subscribers s SET confirmed_at = statement_timestamp()
         FROM trust_center_mail m
         WHERE s.workspace_id = $1 AND s.confirmed_at IS NULL
           AND s.requested_at > statement_timestamp() - interval '24 hours'
           AND m.workspace_id = s.workspace_id AND m.subscriber_id = s.id
           AND m.update_id IS NULL AND m.token_digests @> ARRAY[$2::bytea]
         RETURNING m.id",
    )
    .bind(&slug)
    .bind(digest.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let deleted = sqlx::query(
        "DELETE FROM trust_center_mail WHERE id = $1 AND token_digests @> ARRAY[$2::bytea]",
    )
    .bind(id)
    .bind(digest.as_slice())
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if deleted.rows_affected() != 1 {
        return Err(not_found());
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post, path = "/api/public/trust-center/{slug}/subscriptions/unsubscribe",
    operation_id = "unsubscribeFromTrustCenter",
    params(("slug" = String, Path, description = "Trust Center workspace slug")),
    request_body = SubscriptionToken,
    responses(
        (status = 204, description = "Address, tokens and queued mail removed"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 404, description = "Unknown link", body = ApiError)
    )
)]
pub async fn unsubscribe(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    payload: Result<Json<SubscriptionToken>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    // A previously delivered link still works if the operator hides the page or removes SMTP.
    let digest = token_digest(&state, &slug, payload)?;
    let result = sqlx::query(
        "DELETE FROM trust_center_subscribers s USING trust_center_mail m
         WHERE s.workspace_id = $1 AND s.confirmed_at IS NOT NULL
           AND m.workspace_id = s.workspace_id AND m.subscriber_id = s.id
           AND m.update_id IS NOT NULL AND m.token_digests @> ARRAY[$2::bytea]",
    )
    .bind(&slug)
    .bind(digest.as_slice())
    .execute(&state.pool)
    .await
    .map_err(errors::database_unavailable)?;
    if result.rows_affected() != 1 {
        return Err(not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}
