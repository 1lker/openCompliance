//! A forgotten password, reset by email, on a server that can send email.
//!
//! A member who no longer knows their password asks for a link at the address they sign in
//! with. The link alone changes nothing: whoever opens it also owes the member's second step, a
//! code from their authenticator app or one of their recovery codes, exactly as a sign-in does.
//! So a mailbox somebody else reads is not enough to take the account, and the second step is
//! never skipped. A member who has lost the app and the recovery codes too asks an administrator
//! for a sign-in link, which replaces all of it (`start` in the parent module).

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
};
use open_compliance_core::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, LocalMethod, ended::AccessEndedRefusal},
    account_mail,
    email_page::{Drawing, Email, Link, Page},
    errors, mail_language_sql,
    outbound_mail::Mailer,
    server_secret::EncryptionSecret,
    signin_throttle::{PeerAddr, SignInThrottle},
    workspace_logo::{self, PrintLogo},
};
use serde::Deserialize;
use utoipa::ToSchema;

use super::{
    Attempt, Counted, SIGN_IN_CHECKS, STEP_TRIES, acceptable_password, factors, guessable, held,
    in_turn, member_target, offered, record_limit, refused, second_step, unavailable,
};

/// How long a reset link works. The same number is in the table's default and in the email.
const LINK_MINUTES: u32 = 30;

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordResetRequest {
    /// The work email the member signs in with.
    #[schema(max_length = 254)]
    email: String,
}

/// Asks for a reset link. The answer is the same, after the same work, whether a member signs
/// in with the email or not: the link is looked up and sent after the answer has gone. One
/// address asks for a few links in a quarter of an hour. A member is sent a few in a quarter of
/// an hour and in a day, whoever asks: past that nothing more is sent and the last link stays,
/// so nobody fills a member's mailbox or keeps replacing the link before the member uses it.
#[utoipa::path(
    post, path = "/api/sign-in/reset", operation_id = "requestPasswordReset",
    request_body = PasswordResetRequest,
    responses(
        (status = 202, description = "Taken. A member who signs in with this email and a password is sent a link that works once, for 30 minutes, unless three were made for them in the current fifteen-minute window or ten in the current day-long one (each window starts with its first link); anybody else is sent nothing"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Password reset by email is unavailable: the server signs in another way or cannot send email", body = ApiError),
        (status = 429, description = "Too many reset links asked for from this address; Retry-After says when to try again", body = ApiError)
    )
)]
pub async fn request(
    State(state): State<AppState>,
    mailer: Option<Extension<Mailer>>,
    throttle: Option<Extension<SignInThrottle>>,
    peer: PeerAddr,
    headers: HeaderMap,
    payload: Result<Json<PasswordResetRequest>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    state.access.require_private_mode()?;
    let Some(Extension(mailer)) = mailer.filter(|_| offered(&state)) else {
        return Err(errors::not_found());
    };
    state.access.require_origin(&headers)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let email = input.email.trim().to_lowercase();
    if email.is_empty() || email.len() > open_compliance_core::limits::EMAIL_MAX {
        return Err(errors::invalid());
    }
    // Counted before anything is read or awaited, for every email alike.
    let throttle = throttle.map(|Extension(throttle)| throttle);
    if let Some(throttle) = throttle.as_ref() {
        throttle.admit_password_reset(throttle.source_ip(peer, &headers))?;
    }
    // The answer does not wait for the lookup or the mail server, so how long it takes says
    // nothing about whether the email is a member's.
    tokio::spawn(async move {
        if let Err(failure) = send_link(&state, &mailer, throttle.as_ref(), &email).await {
            tracing::warn!(
                failure = failure.code().as_str(),
                "a password reset link was not sent"
            );
        }
    });
    Ok(StatusCode::ACCEPTED)
}

#[derive(sqlx::FromRow)]
struct Recipient {
    workspace_id: String,
    member_id: String,
    contact_email: String,
    display_name: Option<String>,
    workspace_name: Option<String>,
    language: String,
}

/// Keeps a new link for the one member who signs in with `email` and a password, and emails it.
/// Only the link's digest is kept; a member's earlier link stops working.
async fn send_link(
    state: &AppState,
    mailer: &Mailer,
    throttle: Option<&SignInThrottle>,
    email: &str,
) -> Result<(), AppError> {
    let token = access::random_token().map_err(|_| unavailable())?;
    let digest = access::digest_token(&token).expect("Generated token is valid");
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    if !access::local_sign_in_is_current(&mut tx, &state.access).await? {
        return Ok(());
    }
    // The same members the password sign-in admits: an email two of them share resets neither.
    // The password is held as it is until the link is kept: a change, a removal or a
    // replacement waits and then ends the link, or went first and is what the link is made for.
    let mut recipients = sqlx::query_as::<_, Recipient>(concat!(
        "SELECT w.workspace_id, w.member_id, btrim(p.contact_email) AS contact_email,
                p.display_name, ws.display_name AS workspace_name,
                ",
        mail_language_sql!(),
        " AS language
         FROM member_passwords w
         JOIN effective_workspace_members m USING (workspace_id, member_id)
         JOIN workspace_member_profiles p USING (workspace_id, member_id)
         JOIN workspaces ws ON ws.id = w.workspace_id
         WHERE lower(btrim(p.contact_email)) = lower($1) AND p.deactivated_at IS NULL
           AND w.confirmed_at IS NOT NULL AND NOT ",
        saml_only!(),
        "
         ORDER BY w.workspace_id, w.member_id LIMIT 2
         FOR SHARE OF w"
    ))
    .bind(email)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let Some(recipient) = recipients.pop().filter(|_| recipients.is_empty()) else {
        return Ok(());
    };
    // A member who has been sent their share keeps the last link, and is sent no more.
    let counted = member_target(&recipient.workspace_id, &recipient.member_id);
    if throttle.is_some_and(|throttle| !throttle.admit_password_reset_mail(&counted)) {
        return Ok(());
    }
    // One link per member. It remembers the email it went to: a member whose email changes
    // before the link is used has no use for it.
    sqlx::query(
        "INSERT INTO password_resets (workspace_id, member_id, digest, email)
         VALUES ($1, $2, $3, lower($4))
         ON CONFLICT (workspace_id, member_id) DO UPDATE
         SET digest = EXCLUDED.digest, email = EXCLUDED.email, failures = 0,
             created_at = statement_timestamp(),
             expires_at = statement_timestamp() + interval '30 minutes'",
    )
    .bind(&recipient.workspace_id)
    .bind(&recipient.member_id)
    .bind(digest.as_slice())
    .bind(&recipient.contact_email)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    access::event(
        &mut tx,
        &recipient.workspace_id,
        &recipient.member_id,
        "password_reset_requested",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let logo = workspace_logo::load(&mut tx, &recipient.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    // The link is kept before the mail server is reached, with no transaction open.
    tx.commit().await.map_err(errors::database_unavailable)?;
    // Links that ran out are swept in a statement of their own, which waits for nothing: inside
    // the transaction above, two requests could each hold a row the other's link is about to
    // replace. A sweep that fails leaves them for the next one.
    sqlx::query(
        "DELETE FROM password_resets WHERE digest IN (
             SELECT digest FROM password_resets
             WHERE expires_at <= statement_timestamp() FOR UPDATE SKIP LOCKED)",
    )
    .execute(&state.pool)
    .await
    .ok();
    let logo = match logo {
        Some(stored) => stored.print().await,
        None => None,
    };
    let link = format!(
        "{}/#reset={token}",
        state.access.origin().trim_end_matches('/')
    );
    let email = message(&recipient, &link, logo);
    mailer
        .send(
            &recipient.contact_email,
            account_mail::language(&recipient.language),
            email,
        )
        .await
        .map_err(|_| AppError::bad_gateway(ErrorCode::InvitationEmailFailed))
}

/// The email; the link is its only way in.
fn message(recipient: &Recipient, link: &str, logo: Option<PrintLogo>) -> Email {
    let words = account_mail::words(&recipient.language);
    let place = words.place(recipient.workspace_name.as_deref());
    let minutes = LINK_MINUTES.to_string();
    let workspace = recipient
        .workspace_name
        .as_deref()
        .unwrap_or(account_mail::PRODUCT);
    let values = [
        ("place", &*place),
        ("workspace", workspace),
        ("minutes", &minutes),
        ("link", link),
    ];
    Email {
        subject: account_mail::fill(&words.reset_subject, &values),
        text: words.greeting(recipient.display_name.as_deref())
            + &account_mail::fill(&words.reset_body, &values),
        page: Page {
            drawing: Drawing::Key,
            heading: words.page.reset_heading.clone(),
            paragraphs: vec![account_mail::fill(&words.page.reset_text, &values)],
            button: Some(Link::new(&words.page.reset_button, link)),
            note: Some(account_mail::fill(&words.page.reset_note, &values)),
            why: Some(words.page.reset_why.clone()),
            from: recipient.workspace_name.clone(),
            ..Page::default()
        },
        logo,
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordReset {
    /// The one-time code of the reset link.
    #[schema(min_length = 64, max_length = 64, pattern = "^[0-9a-f]{64}$")]
    token: String,
    /// The new password. At least 12 characters.
    #[schema(min_length = 12, max_length = 256)]
    password: String,
    /// The six digits the authenticator app shows now.
    #[serde(default)]
    #[schema(required = false, min_length = 6, max_length = 6)]
    code: Option<String>,
    /// One of the member's unused recovery codes, in place of `code`.
    #[serde(default)]
    #[schema(required = false, max_length = 32)]
    recovery_code: Option<String>,
}

/// The link's answer when it is not one that works: never issued, used, replaced, run out, or
/// its member no longer signs in with the email it went to.
fn link_gone() -> AppError {
    errors::not_found()
}

/// Where the one new password being hashed for a member's reset is kept under way.
fn reset_under_way(workspace: &str, member: &str) -> Counted {
    Counted::one(workspace, &format!("reset:{member}"))
}

/// Where wrong second steps on a member's reset links are counted: apart from their sign-ins,
/// so somebody who reads the member's mailbox but does not know the password cannot use up the
/// second steps of the member's own sign-in and keep them out.
fn reset_step_count(workspace: &str, member: &str) -> Counted {
    Counted::one(workspace, &format!("reset-step:{member}"))
}

/// A link that works, for a member who still signs in with a password at the email it went to.
/// The rest of a query on the link `r`; the profile is `p`, as `saml_only!` expects.
macro_rules! link_works {
    () => {
        concat!(
            "FROM password_resets r
             JOIN workspace_member_profiles p USING (workspace_id, member_id)
             JOIN effective_workspace_members m USING (workspace_id, member_id)
             WHERE r.digest = $1 AND r.expires_at > statement_timestamp()
               AND p.deactivated_at IS NULL AND lower(btrim(p.contact_email)) = r.email
               AND NOT ",
            saml_only!()
        )
    };
}

/// Sets a new password for the member a reset link belongs to, once they have also given their
/// second step, and signs them in. The authenticator app, the recovery codes and the passkeys
/// stay; every other session of the member ends. Five wrong second steps end the link, and they
/// are counted per member across links, apart from the second steps of the member's sign-ins.
#[utoipa::path(
    post, path = "/api/sign-in/reset/password", operation_id = "resetPassword",
    request_body = PasswordReset,
    responses(
        (status = 204, description = "The password changed, the member's other sessions ended and a session cookie is issued"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "`credentials_invalid`: the code is wrong or was used. `sign_in_required`: the workspace no longer signs this member in by password. Or the reviewer's audit access has ended: then the explanation is included and nothing changes", body = AccessEndedRefusal),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "The link no longer works: it was used, replaced by a newer one or has run out, the password it was made for was changed, or its member no longer signs in with a password at the email it went to. Or password sign-in is unavailable in this mode", body = ApiError),
        (status = 422, description = "`password_too_short`; `password_guessable`: a common password, or one made of the member's email, the workspace's name or the product's", body = ApiError),
        (status = 429, description = "Too many failed sign-in attempts, or the server is busy checking passwords; Retry-After says when to try again", body = ApiError),
        (status = 500, description = "The password could not be changed", body = ApiError)
    )
)]
pub async fn finish(
    State(state): State<AppState>,
    encryption: Option<Extension<Arc<EncryptionSecret>>>,
    throttle: Option<Extension<SignInThrottle>>,
    peer: PeerAddr,
    headers: HeaderMap,
    payload: Result<Json<PasswordReset>, JsonRejection>,
) -> Result<(StatusCode, HeaderMap), AppError> {
    state.access.require_private_mode()?;
    if !offered(&state) {
        return Err(errors::not_found());
    }
    state.access.require_origin(&headers)?;
    let attempt = Attempt::new(throttle, peer, &headers);
    attempt.admit_source()?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    if input.code.is_some() == input.recovery_code.is_some() {
        return Err(errors::invalid());
    }
    if !acceptable_password(&input.password) {
        return Err(errors::unprocessable(ErrorCode::PasswordTooShort));
    }
    let link = access::digest_token(&input.token).ok_or_else(link_gone)?;

    // Whose link it is, read before the password work so that work holds no connection, and
    // only for a link that works: one that does not costs no password work.
    let (workspace, member) = sqlx::query_as::<_, (String, String)>(concat!(
        "SELECT r.workspace_id, r.member_id ",
        link_works!()
    ))
    .bind(link.as_slice())
    .fetch_optional(&state.pool)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(link_gone)?;
    let counted = reset_step_count(&workspace, &member);
    attempt.admit(&counted)?;
    {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        guessable::refuse_guessable(&mut connection, &workspace, &member, &input.password).await?;
    }
    // One new password is hashed for a member at a time, in the sign-ins' line. Hashing proves
    // nothing, so nothing is counted for it: the second step below is what is counted.
    let under_way = attempt.begin(&state, &reset_under_way(&workspace, &member), true)?;
    under_way.answered();
    let password = input.password;
    let password = in_turn(&SIGN_IN_CHECKS, Some(&under_way), move || {
        factors::hash_password(&password)
    })
    .await?
    .ok_or_else(unavailable)?;
    drop(under_way);

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    if !access::local_sign_in_is_current(&mut tx, &state.access).await? {
        return Err(errors::not_found());
    }
    // The member's row first, as every sign-in holds it, then what depends on it.
    if !access::hold_membership(&mut tx, &workspace, &member).await? {
        return Err(link_gone());
    }
    let kept = held(&mut tx, &workspace, &member)
        .await?
        .filter(|kept| kept.confirmed);
    // The link is read again under the member's row, for a member who still signs in with a
    // password at the email it went to: a second request with the same link waits here and then
    // finds it gone.
    let pending: Option<(i16, String)> = sqlx::query_as(concat!(
        "SELECT r.failures, r.email ",
        link_works!(),
        " FOR UPDATE OF r"
    ))
    .bind(link.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let (Some(kept), Some((failures, email))) = (kept, pending) else {
        return Err(link_gone());
    };
    // Asked again now that the link is held, and a wrong code is counted before it is let go:
    // codes sent side by side take turns here and cannot get ahead of the count.
    attempt.admit(&counted)?;

    let stepped = second_step(
        &mut tx,
        encryption.as_ref().map(|Extension(secret)| secret.as_ref()),
        &workspace,
        &member,
        &kept,
        input.code.as_deref(),
        input.recovery_code.as_deref(),
    )
    .await?;
    let Some(stepped) = stepped else {
        // Counted and recorded before anything more is awaited, so a request given up now
        // cannot lose the count.
        if let Some(summary) = attempt.count(&counted, Some(member_target(&workspace, &member))) {
            record_limit(&state, summary);
        }
        // The wrong try is kept, so five of them end this link.
        let keep_the_try = if failures + 1 >= STEP_TRIES {
            "DELETE FROM password_resets WHERE digest = $1"
        } else {
            "UPDATE password_resets SET failures = failures + 1 WHERE digest = $1"
        };
        sqlx::query(keep_the_try)
            .bind(link.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Err(refused());
    };

    // The link and any password step under way go with the password they were made for.
    sqlx::query(
        "UPDATE member_passwords
         SET password_hash = $3, password_salt = $4, memory_kib = $5, passes = $6, lanes = $7,
             totp_last_step = $8, password_changed_at = statement_timestamp()
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&workspace)
    .bind(&member)
    .bind(&password.hash)
    .bind(&password.salt)
    .bind(i32::try_from(password.memory_kib).unwrap_or(i32::MAX))
    .bind(i32::try_from(password.passes).unwrap_or(i32::MAX))
    .bind(i32::try_from(password.lanes).unwrap_or(i32::MAX))
    .bind(stepped.totp_step)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    for gone in [
        "DELETE FROM password_resets WHERE workspace_id = $1 AND member_id = $2",
        "DELETE FROM sign_in_challenges WHERE workspace_id = $1 AND member_id = $2",
    ] {
        sqlx::query(gone)
            .bind(&workspace)
            .bind(&member)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    }
    if stepped.used_recovery_code {
        access::event(&mut tx, &workspace, &member, "recovery_code_used", None)
            .await
            .map_err(errors::database_unavailable)?;
    }
    // Whoever knew the password that is now gone may still hold a session: all of the member's
    // sessions end. The one this browser may hold ends with its own record when the new one
    // opens.
    access::end_other_sessions(&mut tx, &state, &headers, &workspace, &member).await?;
    access::event(&mut tx, &workspace, &member, "password_reset", None)
        .await
        .map_err(errors::database_unavailable)?;
    let mut cookies = access::open_local_session(
        &mut tx,
        &state,
        &headers,
        &workspace,
        &member,
        LocalMethod::Password,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    attempt.succeeded(&counted);
    // The wrong passwords tried before the reset are behind the member now.
    attempt.succeeded(&attempt.password_count(&email));
    cookies.append(header::SET_COOKIE, state.access.sign_in_step_cookie("", 0));
    Ok((StatusCode::NO_CONTENT, cookies))
}
