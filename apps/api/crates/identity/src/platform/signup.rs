//! Registration is deliberately blind to the customer directory until after the HTTP
//! exchange. Only the background worker may turn a verified mailbox into an application.
use super::{CompanyRequest, db, invite, mailbox, name, unavailable};
use crate::{AppError, AppState, access, errors};
use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use open_compliance_core::route_guard::ADMINISTER;
use open_compliance_core::{
    account_mail,
    email_page::{Email, Link, Page},
    outbound_mail::{Mailer, UNTRANSLATED},
    signin_throttle::{PeerAddr, SignInThrottle},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use utoipa::ToSchema;

const MAIL_WINDOW_SECONDS: i32 = 60 * 60;
const WORK_BATCH: usize = 16;
const CONFIRMATION_MINUTES: i32 = 15;

/// Tell the operator that registrations are being turned away, at most once a minute so
/// a flood cannot fill the log. The line names no applicant.
fn warn_limit_reached(limit: u32) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let last = LAST.load(Ordering::Relaxed);
    if now >= last.saturating_add(60)
        && LAST
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        tracing::warn!(
            limit_per_hour = limit,
            "Registration confirmation email limit reached. New registrations are refused until earlier sends leave the one-hour window"
        );
    }
}

/// Serialize quota reservations, not delivery. A failed transaction releases its
/// reservation. SMTP failures count against the budget to bound outbound attempts.
async fn reserve_confirmation(conn: &mut PgConnection, limit: u32) -> Result<(), AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock(133703,0)")
        .execute(&mut *conn)
        .await
        .map_err(db)?;
    sqlx::query(
        "DELETE FROM signup_confirmation_mail
        WHERE reserved_at<=statement_timestamp()-make_interval(secs=>$1::int)",
    )
    .bind(MAIL_WINDOW_SECONDS)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    // Selecting the Nth most recent send also handles an operator lowering the cap.
    let wait = sqlx::query_scalar::<_, i64>(
        "SELECT greatest(1,ceil(extract(epoch FROM
            reserved_at + make_interval(secs=>$1::int) - statement_timestamp()))::bigint)
        FROM signup_confirmation_mail ORDER BY reserved_at DESC OFFSET $2 LIMIT 1",
    )
    .bind(MAIL_WINDOW_SECONDS)
    .bind(i64::from(limit) - 1)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db)?;
    if let Some(seconds) = wait {
        warn_limit_reached(limit);
        return Err(access::ended::rate_limited_error(seconds as u64));
    }
    sqlx::query("INSERT INTO signup_confirmation_mail DEFAULT VALUES")
        .execute(conn)
        .await
        .map_err(db)?;
    Ok(())
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CompanySignup {
    company: String,
    name: String,
    email: String,
    /// The language the page is read in, such as `pt-BR`. English when it is missing or has no emails.
    #[serde(default)]
    #[schema(max_length = 16)]
    language: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CompanyConfirmation {
    token: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompanySignupPolicy {
    approval_required: bool,
}

#[utoipa::path(get,path="/api/signup",operation_id="companySignupPolicy",responses((status=200,body=CompanySignupPolicy),(status=404,description="Registration disabled"),(status=429,description="Request limit reached")))]
pub async fn policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: PeerAddr,
    Extension(throttle): Extension<SignInThrottle>,
) -> Result<Json<CompanySignupPolicy>, AppError> {
    throttle.admit_signup_policy(throttle.source_ip(peer, &headers))?;
    Ok(Json(CompanySignupPolicy {
        approval_required: state.access.signup_approval,
    }))
}

#[utoipa::path(post,path="/api/signup",operation_id="submitCompanySignup",request_body=CompanySignup,responses(
    (status=202,description="Check your email"),(status=400,description="Invalid contact information"),
    (status=403,description="Incorrect origin"),(status=404,description="Registration disabled"),
    (status=429,description="Request limit reached"),(status=500,description="Delivery unavailable")))]
pub async fn submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: PeerAddr,
    Extension(throttle): Extension<SignInThrottle>,
    mailer: Option<Extension<Mailer>>,
    body: Result<Json<CompanySignup>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    state.access.require_origin(&headers)?;
    let source = throttle.source_ip(peer, &headers);
    throttle.admit_signup_source(source, false)?;
    let Json(input) = body.map_err(|_| errors::invalid())?;
    let email = mailbox(&input.email)?;
    let company = name(&input.company)?;
    let administrator = name(&input.name)?;
    let language = account_mail::language(input.language.as_deref().unwrap_or(UNTRANSLATED));
    throttle.admit_signup_email(source, &email, false)?;
    let mailer = mailer.ok_or_else(unavailable)?.0;
    let id = access::random_token().map_err(|_| unavailable())?;
    let token = access::random_token().map_err(|_| unavailable())?;
    let digest = access::digest_token(&token).ok_or_else(unavailable)?;
    let mut tx = state.pool.begin().await.map_err(db)?;
    reserve_confirmation(&mut tx, state.access.signup_mail_per_hour).await?;
    // Neither the response nor the email discloses whether the company or person is known.
    sqlx::query(
        "INSERT INTO company_signup_requests
        (id,company,administrator,email,confirmation_digest,expires_at,requires_approval,language)
        VALUES ($1,$2,$3,$4,$5,statement_timestamp()+make_interval(mins=>$7),$6,$8)",
    )
    .bind(&id)
    .bind(company)
    .bind(administrator)
    .bind(&email)
    .bind(digest.as_slice())
    .bind(state.access.signup_approval)
    .bind(CONFIRMATION_MINUTES)
    .bind(language)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)?;
    let words = account_mail::words(language);
    let link = format!("{}/signup#confirm={token}", state.access.origin());
    let minutes = CONFIRMATION_MINUTES.to_string();
    let values = [("minutes", &*minutes), ("link", &*link)];
    let message = Email {
        subject: words.confirm_subject.clone(),
        text: account_mail::fill(&words.confirm_body, &values),
        page: Page {
            heading: words.confirm_subject.clone(),
            paragraphs: vec![words.page.confirm_text.clone()],
            button: Some(Link::new(&words.page.confirm_button, &link)),
            note: Some(account_mail::fill(&words.page.confirm_note, &values)),
            why: Some(words.page.confirm_why.clone()),
            ..Page::default()
        },
        logo: None,
    };
    if mailer.send(&email, language, message).await.is_err() {
        sqlx::query("DELETE FROM company_signup_requests WHERE id=$1 AND verified_at IS NULL")
            .bind(id)
            .execute(&state.pool)
            .await
            .map_err(db)?;
        return Err(unavailable());
    }
    Ok(StatusCode::ACCEPTED)
}

#[utoipa::path(post,path="/api/signup/confirm",operation_id="confirmCompanySignup",request_body=CompanyConfirmation,responses(
    (status=202,description="Confirmation received"),(status=400,description="Invalid, expired or consumed link"),
    (status=403,description="Incorrect origin"),(status=404,description="Registration disabled"),
    (status=429,description="Request limit reached")))]
pub async fn confirm(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: PeerAddr,
    Extension(throttle): Extension<SignInThrottle>,
    body: Result<Json<CompanyConfirmation>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    state.access.require_origin(&headers)?;
    let source = throttle.source_ip(peer, &headers);
    throttle.admit_signup_source(source, true)?;
    let Json(input) = body.map_err(|_| errors::invalid())?;
    let digest = access::digest_token(&input.token).ok_or_else(errors::invalid)?;
    // A single update consumes the challenge even on simultaneous submissions. A switch
    // from approval to open must never promote an application that required review.
    let mut tx = state.pool.begin().await.map_err(db)?;
    let Some(email) = sqlx::query_scalar::<_, String>(
        "UPDATE company_signup_requests SET verified_at=statement_timestamp(),
        expires_at=statement_timestamp()+interval '24 hours'
        WHERE confirmation_digest=$1 AND verified_at IS NULL AND confirmed_at IS NULL
        AND expires_at>statement_timestamp() AND requires_approval=$2 RETURNING email",
    )
    .bind(digest.as_slice())
    .bind(state.access.signup_approval)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?
    else {
        // A submission that waited for another one still holds the row it did not change. Dropping
        // the transaction would free it only later, and the worker skips a locked request.
        tx.rollback().await.map_err(db)?;
        return Err(errors::invalid());
    };
    throttle.admit_signup_email(source, &email, true)?;
    tx.commit().await.map_err(db)?;
    Ok(StatusCode::ACCEPTED)
}

// Use the confirmed address exactly, including any plus tag. Throttle aliases
// are not evidence that two registration addresses belong to the same person.
//
// Only an address this deployment itself verified can withhold a workspace: the
// address a redeemed registration invitation was mailed to, kept on the workspace,
// or another confirmed request. Any workspace administrator can write the member
// directory, so a match there (`advisory`) only informs the operator's decision.
async fn duplicate(
    conn: &mut PgConnection,
    request: &CompanyRequest,
    advisory: bool,
) -> Result<bool, AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock(133701,hashtext(lower($1)))")
        .bind(&request.email)
        .execute(&mut *conn)
        .await
        .map_err(db)?;
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (
            SELECT 1 FROM workspaces w
            JOIN workspace_lifecycle l ON l.workspace_id=w.id
            JOIN workspace_members m ON m.workspace_id=w.id AND m.member_id=w.signup_member_id
            JOIN workspace_member_profiles p
              ON p.workspace_id=m.workspace_id AND p.member_id=m.member_id
            WHERE lower(w.signup_email)=lower($1) AND l.suspended_at IS NULL
              AND p.deactivated_at IS NULL AND m.first_signed_in_at IS NOT NULL
        ) OR EXISTS (
            SELECT 1 FROM company_signup_requests WHERE lower(email)=lower($1)
              AND id<>$2 AND confirmed_at IS NOT NULL AND expires_at>statement_timestamp()
        ) OR ($3 AND EXISTS (
            SELECT 1 FROM workspace_member_profiles p
            JOIN workspace_members m USING (workspace_id,member_id)
            JOIN workspace_lifecycle l USING (workspace_id)
            WHERE lower(btrim(p.contact_email))=lower($1)
              AND p.deactivated_at IS NULL AND l.suspended_at IS NULL
              AND m.first_signed_in_at IS NOT NULL AND {}
        ))",
        ADMINISTER.member_sql("m")
    )))
    .bind(&request.email)
    .bind(&request.id)
    .bind(advisory)
    .fetch_one(conn)
    .await
    .map_err(db)
}

// The notice goes only to the verified mailbox. Never include another workspace's
// details. If SMTP is unavailable, the committed row remains a notice, not a signup.
async fn notify_duplicate(
    state: &AppState,
    mailer: &Mailer,
    request: &CompanyRequest,
) -> Result<(), AppError> {
    let words = account_mail::words(&request.language);
    if mailer
        .send(
            &request.email,
            account_mail::language(&request.language),
            Email {
                subject: words.registered_subject.clone(),
                text: words.registered_body.clone(),
                page: Page {
                    heading: words.registered_subject.clone(),
                    paragraphs: vec![words.registered_body.clone()],
                    ..Page::default()
                },
                logo: None,
            },
        )
        .await
        .is_ok()
    {
        sqlx::query("DELETE FROM company_signup_requests WHERE id=$1 AND notice_pending")
            .bind(&request.id)
            .execute(&state.pool)
            .await
            .map_err(db)?;
    } else {
        tracing::warn!("Registration notice deferred");
    }
    Ok(())
}

async fn process(state: &AppState, mailer: &Mailer) -> Result<bool, AppError> {
    let mut tx = state.pool.begin().await.map_err(db)?;
    // With approval nothing is mailed here: the request only reaches the operator's list.
    if !state.access.signup_approval
        && open_compliance_core::installation_identity::is_paused_held(&mut tx)
            .await
            .map_err(db)?
    {
        return Ok(false);
    }
    let Some(request) = sqlx::query_as::<_, CompanyRequest>(
        "SELECT id,company,administrator,email,expires_at,confirmed_at,possible_duplicate,language FROM company_signup_requests
         WHERE verified_at IS NOT NULL AND confirmed_at IS NULL AND requires_approval=$1
         AND expires_at>statement_timestamp() AND retry_at<=statement_timestamp()
         ORDER BY retry_at,id LIMIT 1 FOR UPDATE SKIP LOCKED",
    )
    .bind(state.access.signup_approval)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?
    else {
        return Ok(false);
    };
    let id = request.id.clone();
    let repeated = request.possible_duplicate
        || duplicate(&mut tx, &request, state.access.signup_approval).await?;
    if state.access.signup_approval {
        sqlx::query(
            "UPDATE company_signup_requests SET confirmed_at=verified_at,confirmation_digest=NULL,
             expires_at=verified_at+interval '7 days',possible_duplicate=$2 WHERE id=$1",
        )
        .bind(&id)
        .bind(repeated)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    } else if repeated {
        sqlx::query(
            "UPDATE company_signup_requests SET possible_duplicate=true,notice_pending=true,
            retry_at=statement_timestamp()+interval '5 minutes' WHERE id=$1",
        )
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        notify_duplicate(state, mailer, &request).await?;
        return Ok(true);
    } else {
        use sqlx::Acquire;
        let mut attempt = tx.begin().await.map_err(db)?;
        let delivery = match invite(&mut attempt, state, request).await {
            Ok(delivery) => delivery,
            Err(_) => {
                attempt.rollback().await.map_err(db)?;
                sqlx::query("UPDATE company_signup_requests SET retry_at=statement_timestamp()+interval '5 minutes' WHERE id=$1")
                    .bind(&id).execute(&mut *tx).await.map_err(db)?;
                tx.commit().await.map_err(db)?;
                tracing::warn!("Workspace creation deferred");
                return Ok(true);
            }
        };
        attempt.commit().await.map_err(db)?;
        sqlx::query("DELETE FROM company_signup_requests WHERE id=$1")
            .bind(&id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        if delivery.send(state, mailer).await.is_err() {
            tracing::warn!("Workspace invitation deferred");
        }
        return Ok(true);
    }
    tx.commit().await.map_err(db)?;
    Ok(true)
}

/// Without approval, a confirmed request creates a workspace and mails its invitation, so it waits
/// while a copy is not confirmed yet. Keeps such requests past their 24 hours, and only the newest
/// of an address: nobody has an answer yet, so a person may have asked twice. A copy confirmed as a
/// drill never creates them, and there they expire.
async fn keep_held(pool: &sqlx::PgPool) -> Result<(), AppError> {
    const HELD: &str = "r.verified_at IS NOT NULL AND r.confirmed_at IS NULL
        AND NOT r.requires_approval AND NOT r.notice_pending
        AND EXISTS (SELECT 1 FROM installation_identity WHERE mode='unconfirmed')";
    // Confirming the copy waits for this lock, so it can't fall between the two statements.
    let mut tx = pool.begin().await.map_err(db)?;
    if !open_compliance_core::installation_identity::is_paused_held(&mut tx)
        .await
        .map_err(db)?
    {
        return Ok(());
    }
    for statement in [
        format!(
            "DELETE FROM company_signup_requests r WHERE {HELD} AND EXISTS (
                SELECT 1 FROM company_signup_requests n WHERE lower(n.email)=lower(r.email)
                AND n.verified_at IS NOT NULL AND n.confirmed_at IS NULL
                AND NOT n.requires_approval AND NOT n.notice_pending
                AND (n.verified_at,n.id)>(r.verified_at,r.id))"
        ),
        format!(
            "UPDATE company_signup_requests r SET expires_at=statement_timestamp()+interval '24 hours'
             WHERE {HELD} AND r.expires_at<statement_timestamp()+interval '23 hours'"
        ),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&mut *tx)
            .await
            .map_err(db)?;
    }
    tx.commit().await.map_err(db)
}

async fn sweep(state: &AppState, mailer: Option<&Mailer>) -> Result<(), AppError> {
    if !state.access.signup_approval && state.access.signup_enabled() {
        keep_held(&state.pool).await?;
    }
    sqlx::query("DELETE FROM company_signup_requests WHERE expires_at<=statement_timestamp()")
        .execute(&state.pool)
        .await
        .map_err(db)?;
    if state.access.signup_enabled()
        && let Some(mailer) = mailer
    {
        for _ in 0..WORK_BATCH {
            if !process(state, mailer).await? {
                break;
            }
        }
    }
    Ok(())
}

pub async fn run(state: AppState, mailer: Option<Mailer>) {
    loop {
        if sweep(&state, mailer.as_ref()).await.is_err() {
            tracing::error!("Company request processing failed");
        }
        tokio::time::sleep(Duration::from_secs(if state.access.signup_enabled() {
            2
        } else {
            60
        }))
        .await;
    }
}

#[cfg(any(test, feature = "test-support"))]
pub async fn process_pending(state: &AppState, mailer: &Mailer) {
    sweep(state, Some(mailer)).await.unwrap();
}
