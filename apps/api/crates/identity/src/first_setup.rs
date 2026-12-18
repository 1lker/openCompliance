//! Creating a deployment's first administrator in the browser.
//!
//! While no workspace has an administrator, the server writes a one-time setup code at each
//! start and prints the setup link with it on standard error, outside the redacting log
//! pipeline, the way the person who started the server reads it (`docker compose logs app`).
//! The `setup-link` command prints a new one. Whoever opens the link names the workspace and
//! themselves, and becomes its administrator: with access codes they are signed in at once, and
//! with identity sign-in their first sign-in links their account. The link then stops working,
//! and nothing is offered again while an administrator exists.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState,
    access::{self, DEMO_WORKSPACE, Role, WORKSPACE as EXAMPLE_WORKSPACE},
    capabilities::Preset,
    errors, limits,
    members::{
        store,
        types::{MemberError, NewMember, SignInMethod, SignInSetup},
    },
    validation,
};

/// The workspace the first administrator sets up; the self-hosting guide's commands name it too.
pub const SETUP_WORKSPACE: &str = "default";

/// The path of the setup link; the code follows `#setup=`, so it never reaches the server's logs.
const SETUP_FRAGMENT: &str = "/#setup=";

/// Whether no workspace, the demo and the example aside, has an operator: a deployment that
/// already has one, from an earlier setup or the `issue-access` command, is never offered setup.
pub async fn needed(connection: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT NOT EXISTS (
             SELECT 1 FROM workspace_members
             WHERE role = 'operator' AND workspace_id <> $1 AND workspace_id <> $2
         )",
    )
    .bind(DEMO_WORKSPACE)
    .bind(EXAMPLE_WORKSPACE)
    .fetch_one(connection)
    .await
}

/// Writes a new setup code, replacing any earlier one, and returns the link that carries it.
/// `None` when an operator exists.
pub async fn new_link(pool: &PgPool, origin: &str) -> Result<Option<String>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if !needed(&mut tx).await? {
        sqlx::query("DELETE FROM first_setup_token")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(None);
    }
    let code = access::random_token()
        .map_err(|error| sqlx::Error::Io(std::io::Error::other(error.to_string())))?;
    let digest = access::digest_token(&code).expect("Generated token is valid");
    sqlx::query(
        "INSERT INTO first_setup_token (id, digest) VALUES (true, $1)
         ON CONFLICT (id) DO UPDATE SET digest = EXCLUDED.digest, created_at = statement_timestamp()",
    )
    .bind(digest.as_slice())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(format!(
        "{}{SETUP_FRAGMENT}{code}",
        origin.trim_end_matches('/')
    )))
}

/// The lines the server prints at start while setup is needed.
pub fn announcement(link: &str) -> String {
    format!(
        "Open Compliance has no administrator yet. Open this link to create the first one; it works once:\n  {link}\nA restart, or `open-compliance-api setup-link`, prints a new link and ends this one."
    )
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SetupState {
    /// No administrator exists yet, so the sign-in screen offers setup.
    needed: bool,
    /// Whether the one-step cloud install set this server up, so the screen names its
    /// `sudo opencompliance` commands instead of the Docker Compose ones.
    host_install: bool,
}

#[utoipa::path(
    get, path = "/api/setup", operation_id = "readFirstSetup",
    responses(
        (status = 200, description = "Whether the deployment still needs its first administrator", body = SetupState),
        (status = 404, description = "Unavailable in this mode", body = ApiError),
        (status = 500, description = "Could not be read", body = ApiError)
    )
)]
pub async fn read(State(state): State<AppState>) -> Result<Json<SetupState>, AppError> {
    state.access.require_private_mode()?;
    if state.access.approval_example || state.access.multi_workspace {
        return Ok(Json(SetupState {
            needed: false,
            host_install: host_install(),
        }));
    }
    let mut connection = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    let needed = needed(&mut connection)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(Json(SetupState {
        needed,
        host_install: host_install(),
    }))
}

/// The setting the one-step cloud install gives the app (`deploy/cloud/host/compose.host.yaml`).
fn host_install() -> bool {
    open_compliance_core::config::setting("OPEN_COMPLIANCE_HOST_INSTALL").as_deref() == Some("true")
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FirstSetup {
    /// The code after `#setup=` in the setup link.
    #[schema(min_length = 64, max_length = 64, pattern = "^[0-9a-f]{64}$")]
    setup_code: String,
    /// What people call the workspace. Left out, it keeps no name until an administrator gives it one.
    #[serde(default)]
    #[schema(min_length = 1, max_length = 160)]
    workspace_name: Option<String>,
    /// The first administrator's name.
    #[schema(min_length = 1, max_length = 160)]
    display_name: String,
    /// The first administrator's work email. With identity sign-in, a provider-verified email
    /// that matches it also links their account.
    #[serde(default)]
    #[schema(max_length = 254)]
    contact_email: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FirstAdministrator {
    /// How the administrator signs in next.
    sign_in_method: SignInMethod,
    /// The administrator's one-time invitation code: with access codes, sign in with it now;
    /// with identity sign-in, start single sign-on with it.
    invitation_code: String,
    expires_at: DateTime<Utc>,
}

#[utoipa::path(
    post, path = "/api/setup", operation_id = "createFirstAdministrator",
    request_body = FirstSetup,
    responses(
        (status = 200, description = "The first administrator of the `default` workspace exists, with the Administrator and Compliance manager presets, and the setup link no longer works. The response carries their one-time invitation code once.", body = FirstAdministrator),
        (status = 400, description = "Invalid name, email or workspace name", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "No setup is pending, the setup code is not the current one, or this mode has no setup", body = ApiError),
        (status = 500, description = "The administrator could not be created", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<FirstSetup>, JsonRejection>,
) -> Result<Json<FirstAdministrator>, AppError> {
    state.access.require_private_mode()?;
    if state.access.approval_example || state.access.multi_workspace {
        return Err(errors::not_found());
    }
    state.access.require_origin(&headers)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let digest = access::digest_token(&input.setup_code).ok_or_else(errors::not_found)?;
    let display_name = validation::person_name(&input.display_name, limits::TITLE_MAX)
        .ok_or_else(errors::invalid)?;
    let contact_email = match input.contact_email.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(email) => Some(validation::valid_email(email).ok_or_else(errors::invalid)?),
    };
    let workspace_name = match input.workspace_name.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(name) => Some(
            validation::single_line_text(name, limits::TITLE_MAX).ok_or_else(errors::invalid)?,
        ),
    };

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    // The sign-in mode the code or invitation is issued for stays until the setup commits.
    if !access::sign_in_is_current(&mut tx, &state.access)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::not_found());
    }
    // Every setup holds the one token row, so two people with the link cannot both finish.
    let current: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT digest FROM first_setup_token WHERE id FOR UPDATE")
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    if current.as_deref() != Some(digest.as_slice()) {
        return Err(errors::not_found());
    }
    if !needed(&mut tx)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::not_found());
    }
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(SETUP_WORKSPACE)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    access::lock_workspace(&mut tx, SETUP_WORKSPACE)
        .await
        .map_err(errors::database_unavailable)?;
    let member_id = store::allocate_member_id(
        &mut tx,
        SETUP_WORKSPACE,
        contact_email.as_deref(),
        &display_name,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let administrator = NewMember {
        workspace_id: SETUP_WORKSPACE.to_owned(),
        member_id: member_id.clone(),
        display_name,
        contact_email,
        role: Role::Operator,
        presets: vec![Preset::Administrator, Preset::ComplianceManager],
    };
    let sign_in = if state.access.oidc.is_some() {
        SignInSetup::IdentityInvitation
    } else {
        SignInSetup::AccessCode
    };
    let issued = store::add(&mut tx, &administrator, &member_id, sign_in)
        .await?
        .ok_or(MemberError::Entropy)?;
    if let Some(name) = workspace_name {
        sqlx::query("UPDATE workspaces SET display_name = $2 WHERE id = $1")
            .bind(SETUP_WORKSPACE)
            .bind(name)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    }
    sqlx::query("DELETE FROM first_setup_token WHERE id")
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(FirstAdministrator {
        sign_in_method: SignInMethod::for_policy(&state.access),
        invitation_code: issued.code,
        expires_at: issued.expires_at,
    }))
}
