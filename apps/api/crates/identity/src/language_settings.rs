//! A member's own interface language and the fallback for browsers without a matching catalogue.
use std::{collections::BTreeMap, sync::LazyLock};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, database_unavailable},
};

// Use the web app's registry so a new catalogue needs no API or database change.
static LANGUAGES: LazyLock<BTreeMap<String, String>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../../web/src/languages.json"))
        .expect("valid language registry")
});

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LanguageSettings {
    access: Member,
    /// The member's choice, or `auto` to follow the browser.
    language: String,
    /// Used only on Auto when no browser language is available.
    workspace_default: String,
    /// The identity provider provisions the member (SCIM) and sets their name, so the account
    /// shows it without a way to change it.
    name_managed_by_directory: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetLanguage {
    /// The workspace and member expected by the caller, checked against the current session.
    workspace_id: String,
    member_id: String,
    /// A registered language code, or `auto` for the member's own setting only.
    language: String,
}

async fn settings(db: &mut PgConnection, access: Member) -> Result<LanguageSettings, AppError> {
    let (language, workspace_default) = sqlx::query_as(
        "SELECT m.interface_language, w.default_language
         FROM workspace_members m JOIN workspaces w ON w.id = m.workspace_id
         WHERE m.workspace_id = $1 AND m.member_id = $2",
    )
    .bind(&access.workspace_id)
    .bind(&access.member_id)
    .fetch_one(&mut *db)
    .await
    .map_err(database_unavailable)?;
    let name_managed_by_directory =
        crate::my_name::managed_by_directory(db, &access.workspace_id, &access.member_id)
            .await
            .map_err(database_unavailable)?;
    Ok(LanguageSettings {
        access,
        language,
        workspace_default,
        name_managed_by_directory,
    })
}

#[utoipa::path(
    get, path = "/api/language-settings", operation_id = "readLanguageSettings",
    responses(
        (status = 200, description = "The signed-in member's language and the workspace default", body = LanguageSettings),
        (status = 500, description = "The languages could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<LanguageSettings>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let result = settings(&mut tx, member).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(result))
}

enum Target {
    Account,
    Workspace,
}

async fn save(
    state: &AppState,
    headers: &HeaderMap,
    payload: Result<Json<SetLanguage>, JsonRejection>,
    target: Target,
) -> Result<Json<LanguageSettings>, AppError> {
    // Lock the workspace before the membership row, as membership administration does.
    let (mut tx, member) = access::guard_locking_workspace(state, headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    if input.workspace_id != member.workspace_id {
        return Err(errors::not_found());
    }
    if input.member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    let auto = matches!(target, Target::Account) && input.language == "auto";
    if !auto && !LANGUAGES.contains_key(&input.language) {
        return Err(errors::invalid());
    }

    let (update, event) = match target {
        Target::Account => (
            sqlx::query(
                "UPDATE workspace_members SET interface_language = $3
                 WHERE workspace_id = $1 AND member_id = $2 AND interface_language <> $3",
            )
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .bind(&input.language),
            "member_language_changed",
        ),
        Target::Workspace => (
            sqlx::query(
                "UPDATE workspaces SET default_language = $2
                 WHERE id = $1 AND default_language <> $2",
            )
            .bind(&member.workspace_id)
            .bind(&input.language),
            "workspace_language_changed",
        ),
    };
    let result = update
        .execute(&mut *tx)
        .await
        .map_err(database_unavailable)?;
    if result.rows_affected() > 0 {
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            event,
            None,
        )
        .await
        .map_err(database_unavailable)?;
    }
    let saved = settings(&mut tx, member).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(saved))
}

#[utoipa::path(
    put, path = "/api/me/language", operation_id = "setMyLanguage",
    request_body = SetLanguage,
    responses(
        (status = 200, description = "The signed-in member's language saved", body = LanguageSettings),
        (status = 400, description = "Expected a language code or auto", body = ApiError),
        (status = 404, description = "Unknown workspace", body = ApiError),
        (status = 500, description = "The language could not be saved", body = ApiError)
    )
)]
pub async fn set_mine(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<SetLanguage>, JsonRejection>,
) -> Result<Json<LanguageSettings>, AppError> {
    save(&state, &headers, payload, Target::Account).await
}

#[utoipa::path(
    put, path = "/api/workspace/language", operation_id = "setWorkspaceLanguage",
    request_body = SetLanguage,
    responses(
        (status = 200, description = "The workspace default language saved by an administrator", body = LanguageSettings),
        (status = 400, description = "Expected a language code", body = ApiError),
        (status = 404, description = "Unknown workspace", body = ApiError),
        (status = 500, description = "The default language could not be saved", body = ApiError)
    )
)]
pub async fn set_default(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<SetLanguage>, JsonRejection>,
) -> Result<Json<LanguageSettings>, AppError> {
    save(&state, &headers, payload, Target::Workspace).await
}
