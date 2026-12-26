//! A member's own notification choices, and the workspace defaults an operator sets for them.

use std::{collections::BTreeSet, sync::Arc};

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    choices::{self, Choice, ChoiceSource, DigestCadence},
    config::{Config, DEFAULT_WEEKLY_DIGEST_DAY},
    destinations::EVENT_SETTINGS_UPDATED,
    routes::runtime_config,
    slack_direct, store,
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, DEMO_WORKSPACE, Member},
    errors,
    notification_events::NotificationCategory,
};

fn require_non_demo(member: &Member) -> Result<(), AppError> {
    if member.workspace_id == DEMO_WORKSPACE {
        return Err(errors::not_found());
    }
    Ok(())
}

/// How one kind of event reaches the member: in their inbox, and by email.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MyNotificationChoice {
    category: NotificationCategory,
    /// How it reaches the member by email.
    choice: Choice,
    /// `member` when the member chose the email choice; otherwise whose default applies.
    source: ChoiceSource,
    /// The email choice that applies when the member has none of their own.
    default_choice: Choice,
    /// Whether it shows in the member's in-app inbox.
    in_app: bool,
    /// Whether it shows in the inbox when the member has no choice of their own.
    default_in_app: bool,
    /// Whether it is sent as a direct Slack message, once `slackConnected`.
    slack: bool,
}

/// The member's notification choices: only the kinds of events that can reach their role.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MyNotificationPreferences {
    access: Member,
    categories: Vec<MyNotificationChoice>,
    /// How often the member's digest of due work and chosen updates is sent.
    digest: DigestCadence,
    /// UTC hour from which digests are sent.
    digest_hour_utc: u8,
    /// ISO weekday (`1` = Monday) of the weekly digest.
    weekly_digest_day: u8,
    /// True when the server can send email.
    email_configured: bool,
    /// True when the member has a contact email on file.
    has_contact_email: bool,
    /// True when the workspace sends direct Slack messages.
    slack_connected: bool,
    /// Why the newest direct Slack message found nobody to send it to: `slack_person_not_found`
    /// or `slack_person_unclear`.
    #[schema(required = true)]
    slack_problem: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NotificationChoiceInput {
    category: NotificationCategory,
    /// How it reaches the member by email.
    choice: Choice,
    /// Whether it shows in the in-app inbox.
    in_app: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MyNotificationChoiceInput {
    category: NotificationCategory,
    /// How it reaches the member by email.
    choice: Choice,
    /// Whether it shows in the in-app inbox.
    in_app: bool,
    /// Whether it is sent as a direct Slack message; left out, the member's choice stays.
    #[serde(default)]
    #[schema(required = false)]
    slack: Option<bool>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateMyNotificationPreferencesRequest {
    /// Choices for some or all of the member's categories; a category left out keeps its choice.
    categories: Vec<MyNotificationChoiceInput>,
    digest: DigestCadence,
}

fn categories_of(member: &Member) -> Vec<NotificationCategory> {
    choices::CHOOSABLE
        .into_iter()
        .filter(|category| choices::eligible(*category, member))
        .collect()
}

/// A stored choice, parsed: the category, and each channel's value when one is kept.
type Parsed = (
    NotificationCategory,
    Option<Choice>,
    Option<bool>,
    Option<bool>,
);

fn parse_rows(rows: Vec<choices::Stored>) -> Vec<Parsed> {
    rows.into_iter()
        .filter_map(|row| {
            Some((
                NotificationCategory::parse(&row.category)?,
                row.email.as_deref().and_then(Choice::parse),
                row.in_app,
                row.slack,
            ))
        })
        .collect()
}

fn lookup(rows: &[Parsed], category: NotificationCategory) -> Option<Choice> {
    rows.iter()
        .find(|(listed, ..)| *listed == category)
        .and_then(|(_, choice, ..)| *choice)
}

fn lookup_in_app(rows: &[Parsed], category: NotificationCategory) -> Option<bool> {
    rows.iter()
        .find(|(listed, ..)| *listed == category)
        .and_then(|(_, _, in_app, _)| *in_app)
}

fn lookup_slack(rows: &[Parsed], category: NotificationCategory) -> Option<bool> {
    rows.iter()
        .find(|(listed, ..)| *listed == category)
        .and_then(|(.., slack)| *slack)
}

async fn read_preferences(
    connection: &mut sqlx::PgConnection,
    config: &Config,
    member: Member,
) -> Result<MyNotificationPreferences, AppError> {
    let workspace = member.workspace_id.clone();
    let member_id = member.member_id.clone();
    let defaults = parse_rows(
        choices::workspace_defaults(connection, &workspace)
            .await
            .map_err(errors::database_unavailable)?,
    );
    let own = parse_rows(
        choices::member_choices(connection, &workspace, &member_id)
            .await
            .map_err(errors::database_unavailable)?,
    );
    let categories = categories_of(&member)
        .into_iter()
        .map(|category| {
            let default_choice =
                lookup(&defaults, category).unwrap_or(choices::product_default(category));
            let (choice, source) = choices::resolve(
                category,
                lookup(&own, category).map(Choice::as_str),
                lookup(&defaults, category).map(Choice::as_str),
            );
            let default_in_app = choices::resolve_in_app(None, lookup_in_app(&defaults, category));
            MyNotificationChoice {
                category,
                choice,
                source,
                default_choice,
                in_app: choices::resolve_in_app(
                    lookup_in_app(&own, category),
                    lookup_in_app(&defaults, category),
                ),
                default_in_app,
                slack: choices::resolve_slack(lookup_slack(&own, category), choice),
            }
        })
        .collect();
    let digest = choices::cadence(connection, &workspace, &member_id)
        .await
        .map_err(errors::database_unavailable)?;
    let settings = store::workspace_settings(connection, &workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let (digest_hour_utc, weekly_digest_day) = match settings {
        Some(row) => (
            u8::try_from(row.digest_hour_utc).unwrap_or(config.digest_hour_utc),
            u8::try_from(row.weekly_digest_day).unwrap_or(DEFAULT_WEEKLY_DIGEST_DAY),
        ),
        None => (config.digest_hour_utc, DEFAULT_WEEKLY_DIGEST_DAY),
    };
    let has_contact_email = matches!(
        store::contact(connection, &workspace, &member_id)
            .await
            .map_err(errors::database_unavailable)?,
        Some(Some(_))
    );
    let slack_connected = slack_direct::connected(connection, &workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let slack_problem = if slack_connected {
        slack_direct::match_problem(connection, &workspace, &member_id)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        None
    };
    Ok(MyNotificationPreferences {
        access: member,
        categories,
        digest,
        digest_hour_utc,
        weekly_digest_day,
        email_configured: config.smtp.is_some(),
        has_contact_email,
        slack_connected,
        slack_problem,
    })
}

#[utoipa::path(
    get, path = "/api/me/notifications/preferences", operation_id = "getMyNotificationPreferences",
    responses(
        (status = 200, description = "The signed-in member's notification choices for the kinds of events that can reach them, and their digest", body = MyNotificationPreferences),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 500, description = "Notification choices could not be read", body = ApiError)
    )
)]
pub async fn read_mine(
    State(state): State<AppState>,
    headers: HeaderMap,
    config: Option<Extension<Arc<Config>>>,
) -> Result<Json<MyNotificationPreferences>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    require_non_demo(&member)?;
    let config = runtime_config(&state, config);
    let response = read_preferences(&mut tx, &config, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    put, path = "/api/me/notifications/preferences", operation_id = "putMyNotificationPreferences",
    request_body = UpdateMyNotificationPreferencesRequest,
    responses(
        (status = 200, description = "Notification choices saved", body = MyNotificationPreferences),
        (status = 400, description = "Unknown, repeated or out-of-role category", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 500, description = "Notification choices could not be saved", body = ApiError)
    )
)]
pub async fn save_mine(
    State(state): State<AppState>,
    headers: HeaderMap,
    config: Option<Extension<Arc<Config>>>,
    payload: Result<Json<UpdateMyNotificationPreferencesRequest>, JsonRejection>,
) -> Result<Json<MyNotificationPreferences>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    require_non_demo(&member)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let allowed = categories_of(&member);
    let mut seen = BTreeSet::new();
    for entry in &input.categories {
        if !allowed.contains(&entry.category) || !seen.insert(entry.category.as_str()) {
            return Err(errors::invalid());
        }
    }
    let defaults = parse_rows(
        choices::workspace_defaults(&mut tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?,
    );
    let before = choices::chosen(&mut tx, &member.workspace_id, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?;
    let own = parse_rows(
        choices::member_choices(&mut tx, &member.workspace_id, &member.member_id)
            .await
            .map_err(errors::database_unavailable)?,
    );
    for entry in &input.categories {
        let slack = match entry.slack {
            Some(slack) => (slack != choices::resolve_slack(None, entry.choice)).then_some(slack),
            None => lookup_slack(&own, entry.category),
        };
        let default =
            lookup(&defaults, entry.category).unwrap_or(choices::product_default(entry.category));
        let default_in_app =
            choices::resolve_in_app(None, lookup_in_app(&defaults, entry.category));
        choices::save_member_choice(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            entry.category,
            entry.choice,
            entry.in_app,
            slack,
            default,
            default_in_app,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    choices::save_cadence(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        input.digest,
    )
    .await
    .map_err(errors::database_unavailable)?;
    choices::record_change(&mut tx, &member.workspace_id, &member.member_id, &before)
        .await
        .map_err(errors::database_unavailable)?;
    let config = runtime_config(&state, config);
    let response = read_preferences(&mut tx, &config, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

/// The workspace default for one kind of event.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceNotificationDefault {
    category: NotificationCategory,
    /// How it reaches members by email.
    choice: Choice,
    /// The product's email default, which applies when the workspace sets none.
    product_default: Choice,
    /// Whether it shows in members' in-app inbox.
    in_app: bool,
}

/// What members get for each kind of event until they choose for themselves.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceNotificationDefaults {
    access: Member,
    categories: Vec<WorkspaceNotificationDefault>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateWorkspaceNotificationDefaultsRequest {
    categories: Vec<NotificationChoiceInput>,
}

async fn read_defaults(
    connection: &mut sqlx::PgConnection,
    member: Member,
) -> Result<WorkspaceNotificationDefaults, AppError> {
    let defaults = parse_rows(
        choices::workspace_defaults(connection, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?,
    );
    let categories = choices::CHOOSABLE
        .into_iter()
        .map(|category| {
            let product_default = choices::product_default(category);
            WorkspaceNotificationDefault {
                category,
                choice: lookup(&defaults, category).unwrap_or(product_default),
                product_default,
                in_app: choices::resolve_in_app(None, lookup_in_app(&defaults, category)),
            }
        })
        .collect();
    Ok(WorkspaceNotificationDefaults {
        access: member,
        categories,
    })
}

#[utoipa::path(
    get, path = "/api/notifications/defaults", operation_id = "getWorkspaceNotificationDefaults",
    responses(
        (status = 200, description = "What members get for each kind of event until they choose for themselves", body = WorkspaceNotificationDefaults),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access was refused", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 500, description = "Workspace notification defaults could not be read", body = ApiError)
    )
)]
pub async fn read_workspace_defaults(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<WorkspaceNotificationDefaults>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    require_non_demo(&member)?;
    let response = read_defaults(&mut tx, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    put, path = "/api/notifications/defaults", operation_id = "putWorkspaceNotificationDefaults",
    request_body = UpdateWorkspaceNotificationDefaultsRequest,
    responses(
        (status = 200, description = "Workspace notification defaults saved", body = WorkspaceNotificationDefaults),
        (status = 400, description = "Unknown or repeated category", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access or request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 500, description = "Workspace notification defaults could not be saved", body = ApiError)
    )
)]
pub async fn save_workspace_defaults(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<UpdateWorkspaceNotificationDefaultsRequest>, JsonRejection>,
) -> Result<Json<WorkspaceNotificationDefaults>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    require_non_demo(&member)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let mut seen = BTreeSet::new();
    for entry in &input.categories {
        if !choices::is_choosable(entry.category) || !seen.insert(entry.category.as_str()) {
            return Err(errors::invalid());
        }
    }
    for entry in &input.categories {
        choices::save_workspace_default(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            entry.category,
            entry.choice,
            entry.in_app,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_SETTINGS_UPDATED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let response = read_defaults(&mut tx, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}
