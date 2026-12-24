//! The one due-soon window of a workspace.

use sqlx::PgConnection;

use crate::config::DueSoonWindow;

/// The due-soon window every screen of `workspace` follows: what the workspace saved on
/// Settings > Notifications, where an empty field means none, else the server's.
pub async fn window(
    connection: &mut PgConnection,
    workspace: &str,
    server: Option<DueSoonWindow>,
) -> Result<Option<DueSoonWindow>, sqlx::Error> {
    let saved = sqlx::query_scalar::<_, Option<i16>>(
        "SELECT due_soon_days FROM workspace_notification_settings WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;
    Ok(match saved {
        Some(days) => days
            .and_then(|days| u16::try_from(days).ok())
            .map(DueSoonWindow),
        None => server,
    })
}
