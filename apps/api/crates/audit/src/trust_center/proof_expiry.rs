//! When a published document reaches its last valid day: what the public page stops saying, and who is told.

use std::time::Duration;

use chrono::NaiveDate;
use open_compliance_controls::offboarding::ANNOUNCE_WITHIN_DAYS;
use serde_json::{Map, json};
use sqlx::PgPool;

use super::extras::ACTIVE_FRAMEWORKS;
use crate::{
    capabilities::Capability,
    limits::TITLE_MAX,
    notification_events::{
        self, NewNotificationEvent, NotificationEventKind, NotificationTarget, RecipientScope,
    },
    workspace_periods::DEFAULT_PROOF_NOTICE_DAYS,
};

/// SQL: publication `t` passed its last valid day.
pub(crate) const EXPIRED: &str =
    "COALESCE(t.valid_until < (statement_timestamp() AT TIME ZONE 'UTC')::date, FALSE)";

/// How often ending proofs are looked for.
const SWEEP_INTERVAL: Duration = Duration::from_secs(600);

/// Tells program management about proofs that soon end or have ended, every ten minutes.
pub async fn run_sweep(pool: PgPool) {
    let mut tick = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        tick.tick().await;
        if let Err(error) = sweep(&pool, None).await {
            tracing::warn!(%error, "Ending Trust Center proofs could not be announced");
        }
    }
}

/// One pass of [`run_sweep`], in one workspace when it is given. A proof is a published document that an
/// active framework shown as compliant names, on a public page that lists its frameworks. Each last valid day is announced once before and once after it;
/// one that was already long past when the sweep first saw it is not.
pub async fn sweep(pool: &PgPool, workspace: Option<&str>) -> Result<(), sqlx::Error> {
    let mut connection = pool.acquire().await?;
    let ending: Vec<(String, String, String, NaiveDate, bool)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT t.workspace_id, t.id, t.public_title, t.valid_until, {EXPIRED}
             FROM trust_center_documents t
             CROSS JOIN LATERAL (SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date AS day) today
             WHERE t.withdrawn_at IS NULL
               AND ($1::text IS NULL OR t.workspace_id = $1)
               AND t.valid_until BETWEEN today.day - $2::int AND today.day + COALESCE(
                       (SELECT own.proof_notice_days FROM workspace_periods own
                        WHERE own.workspace_id = t.workspace_id), $3::int)
               AND EXISTS (
                   SELECT 1 FROM trust_center_settings s
                   WHERE s.workspace_id = t.workspace_id AND s.public_visible AND s.frameworks_enabled
               )
               AND EXISTS (
                   SELECT 1 FROM {ACTIVE_FRAMEWORKS}
                   WHERE p.workspace_id = t.workspace_id AND f.status = 'compliant'
                     AND f.certificate_publication_id = t.id
               )
             ORDER BY t.workspace_id, t.id"
        )))
        .bind(workspace)
        .bind(ANNOUNCE_WITHIN_DAYS as i32)
        .bind(DEFAULT_PROOF_NOTICE_DAYS)
        .fetch_all(&mut *connection)
        .await?;
    for (workspace, id, title, valid_until, expired) in ending {
        let kind = if expired {
            NotificationEventKind::TrustCenterProofExpired
        } else {
            NotificationEventKind::TrustCenterProofExpiring
        };
        let mut payload = Map::new();
        payload.insert("validUntil".to_owned(), json!(valid_until));
        let event = NewNotificationEvent::new(
            &workspace,
            kind,
            // Told once for each day: the emit ignores a key it already holds.
            format!("{}:{id}:{valid_until}", kind.as_str()),
            NotificationTarget::new(
                "trust_center_document",
                &id,
                title.chars().take(TITLE_MAX).collect::<String>(),
                format!("/trust-center?document={id}"),
            ),
            RecipientScope::capability(Capability::ProgramManagement),
        )
        .with_payload(payload);
        // One proof that cannot be announced must not hold back the others.
        if let Err(error) = notification_events::emit_in_connection(&mut connection, event).await {
            tracing::warn!(%error, workspace, "An ending Trust Center proof could not be announced");
        }
    }
    Ok(())
}
