//! Transactional notification event outbox.
//!
//! Domain crates (`connectors`, `controls`, `remediation`, `audit`, `views`) emit notification
//! events inside their existing PostgreSQL write transactions via [`emit`]. Because this module
//! lives in `open-compliance-core`, every domain crate can enqueue events without depending on
//! `open-compliance-views`; the notification worker later fans unprocessed rows out into
//! `in_app_notifications` and `notification_deliveries`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::{PgConnection, Postgres, Transaction, types::Json as DbJson};
use utoipa::ToSchema;

use crate::{capabilities::Capability, limits::ID_MAX};

/// Maximum `dedupe_key` length enforced by `notification_deliveries` (`0068_notification_deliveries.sql`).
pub const DELIVERY_DEDUPE_KEY_MAX: usize = 300;

/// Maximum `dedupe_key` length for `notification_events`, derived from [`DELIVERY_DEDUPE_KEY_MAX`]
/// minus the worst-case fan-out suffix `:{channel}:{member_id}` (`1 + "webhook".len() + 1 + ID_MAX`).
pub const EVENT_DEDUPE_KEY_MAX: usize =
    DELIVERY_DEDUPE_KEY_MAX - (1 + "webhook".len() + 1 + ID_MAX);

/// Canonical notification category shared across `notification_events`, `in_app_notifications`,
/// `member_notification_preferences`, and `notification_destinations.events`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NotificationCategory {
    AuditorFollowUps,
    Assignments,
    Approvals,
    DueReminders,
    FailedChecks,
    ConnectorHealth,
    EngagementAccess,
    WorkDigest,
}

impl NotificationCategory {
    pub const ALL: [Self; 8] = [
        Self::AuditorFollowUps,
        Self::Assignments,
        Self::Approvals,
        Self::DueReminders,
        Self::FailedChecks,
        Self::ConnectorHealth,
        Self::EngagementAccess,
        Self::WorkDigest,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuditorFollowUps => "auditor_follow_ups",
            Self::Assignments => "assignments",
            Self::Approvals => "approvals",
            Self::DueReminders => "due_reminders",
            Self::FailedChecks => "failed_checks",
            Self::ConnectorHealth => "connector_health",
            Self::EngagementAccess => "engagement_access",
            Self::WorkDigest => "work_digest",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "auditor_follow_ups" => Some(Self::AuditorFollowUps),
            "assignments" => Some(Self::Assignments),
            "approvals" => Some(Self::Approvals),
            "due_reminders" => Some(Self::DueReminders),
            "failed_checks" => Some(Self::FailedChecks),
            "connector_health" => Some(Self::ConnectorHealth),
            "engagement_access" => Some(Self::EngagementAccess),
            "work_digest" => Some(Self::WorkDigest),
            _ => None,
        }
    }
}

/// Canonical domain event kind emitted through the `notification_events` transactional outbox and
/// fanned out to `in_app_notifications` and `notification_deliveries`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationEventKind {
    WorkDigest,
    CollectionIncomplete,
    ConnectorAttention,
    CheckFailed,
    PolicyAcknowledgementReminder,
    PolicyApprovalRequested,
    Assignment,
    ApprovalRequested,
    ApprovalDecided,
    AuditorFollowUp,
    AuditorReply,
    AuditorResolved,
    EngagementAccess,
}

impl NotificationEventKind {
    pub const ALL: [Self; 13] = [
        Self::WorkDigest,
        Self::CollectionIncomplete,
        Self::ConnectorAttention,
        Self::CheckFailed,
        Self::PolicyAcknowledgementReminder,
        Self::PolicyApprovalRequested,
        Self::Assignment,
        Self::ApprovalRequested,
        Self::ApprovalDecided,
        Self::AuditorFollowUp,
        Self::AuditorReply,
        Self::AuditorResolved,
        Self::EngagementAccess,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkDigest => "work_digest",
            Self::CollectionIncomplete => "collection_incomplete",
            Self::ConnectorAttention => "connector_attention",
            Self::CheckFailed => "check_failed",
            Self::PolicyAcknowledgementReminder => "policy_acknowledgement_reminder",
            Self::PolicyApprovalRequested => "policy_approval_requested",
            Self::Assignment => "assignment",
            Self::ApprovalRequested => "approval_requested",
            Self::ApprovalDecided => "approval_decided",
            Self::AuditorFollowUp => "auditor_follow_up",
            Self::AuditorReply => "auditor_reply",
            Self::AuditorResolved => "auditor_resolved",
            Self::EngagementAccess => "engagement_access",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "work_digest" => Some(Self::WorkDigest),
            "collection_incomplete" => Some(Self::CollectionIncomplete),
            "connector_attention" => Some(Self::ConnectorAttention),
            "check_failed" => Some(Self::CheckFailed),
            "policy_acknowledgement_reminder" => Some(Self::PolicyAcknowledgementReminder),
            "policy_approval_requested" => Some(Self::PolicyApprovalRequested),
            "assignment" => Some(Self::Assignment),
            "approval_requested" => Some(Self::ApprovalRequested),
            "approval_decided" => Some(Self::ApprovalDecided),
            "auditor_follow_up" => Some(Self::AuditorFollowUp),
            "auditor_reply" => Some(Self::AuditorReply),
            "auditor_resolved" => Some(Self::AuditorResolved),
            "engagement_access" => Some(Self::EngagementAccess),
            _ => None,
        }
    }

    /// The canonical [`NotificationCategory`] that owns this event kind.
    pub const fn category(self) -> NotificationCategory {
        match self {
            Self::WorkDigest => NotificationCategory::WorkDigest,
            Self::CollectionIncomplete | Self::ConnectorAttention => {
                NotificationCategory::ConnectorHealth
            }
            Self::CheckFailed => NotificationCategory::FailedChecks,
            Self::PolicyAcknowledgementReminder => NotificationCategory::DueReminders,
            Self::PolicyApprovalRequested | Self::ApprovalRequested | Self::ApprovalDecided => {
                NotificationCategory::Approvals
            }
            Self::Assignment => NotificationCategory::Assignments,
            Self::AuditorFollowUp | Self::AuditorReply | Self::AuditorResolved => {
                NotificationCategory::AuditorFollowUps
            }
            Self::EngagementAccess => NotificationCategory::EngagementAccess,
        }
    }
}

/// Who should receive an outbox notification event when the notification worker fans it out.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecipientScope {
    /// Specific workspace members identified by `member_id`.
    Members { ids: Vec<String> },
    /// Active workspace members whose role and presets satisfy `name`
    /// (for example [`Capability::WorkspaceAdministration`] or [`Capability::ProgramManagement`]).
    Capability { name: Capability },
    /// Active external reviewers assigned to a specific audit engagement.
    #[serde(rename_all = "camelCase")]
    EngagementReviewers { engagement_id: String },
    /// All active workspace members eligible for the event's category.
    Workspace,
}

impl RecipientScope {
    /// Targets an explicit list of workspace member IDs.
    pub fn members(ids: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self::Members {
            ids: ids.into_iter().map(Into::into).collect(),
        }
    }

    /// Targets active workspace members holding `name`.
    pub fn capability(name: Capability) -> Self {
        Self::Capability { name }
    }

    /// Targets active external reviewers assigned to `engagement_id`.
    pub fn engagement_reviewers(engagement_id: impl Into<String>) -> Self {
        Self::EngagementReviewers {
            engagement_id: engagement_id.into(),
        }
    }
}

/// The domain record an outbox notification event points to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationTarget {
    pub kind: String,
    pub id: String,
    pub title: String,
    pub link_path: String,
}

impl NotificationTarget {
    pub fn new(
        kind: impl Into<String>,
        id: impl Into<String>,
        title: impl Into<String>,
        link_path: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.into(),
            id: id.into(),
            title: title.into(),
            link_path: link_path.into(),
        }
    }
}

/// One transactional notification outbox entry to append inside a domain write transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewNotificationEvent {
    pub workspace_id: String,
    pub event_kind: NotificationEventKind,
    pub category: NotificationCategory,
    pub dedupe_key: String,
    pub batch_key: Option<String>,
    pub actor_member_id: Option<String>,
    pub target_kind: String,
    pub target_id: String,
    pub target_title: String,
    pub link_path: String,
    pub recipient_scope: RecipientScope,
    pub payload: Map<String, Value>,
}

impl NewNotificationEvent {
    /// Builds a new outbox event with the canonical category for `event_kind`, an empty JSON
    /// object payload, and no batch key or actor.
    pub fn new(
        workspace_id: impl Into<String>,
        event_kind: NotificationEventKind,
        dedupe_key: impl Into<String>,
        target: NotificationTarget,
        recipient_scope: RecipientScope,
    ) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            event_kind,
            category: event_kind.category(),
            dedupe_key: dedupe_key.into(),
            batch_key: None,
            actor_member_id: None,
            target_kind: target.kind,
            target_id: target.id,
            target_title: target.title,
            link_path: target.link_path,
            recipient_scope,
            payload: Map::new(),
        }
    }

    /// Sets an optional coalescing key (for example a collection run key for failed-check sweeps).
    pub fn with_batch_key(mut self, batch_key: impl Into<String>) -> Self {
        self.batch_key = Some(batch_key.into());
        self
    }

    /// Sets the workspace member who triggered the event, so fan-out can attribute or exclude
    /// self-notifications.
    pub fn with_actor(mut self, actor_member_id: impl Into<String>) -> Self {
        self.actor_member_id = Some(actor_member_id.into());
        self
    }

    /// Replaces the structured JSON object payload.
    pub fn with_payload(mut self, payload: Map<String, Value>) -> Self {
        self.payload = payload;
        self
    }
}

/// Appends one notification event to the transactional outbox inside the caller's SQL transaction.
///
/// Duplicate `(workspace_id, dedupe_key)` pairs are ignored atomically via
/// `ON CONFLICT (workspace_id, dedupe_key) DO NOTHING`, returning `Ok(None)`. Newly inserted
/// rows return `Ok(Some(id))`. Rolling back `tx` rolls back the outbox row atomically.
pub async fn emit(
    tx: &mut Transaction<'_, Postgres>,
    event: NewNotificationEvent,
) -> Result<Option<i64>, sqlx::Error> {
    emit_in_connection(tx, event).await
}

/// Appends one notification event on a caller-owned transaction connection without opening a
/// nested savepoint.
///
/// Use [`emit`] when holding a [`Transaction`]; use this helper only from store paths that
/// already execute inside a caller's transaction on `&mut PgConnection` (for example bulk
/// imported scanner findings).
pub async fn emit_in_connection(
    connection: &mut PgConnection,
    event: NewNotificationEvent,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO notification_events (
             workspace_id, event_kind, category, dedupe_key, batch_key, actor_member_id,
             target_kind, target_id, target_title, link_path, recipient_scope, payload
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         ON CONFLICT (workspace_id, dedupe_key) DO NOTHING
         RETURNING id",
    )
    .bind(event.workspace_id)
    .bind(event.event_kind.as_str())
    .bind(event.category.as_str())
    .bind(event.dedupe_key)
    .bind(event.batch_key)
    .bind(event.actor_member_id)
    .bind(event.target_kind)
    .bind(event.target_id)
    .bind(event.target_title)
    .bind(event.link_path)
    .bind(DbJson(event.recipient_scope))
    .bind(DbJson(event.payload))
    .fetch_optional(connection)
    .await
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    use serde_json::{Map, Value, json};
    use sqlx::{PgPool, types::Json as DbJson};

    use super::{
        DELIVERY_DEDUPE_KEY_MAX, EVENT_DEDUPE_KEY_MAX, NewNotificationEvent, NotificationCategory,
        NotificationEventKind, NotificationTarget, RecipientScope, emit,
    };
    use crate::{
        capabilities::Capability, limits::ID_MAX, scratch_database::ScratchDatabase,
        test_support::connect_and_migrate_env,
    };

    const TEST_DB_ENV: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

    fn unique_workspace(prefix: &str) -> String {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{nanos:x}-{seq}")
    }

    async fn seed_workspace(pool: &PgPool, workspace_id: &str) {
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
            .bind(workspace_id)
            .execute(pool)
            .await
            .unwrap();
    }

    #[test]
    fn recipient_scope_serializes_as_tagged_json_matching_plan() {
        let cases = [
            (
                RecipientScope::members(["member-1", "member-2"]),
                json!({ "kind": "members", "ids": ["member-1", "member-2"] }),
            ),
            (
                RecipientScope::capability(Capability::ProgramManagement),
                json!({ "kind": "capability", "name": "program_management" }),
            ),
            (
                RecipientScope::capability(Capability::WorkspaceAdministration),
                json!({ "kind": "capability", "name": "workspace_administration" }),
            ),
            (
                RecipientScope::capability(Capability::Approval),
                json!({ "kind": "capability", "name": "approval" }),
            ),
            (
                RecipientScope::engagement_reviewers("eng-42"),
                json!({ "kind": "engagement_reviewers", "engagementId": "eng-42" }),
            ),
            (RecipientScope::Workspace, json!({ "kind": "workspace" })),
        ];

        for (scope, expected) in cases {
            let encoded = serde_json::to_value(&scope).unwrap();
            assert_eq!(encoded, expected);
            let decoded: RecipientScope = serde_json::from_value(encoded).unwrap();
            assert_eq!(decoded, scope);
        }

        // Nonexistent capability names must fail deserialization.
        for bogus in ["administer", "manage_program", "approve"] {
            let err = serde_json::from_value::<RecipientScope>(json!({
                "kind": "capability",
                "name": bogus
            }));
            assert!(
                err.is_err(),
                "bogus capability name {bogus:?} must not deserialize"
            );
        }
    }

    #[test]
    fn event_kinds_categories_and_dedupe_bounds_are_consistent() {
        for kind in NotificationEventKind::ALL {
            assert_eq!(NotificationEventKind::parse(kind.as_str()), Some(kind));
            let cat = kind.category();
            assert_eq!(NotificationCategory::parse(cat.as_str()), Some(cat));
        }
        for cat in NotificationCategory::ALL {
            assert_eq!(NotificationCategory::parse(cat.as_str()), Some(cat));
        }
        assert_eq!(NotificationEventKind::parse("unknown"), None);
        assert_eq!(NotificationCategory::parse("unknown"), None);
        assert_eq!(EVENT_DEDUPE_KEY_MAX, 227);
        assert_eq!(
            EVENT_DEDUPE_KEY_MAX + 1 + "webhook".len() + 1 + ID_MAX,
            DELIVERY_DEDUPE_KEY_MAX
        );
    }

    #[test]
    fn new_notification_event_builders_populate_fields() {
        let target = NotificationTarget::new(
            "change_record",
            "102",
            "Rotate TLS certificate",
            "/changes/102",
        );
        let mut payload = Map::new();
        payload.insert("revision".to_owned(), json!(2));
        let event = NewNotificationEvent::new(
            "acme",
            NotificationEventKind::ApprovalRequested,
            "change:102:submitted",
            target,
            RecipientScope::capability(Capability::Approval),
        )
        .with_batch_key("sweep:1")
        .with_actor("operator-1")
        .with_payload(payload.clone());

        assert_eq!(event.workspace_id, "acme");
        assert_eq!(event.event_kind, NotificationEventKind::ApprovalRequested);
        assert_eq!(event.category, NotificationCategory::Approvals);
        assert_eq!(event.dedupe_key, "change:102:submitted");
        assert_eq!(event.batch_key.as_deref(), Some("sweep:1"));
        assert_eq!(event.actor_member_id.as_deref(), Some("operator-1"));
        assert_eq!(event.target_kind, "change_record");
        assert_eq!(event.target_id, "102");
        assert_eq!(event.target_title, "Rotate TLS certificate");
        assert_eq!(event.link_path, "/changes/102");
        assert_eq!(
            event.recipient_scope,
            RecipientScope::capability(Capability::Approval)
        );
        assert_eq!(event.payload, payload);
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn migration_0204_enforces_notification_foundation_constraints() {
        let url = std::env::var(TEST_DB_ENV).unwrap();
        ScratchDatabase::run(&url, "notif_0204", |pool| async move {
            open_compliance_migrations::MIGRATOR
                .run(&pool)
                .await
                .unwrap();

            let workspace = "ws-notif-schema";
            seed_workspace(&pool, workspace).await;
            sqlx::query(
                "INSERT INTO workspace_members (workspace_id, member_id, role)
                 VALUES ($1, 'admin-1', 'operator')",
            )
            .bind(workspace)
            .execute(&pool)
            .await
            .unwrap();

            // 1. workspace_notification_settings: valid bounds and rejections.
            sqlx::query(
                "INSERT INTO workspace_notification_settings (
                     workspace_id, digest_hour_utc, weekly_digest_day, due_soon_days,
                     updated_by_member_id
                 )
                 VALUES ($1, 7, 1, NULL, 'admin-1')",
            )
            .bind(workspace)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "UPDATE workspace_notification_settings
                 SET digest_hour_utc = 23, weekly_digest_day = 7, due_soon_days = 180
                 WHERE workspace_id = $1",
            )
            .bind(workspace)
            .execute(&pool)
            .await
            .unwrap();
            for (ws, hour, day, due_soon) in [
                ("demo", 7_i16, 1_i16, None),
                (workspace, 24_i16, 1_i16, None),
                (workspace, 7_i16, 0_i16, None),
                (workspace, 7_i16, 8_i16, None),
                (workspace, 7_i16, 1_i16, Some(0_i16)),
            ] {
                let err = sqlx::query(
                    "INSERT INTO workspace_notification_settings (
                         workspace_id, digest_hour_utc, weekly_digest_day, due_soon_days,
                         updated_by_member_id
                     )
                     VALUES ($1, $2, $3, $4, 'admin-1')
                     ON CONFLICT (workspace_id) DO UPDATE
                         SET digest_hour_utc = EXCLUDED.digest_hour_utc,
                             weekly_digest_day = EXCLUDED.weekly_digest_day,
                             due_soon_days = EXCLUDED.due_soon_days",
                )
                .bind(ws)
                .bind(hour)
                .bind(day)
                .bind(due_soon)
                .execute(&pool)
                .await
                .unwrap_err();
                assert!(
                    err.as_database_error().is_some(),
                    "expected constraint error for ({ws}, {hour}, {day}, {due_soon:?})"
                );
            }

            // 2. workspace_smtp_config: only 465/587/2525 and tls/starttls; reject 25/plaintext.
            for (port, security) in [(465_i32, "tls"), (587_i32, "starttls"), (2525_i32, "tls")] {
                sqlx::query(
                    "INSERT INTO workspace_smtp_config (
                         workspace_id, host, port, security, from_address, username,
                         sealed_password, updated_by_member_id
                     )
                     VALUES (
                         $1, 'smtp.example.com', $2, $3, 'alerts@example.com', 'mailer',
                         $4, 'admin-1'
                     )
                     ON CONFLICT (workspace_id) DO UPDATE
                         SET port = EXCLUDED.port, security = EXCLUDED.security",
                )
                .bind(workspace)
                .bind(port)
                .bind(security)
                .bind(b"synthetic-sealed-smtp-password".as_slice())
                .execute(&pool)
                .await
                .unwrap();
            }
            for (ws, port, security) in [
                (workspace, 25_i32, "starttls"),
                (workspace, 80_i32, "tls"),
                (workspace, 5432_i32, "tls"),
                (workspace, 587_i32, "none"),
                ("demo", 587_i32, "starttls"),
            ] {
                let err = sqlx::query(
                    "INSERT INTO workspace_smtp_config
                         (workspace_id, host, port, security, from_address, updated_by_member_id)
                     VALUES ($1, 'smtp.example.com', $2, $3, 'alerts@example.com', 'admin-1')
                     ON CONFLICT (workspace_id) DO UPDATE
                         SET port = EXCLUDED.port, security = EXCLUDED.security",
                )
                .bind(ws)
                .bind(port)
                .bind(security)
                .execute(&pool)
                .await
                .unwrap_err();
                assert!(
                    err.as_database_error().is_some(),
                    "expected SMTP constraint error for ({ws}, {port}, {security})"
                );
            }

            // 3. notification_destinations: signing secret required iff webhook; no overlap column.
            let overlap_column_count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM information_schema.columns
                 WHERE table_schema = current_schema()
                   AND table_name = 'notification_destinations'
                   AND column_name IN ('previous_sealed_secret', 'previous_secret_expires_at')",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(overlap_column_count, 0);

            let slack_dest_id: i64 = sqlx::query_scalar(
                "INSERT INTO notification_destinations
                     (workspace_id, name, kind, target_hint, sealed_url, sealed_signing_secret,
                      events, created_by_member_id, updated_by_member_id)
                 VALUES ($1, '#sec-alerts', 'slack', 'hooks.slack.com/.../x9a2', $2, NULL,
                         ARRAY['failed_checks'], 'admin-1', 'admin-1')
                 RETURNING id",
            )
            .bind(workspace)
            .bind(b"synthetic-sealed-slack-url".as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();

            sqlx::query(
                "INSERT INTO notification_destinations
                     (workspace_id, name, kind, target_hint, sealed_url, sealed_signing_secret,
                      events, created_by_member_id, updated_by_member_id)
                 VALUES ($1, 'Compliance channel', 'teams', 'prod.logic.azure.com/...', $2, NULL,
                         ARRAY['connector_health'], 'admin-1', 'admin-1')",
            )
            .bind(workspace)
            .bind(b"synthetic-sealed-teams-url".as_slice())
            .execute(&pool)
            .await
            .unwrap();

            sqlx::query(
                "INSERT INTO notification_destinations
                     (workspace_id, name, kind, target_hint, sealed_url, sealed_signing_secret,
                      events, created_by_member_id, updated_by_member_id)
                 VALUES ($1, 'PagerDuty bridge', 'webhook', 'alerts.example.com/hook', $2, $3,
                         ARRAY['failed_checks', 'work_digest'], 'admin-1', 'admin-1')",
            )
            .bind(workspace)
            .bind(b"synthetic-sealed-webhook-url".as_slice())
            .bind(b"synthetic-sealed-webhook-secret".as_slice())
            .execute(&pool)
            .await
            .unwrap();

            // Webhook without signing secret must fail; Slack/Teams with signing secret must fail.
            for (kind, secret) in [
                ("webhook", None),
                ("slack", Some(b"unexpected-secret".as_slice())),
                ("teams", Some(b"unexpected-secret".as_slice())),
            ] {
                let err = sqlx::query(
                    "INSERT INTO notification_destinations
                         (workspace_id, name, kind, target_hint, sealed_url, sealed_signing_secret,
                          events, created_by_member_id, updated_by_member_id)
                     VALUES ($1, 'Invalid', $2, 'example.com/...', $3, $4,
                             ARRAY['failed_checks'], 'admin-1', 'admin-1')",
                )
                .bind(workspace)
                .bind(kind)
                .bind(b"synthetic-sealed-url".as_slice())
                .bind(secret)
                .execute(&pool)
                .await
                .unwrap_err();
                assert!(
                    err.as_database_error().is_some(),
                    "expected destination secret check failure for kind={kind}"
                );
            }

            // Invalid destination events (NULL element, event_kind instead of category, bogus value) must fail.
            for bad_events_sql in [
                "ARRAY['failed_checks', NULL]::text[]",
                "ARRAY['check_failed']::text[]",
                "ARRAY['not_a_category']::text[]",
            ] {
                let query = format!(
                    "INSERT INTO notification_destinations
                         (workspace_id, name, kind, target_hint, sealed_url, sealed_signing_secret,
                          events, created_by_member_id, updated_by_member_id)
                     VALUES ($1, 'Bad events', 'slack', 'hooks.slack.com/.../x9a2', $2, NULL,
                             {bad_events_sql}, 'admin-1', 'admin-1')"
                );
                let err = sqlx::query(sqlx::AssertSqlSafe(&query[..]))
                    .bind(workspace)
                    .bind(b"synthetic-sealed-url".as_slice())
                    .execute(&pool)
                    .await
                    .unwrap_err();
                assert!(
                    err.as_database_error().is_some(),
                    "expected destination events check failure for {bad_events_sql}"
                );
            }

            // Blank destination name and demo workspace must fail.
            for (ws, name) in [(workspace, "   "), ("demo", "Demo hook")] {
                let err = sqlx::query(
                    "INSERT INTO notification_destinations
                         (workspace_id, name, kind, target_hint, sealed_url, sealed_signing_secret,
                          events, created_by_member_id, updated_by_member_id)
                     VALUES ($1, $2, 'slack', 'hooks.slack.com/.../x9a2', $3, NULL,
                             ARRAY['failed_checks'], 'admin-1', 'admin-1')",
                )
                .bind(ws)
                .bind(name)
                .bind(b"synthetic-sealed-url".as_slice())
                .execute(&pool)
                .await
                .unwrap_err();
                assert!(
                    err.as_database_error().is_some(),
                    "expected destination check failure for ({ws}, {name:?})"
                );
            }

            // 4. member_notification_settings & member_notification_preferences.
            sqlx::query(
                "INSERT INTO member_notification_settings (workspace_id, member_id, digest_cadence)
                 VALUES ($1, 'admin-1', 'weekly')",
            )
            .bind(workspace)
            .execute(&pool)
            .await
            .unwrap();
            let bad_cadence = sqlx::query(
                "UPDATE member_notification_settings SET digest_cadence = 'hourly'
                 WHERE workspace_id = $1 AND member_id = 'admin-1'",
            )
            .bind(workspace)
            .execute(&pool)
            .await
            .unwrap_err();
            assert!(bad_cadence.as_database_error().is_some());

            sqlx::query(
                "INSERT INTO member_notification_preferences
                     (workspace_id, member_id, category, in_app, email)
                 VALUES ($1, 'admin-1', 'failed_checks', true, 'off')",
            )
            .bind(workspace)
            .execute(&pool)
            .await
            .unwrap();
            let bad_pref_cat = sqlx::query(
                "INSERT INTO member_notification_preferences
                     (workspace_id, member_id, category, in_app, email)
                 VALUES ($1, 'admin-1', 'check_failed', true, 'off')",
            )
            .bind(workspace)
            .execute(&pool)
            .await
            .unwrap_err();
            assert!(bad_pref_cat.as_database_error().is_some());

            // 5. notification_events constraints + in_app_notifications + ON DELETE SET NULL (event_id).
            let mut tx = pool.begin().await.unwrap();
            let event_id = emit(
                &mut tx,
                NewNotificationEvent::new(
                    workspace,
                    NotificationEventKind::CheckFailed,
                    "check:1:failed",
                    NotificationTarget::new("check", "chk-1", "MFA check", "/checks/chk-1"),
                    RecipientScope::members(["admin-1"]),
                ),
            )
            .await
            .unwrap()
            .unwrap();
            tx.commit().await.unwrap();

            // Negative attempts and setting both processed_at and failed_at must fail.
            let neg_attempts = sqlx::query(
                "UPDATE notification_events SET attempts = -1
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace)
            .bind(event_id)
            .execute(&pool)
            .await
            .unwrap_err();
            assert!(neg_attempts.as_database_error().is_some());

            let both_terminal = sqlx::query(
                "UPDATE notification_events
                 SET processed_at = statement_timestamp(), failed_at = statement_timestamp()
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace)
            .bind(event_id)
            .execute(&pool)
            .await
            .unwrap_err();
            assert!(both_terminal.as_database_error().is_some());

            // Invalid event_kind, category, and >227-char dedupe_key on notification_events must fail.
            for (kind, cat, key) in [
                ("bogus_event", "failed_checks", "bad:kind".to_owned()),
                ("check_failed", "bogus_category", "bad:cat".to_owned()),
                (
                    "check_failed",
                    "failed_checks",
                    "k".repeat(EVENT_DEDUPE_KEY_MAX + 1),
                ),
            ] {
                let err = sqlx::query(
                    "INSERT INTO notification_events
                         (workspace_id, event_kind, category, dedupe_key, target_kind, target_id,
                          target_title, link_path, recipient_scope)
                     VALUES ($1, $2, $3, $4, 'check', 'chk-1', 'MFA', '/checks/chk-1',
                             '{\"kind\":\"workspace\"}'::jsonb)",
                )
                .bind(workspace)
                .bind(kind)
                .bind(cat)
                .bind(key)
                .execute(&pool)
                .await
                .unwrap_err();
                assert!(
                    err.as_database_error().is_some(),
                    "expected notification_events constraint error for ({kind}, {cat})"
                );
            }

            let inbox_id: i64 = sqlx::query_scalar(
                "INSERT INTO in_app_notifications
                     (workspace_id, recipient_member_id, event_id, category, event_kind,
                      dedupe_key, title, target_kind, target_id, target_title, link_path)
                 VALUES ($1, 'admin-1', $2, 'failed_checks', 'check_failed',
                         'inbox:check:1', 'MFA check failed', 'check', 'chk-1', 'MFA check',
                         '/checks/chk-1')
                 RETURNING id",
            )
            .bind(workspace)
            .bind(event_id)
            .fetch_one(&pool)
            .await
            .unwrap();

            // Invalid category, event_kind, or >300-char dedupe_key on in_app_notifications must fail.
            for (cat, kind, key) in [
                ("bogus_category", "check_failed", "inbox:bad:cat".to_owned()),
                ("failed_checks", "bogus_kind", "inbox:bad:kind".to_owned()),
                (
                    "failed_checks",
                    "check_failed",
                    "i".repeat(DELIVERY_DEDUPE_KEY_MAX + 1),
                ),
            ] {
                let err = sqlx::query(
                    "INSERT INTO in_app_notifications
                         (workspace_id, recipient_member_id, event_id, category, event_kind,
                          dedupe_key, title, target_kind, target_id, target_title, link_path)
                     VALUES ($1, 'admin-1', $2, $3, $4, $5, 'Title', 'check', 'chk-1', 'MFA',
                             '/checks/chk-1')",
                )
                .bind(workspace)
                .bind(event_id)
                .bind(cat)
                .bind(kind)
                .bind(key)
                .execute(&pool)
                .await
                .unwrap_err();
                assert!(
                    err.as_database_error().is_some(),
                    "expected in_app_notifications constraint error for ({cat}, {kind})"
                );
            }

            let dup_inbox = sqlx::query(
                "INSERT INTO in_app_notifications
                     (workspace_id, recipient_member_id, event_id, category, event_kind,
                      dedupe_key, title, target_kind, target_id, target_title, link_path)
                 VALUES ($1, 'admin-1', $2, 'failed_checks', 'check_failed',
                         'inbox:check:1', 'MFA check failed', 'check', 'chk-1', 'MFA check',
                         '/checks/chk-1')",
            )
            .bind(workspace)
            .bind(event_id)
            .execute(&pool)
            .await
            .unwrap_err();
            assert!(dup_inbox.as_database_error().is_some());

            sqlx::query("DELETE FROM notification_events WHERE workspace_id = $1 AND id = $2")
                .bind(workspace)
                .bind(event_id)
                .execute(&pool)
                .await
                .unwrap();
            let cleared_event_id: Option<i64> = sqlx::query_scalar(
                "SELECT event_id FROM in_app_notifications WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace)
            .bind(inbox_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(cleared_event_id, None);

            // 6. notification_deliveries extensions: slack/teams, failures, events, retry, and
            //    destination deletion preserving snapshot with destination_id = NULL.
            let slack_delivery_id: i64 = sqlx::query_scalar(
                "INSERT INTO notification_deliveries
                     (workspace_id, event, channel, recipient_member_id, dedupe_key, message,
                      status, failure, finished_at, destination_id, destination_name_snapshot,
                      http_status)
                 VALUES ($1, 'check_failed', 'slack', NULL, 'deliv:slack:1', '{}'::jsonb,
                         'failed', 'rejected', statement_timestamp(), $2, '#sec-alerts', 502)
                 RETURNING id",
            )
            .bind(workspace)
            .bind(slack_dest_id)
            .fetch_one(&pool)
            .await
            .unwrap();

            sqlx::query(
                "INSERT INTO notification_deliveries
                     (workspace_id, event, channel, recipient_member_id, dedupe_key, message,
                      status, failure, finished_at, destination_id, destination_name_snapshot,
                      retried_from_delivery_id)
                 VALUES ($1, 'connector_attention', 'teams', NULL, 'deliv:teams:1', '{}'::jsonb,
                         'suppressed', 'blocked_destination', statement_timestamp(), NULL,
                         'Compliance channel', $2)",
            )
            .bind(workspace)
            .bind(slack_delivery_id)
            .execute(&pool)
            .await
            .unwrap();

            sqlx::query(
                "INSERT INTO notification_deliveries
                     (workspace_id, event, channel, recipient_member_id, dedupe_key, message,
                      status, failure, finished_at)
                 VALUES ($1, 'auditor_follow_up', 'email', 'admin-1', 'deliv:email:1',
                         '{}'::jsonb, 'suppressed', 'opted_out', statement_timestamp())",
            )
            .bind(workspace)
            .execute(&pool)
            .await
            .unwrap();

            for bad_status in [99_i16, 600_i16] {
                let err = sqlx::query(
                    "UPDATE notification_deliveries
                     SET http_status = $3
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(workspace)
                .bind(slack_delivery_id)
                .bind(bad_status)
                .execute(&pool)
                .await
                .unwrap_err();
                assert!(
                    err.as_database_error().is_some(),
                    "expected http_status check failure for {bad_status}"
                );
            }

            let self_retry = sqlx::query(
                "UPDATE notification_deliveries
                 SET retried_from_delivery_id = id
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace)
            .bind(slack_delivery_id)
            .execute(&pool)
            .await
            .unwrap_err();
            assert!(self_retry.as_database_error().is_some());

            sqlx::query(
                "DELETE FROM notification_destinations
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace)
            .bind(slack_dest_id)
            .execute(&pool)
            .await
            .unwrap();
            let (remaining_dest_id, remaining_snapshot): (Option<i64>, Option<String>) =
                sqlx::query_as(
                    "SELECT destination_id, destination_name_snapshot
                     FROM notification_deliveries
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(workspace)
                .bind(slack_delivery_id)
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(remaining_dest_id, None);
            assert_eq!(remaining_snapshot.as_deref(), Some("#sec-alerts"));

            // 7. access_events: change_record_id FK + 8 new notification kinds + existing kinds.
            let change_record_id: i64 = sqlx::query_scalar(
                "INSERT INTO change_records
                     (workspace_id, title, category, change_type, state, requester_member_id)
                 VALUES ($1, 'Rotate TLS certificate', 'dns-tls-and-email-auth', 'normal',
                         'draft', 'admin-1')
                 RETURNING id",
            )
            .bind(workspace)
            .fetch_one(&pool)
            .await
            .unwrap();

            sqlx::query(
                "INSERT INTO access_events (workspace_id, member_id, kind, change_record_id)
                 VALUES ($1, 'admin-1', 'change_record_created', $2),
                        ($1, 'admin-1', 'change_record_created', NULL),
                        ($1, 'admin-1', 'email_domain_updated', NULL)",
            )
            .bind(workspace)
            .bind(change_record_id)
            .execute(&pool)
            .await
            .unwrap();

            let bad_change_fk = sqlx::query(
                "INSERT INTO access_events (workspace_id, member_id, kind, change_record_id)
                 VALUES ($1, 'admin-1', 'change_record_created', 999999)",
            )
            .bind(workspace)
            .execute(&pool)
            .await
            .unwrap_err();
            assert!(bad_change_fk.as_database_error().is_some());

            for kind in [
                "notification_email_updated",
                "notification_email_removed",
                "notification_destination_created",
                "notification_destination_updated",
                "notification_destination_removed",
                "notification_destination_secret_rotated",
                "notification_settings_updated",
                "notification_delivery_retried",
            ] {
                sqlx::query(
                    "INSERT INTO access_events (workspace_id, member_id, kind)
                     VALUES ($1, 'admin-1', $2)",
                )
                .bind(workspace)
                .bind(kind)
                .execute(&pool)
                .await
                .unwrap();
            }

            // 8. Verify outbox ordering, batching, pruning, and ON DELETE SET NULL FK indexes exist.
            let expected_indexes = [
                "notification_events_unprocessed",
                "notification_events_batch",
                "notification_events_processed",
                "notification_events_failed",
                "in_app_notifications_recipient",
                "in_app_notifications_unread",
                "in_app_notifications_event",
                "in_app_notifications_created",
                "notification_deliveries_finished",
                "notification_deliveries_destination",
                "notification_deliveries_retried_from",
                "access_events_change_record",
            ];
            let found_indexes: Vec<String> = sqlx::query_scalar(
                "SELECT indexname FROM pg_indexes
                 WHERE schemaname = current_schema()
                   AND indexname = ANY($1)",
            )
            .bind(expected_indexes.as_slice())
            .fetch_all(&pool)
            .await
            .unwrap();
            for index_name in expected_indexes {
                assert!(
                    found_indexes.iter().any(|found| found == index_name),
                    "expected index {index_name} to exist after migration 0204"
                );
            }
        })
        .await;
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn emit_inserts_dedupes_isolates_workspaces_and_rolls_back_atomically() {
        let pool =
            connect_and_migrate_env(TEST_DB_ENV, &open_compliance_migrations::MIGRATOR).await;
        let ws_a = unique_workspace("notif-a");
        let ws_b = unique_workspace("notif-b");
        seed_workspace(&pool, &ws_a).await;
        seed_workspace(&pool, &ws_b).await;

        let make_event = |workspace_id: &str, dedupe_key: &str| {
            let mut payload = Map::new();
            payload.insert("turn".to_owned(), json!("waiting_on_operator"));
            NewNotificationEvent::new(
                workspace_id,
                NotificationEventKind::AuditorFollowUp,
                dedupe_key,
                NotificationTarget::new(
                    "engagement_feedback",
                    "77",
                    "SOC 2 Q4",
                    "/engagements/eng-1",
                ),
                RecipientScope::engagement_reviewers("eng-1"),
            )
            .with_batch_key("eng-1:batch")
            .with_actor("reviewer-1")
            .with_payload(payload)
        };

        // First emit inserts and commits.
        let mut tx = pool.begin().await.unwrap();
        let inserted_id = emit(&mut tx, make_event(&ws_a, "follow-up:77"))
            .await
            .unwrap();
        assert!(inserted_id.is_some());
        tx.commit().await.unwrap();

        let (stored_scope, stored_payload, processed_is_null, attempts, failed_is_null): (
            DbJson<RecipientScope>,
            DbJson<Value>,
            bool,
            i32,
            bool,
        ) = sqlx::query_as(
            "SELECT recipient_scope, payload, processed_at IS NULL, attempts, failed_at IS NULL
             FROM notification_events
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&ws_a)
        .bind(inserted_id.unwrap())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            stored_scope.0,
            RecipientScope::engagement_reviewers("eng-1")
        );
        assert_eq!(stored_payload.0, json!({ "turn": "waiting_on_operator" }));
        assert!(processed_is_null);
        assert_eq!(attempts, 0);
        assert!(failed_is_null);

        // Duplicate (workspace_id, dedupe_key) returns Ok(None) and does not add a row.
        let mut dup_tx = pool.begin().await.unwrap();
        let dup = emit(&mut dup_tx, make_event(&ws_a, "follow-up:77"))
            .await
            .unwrap();
        assert_eq!(dup, None);
        dup_tx.commit().await.unwrap();

        let ws_a_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM notification_events WHERE workspace_id = $1")
                .bind(&ws_a)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(ws_a_count, 1);

        // Same dedupe_key in another workspace succeeds independently.
        let mut other_tx = pool.begin().await.unwrap();
        let other_id = emit(&mut other_tx, make_event(&ws_b, "follow-up:77"))
            .await
            .unwrap();
        assert!(other_id.is_some());
        other_tx.commit().await.unwrap();

        // Exact max-length dedupe_key (227 chars) succeeds; 228 chars and blank fields fail cleanly.
        let exact_max_key = "d".repeat(EVENT_DEDUPE_KEY_MAX);
        let mut max_tx = pool.begin().await.unwrap();
        assert!(
            emit(&mut max_tx, make_event(&ws_a, &exact_max_key))
                .await
                .unwrap()
                .is_some()
        );
        max_tx.commit().await.unwrap();

        let invalid_events = [
            make_event(&ws_a, "   "),
            make_event(&ws_a, &"d".repeat(EVENT_DEDUPE_KEY_MAX + 1)),
            make_event(&ws_a, "bad-batch").with_batch_key("   "),
            NewNotificationEvent::new(
                &ws_a,
                NotificationEventKind::Assignment,
                "bad-target-kind",
                NotificationTarget::new("   ", "1", "Title", "/my-work"),
                RecipientScope::Workspace,
            ),
            NewNotificationEvent::new(
                &ws_a,
                NotificationEventKind::Assignment,
                "bad-link-path",
                NotificationTarget::new("task", "1", "Title", "   "),
                RecipientScope::Workspace,
            ),
        ];
        for invalid in invalid_events {
            let mut bad_tx = pool.begin().await.unwrap();
            let err = emit(&mut bad_tx, invalid).await.unwrap_err();
            assert!(err.as_database_error().is_some());
            bad_tx.rollback().await.unwrap();
        }

        // Same-transaction domain write + outbox emission rolls back or commits atomically.
        let mut domain_rollback_tx = pool.begin().await.unwrap();
        let rolled_back_change_id: i64 = sqlx::query_scalar(
            "INSERT INTO change_records
                 (workspace_id, title, category, change_type, state, requester_member_id)
             VALUES ($1, 'Aborted change', 'dns-tls-and-email-auth', 'normal', 'draft', 'admin-1')
             RETURNING id",
        )
        .bind(&ws_a)
        .fetch_one(&mut *domain_rollback_tx)
        .await
        .unwrap();
        assert!(
            emit(
                &mut domain_rollback_tx,
                make_event(&ws_a, &format!("change:{rolled_back_change_id}:aborted")),
            )
            .await
            .unwrap()
            .is_some()
        );
        domain_rollback_tx.rollback().await.unwrap();

        let change_after_rollback: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM change_records WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&ws_a)
        .bind(rolled_back_change_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let event_after_rollback: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM notification_events WHERE workspace_id = $1 AND dedupe_key = $2",
        )
        .bind(&ws_a)
        .bind(format!("change:{rolled_back_change_id}:aborted"))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(change_after_rollback, 0);
        assert_eq!(event_after_rollback, 0);

        let mut domain_commit_tx = pool.begin().await.unwrap();
        let committed_change_id: i64 = sqlx::query_scalar(
            "INSERT INTO change_records
                 (workspace_id, title, category, change_type, state, requester_member_id)
             VALUES ($1, 'Committed change', 'dns-tls-and-email-auth', 'normal', 'draft', 'admin-1')
             RETURNING id",
        )
        .bind(&ws_a)
        .fetch_one(&mut *domain_commit_tx)
        .await
        .unwrap();
        assert!(
            emit(
                &mut domain_commit_tx,
                make_event(&ws_a, &format!("change:{committed_change_id}:committed")),
            )
            .await
            .unwrap()
            .is_some()
        );
        domain_commit_tx.commit().await.unwrap();

        let change_after_commit: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM change_records WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&ws_a)
        .bind(committed_change_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let event_after_commit: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM notification_events WHERE workspace_id = $1 AND dedupe_key = $2",
        )
        .bind(&ws_a)
        .bind(format!("change:{committed_change_id}:committed"))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(change_after_commit, 1);
        assert_eq!(event_after_commit, 1);

        // Demo workspace is rejected by the database check constraint.
        let mut demo_tx = pool.begin().await.unwrap();
        let demo_err = emit(&mut demo_tx, make_event("demo", "follow-up:demo"))
            .await
            .unwrap_err();
        assert!(demo_err.as_database_error().is_some());
        demo_tx.rollback().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn outbox_skip_locked_claim_rollback_and_poison_row_backoff() {
        let pool =
            connect_and_migrate_env(TEST_DB_ENV, &open_compliance_migrations::MIGRATOR).await;
        let ws = unique_workspace("notif-claim");
        seed_workspace(&pool, &ws).await;

        let mut seed_tx = pool.begin().await.unwrap();
        let ev1 = emit(
            &mut seed_tx,
            NewNotificationEvent::new(
                &ws,
                NotificationEventKind::CheckFailed,
                "claim:1",
                NotificationTarget::new("check", "chk-1", "Check 1", "/checks/chk-1"),
                RecipientScope::capability(Capability::ProgramManagement),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        let ev2 = emit(
            &mut seed_tx,
            NewNotificationEvent::new(
                &ws,
                NotificationEventKind::CheckFailed,
                "claim:2",
                NotificationTarget::new("check", "chk-2", "Check 2", "/checks/chk-2"),
                RecipientScope::capability(Capability::ProgramManagement),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        seed_tx.commit().await.unwrap();

        let claim_sql = "SELECT id FROM notification_events
                         WHERE workspace_id = $1
                           AND processed_at IS NULL
                           AND failed_at IS NULL
                           AND next_attempt_at <= statement_timestamp()
                           AND (lease_expires_at IS NULL OR lease_expires_at <= statement_timestamp())
                         ORDER BY next_attempt_at, occurred_at, id
                         LIMIT 1
                         FOR UPDATE SKIP LOCKED";

        // Worker A locks ev1; concurrent Worker B skips ev1 via SKIP LOCKED and claims ev2.
        let mut worker_a = pool.begin().await.unwrap();
        let claimed_a: i64 = sqlx::query_scalar(claim_sql)
            .bind(&ws)
            .fetch_one(&mut *worker_a)
            .await
            .unwrap();
        assert_eq!(claimed_a, ev1);

        let mut worker_b = pool.begin().await.unwrap();
        let claimed_b: i64 = sqlx::query_scalar(claim_sql)
            .bind(&ws)
            .fetch_one(&mut *worker_b)
            .await
            .unwrap();
        assert_eq!(claimed_b, ev2);
        sqlx::query(
            "UPDATE notification_events
             SET processed_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&ws)
        .bind(ev2)
        .execute(&mut *worker_b)
        .await
        .unwrap();
        worker_b.commit().await.unwrap();

        // Worker A crashes / rolls back: ev1 becomes immediately claimable again without loss.
        worker_a.rollback().await.unwrap();

        let mut worker_c = pool.begin().await.unwrap();
        let reclaimed: i64 = sqlx::query_scalar(claim_sql)
            .bind(&ws)
            .fetch_one(&mut *worker_c)
            .await
            .unwrap();
        assert_eq!(reclaimed, ev1);

        // Backing off a poison row moves its next_attempt_at into the future so newer due events
        // are not head-of-line stalled.
        sqlx::query(
            "UPDATE notification_events
             SET attempts = attempts + 1,
                 next_attempt_at = statement_timestamp() + interval '10 minutes',
                 lease_expires_at = NULL
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&ws)
        .bind(ev1)
        .execute(&mut *worker_c)
        .await
        .unwrap();
        worker_c.commit().await.unwrap();

        let mut tx_ev3 = pool.begin().await.unwrap();
        let ev3 = emit(
            &mut tx_ev3,
            NewNotificationEvent::new(
                &ws,
                NotificationEventKind::CheckFailed,
                "claim:3",
                NotificationTarget::new("check", "chk-3", "Check 3", "/checks/chk-3"),
                RecipientScope::capability(Capability::ProgramManagement),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        tx_ev3.commit().await.unwrap();

        let mut worker_d = pool.begin().await.unwrap();
        let next_due: i64 = sqlx::query_scalar(claim_sql)
            .bind(&ws)
            .fetch_one(&mut *worker_d)
            .await
            .unwrap();
        assert_eq!(
            next_due, ev3,
            "backed-off poison row must not stall subsequent due outbox events"
        );
        worker_d.rollback().await.unwrap();

        // Marking ev1 permanently failed excludes it from due claims even if next_attempt_at passes.
        sqlx::query(
            "UPDATE notification_events
             SET next_attempt_at = statement_timestamp() - interval '1 minute',
                 failed_at = statement_timestamp()
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&ws)
        .bind(ev1)
        .execute(&pool)
        .await
        .unwrap();

        let mut worker_e = pool.begin().await.unwrap();
        let after_fail: i64 = sqlx::query_scalar(claim_sql)
            .bind(&ws)
            .fetch_one(&mut *worker_e)
            .await
            .unwrap();
        assert_eq!(after_fail, ev3);
        worker_e.rollback().await.unwrap();
    }
}
