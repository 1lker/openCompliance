//! Installation identity and restored-database collection pause state.
//!
//! A restored or cloned database starts with collection paused (`mode = 'unconfirmed'`) so no
//! background schedule or manual connector run can call external providers alongside production
//! until an administrator confirms whether this instance is `production` or a `drill` copy.
//! Confirming `drill` keeps collection paused permanently for that copy; confirming `production`
//! resumes collection and records the instance fingerprint.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool};
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error, evidence_store,
};

/// `access_events.kind` recorded when an administrator confirms installation identity via API.
pub const CONFIRMED_EVENT_KIND: &str = "installation_identity_confirmed";

/// API error code returned when a provider-calling route is invoked while collection is paused.
pub const COLLECTION_PAUSED_ERROR: &str = "collection_paused";

/// The error response returned by provider-calling routes while collection is paused.
pub fn collection_paused_failure() -> ApiFailure {
    api_error(StatusCode::CONFLICT, COLLECTION_PAUSED_ERROR)
}

/// Normalizes a SHA-256 digest (accepting bare 64-hex or `sha256:<64-hex>`, case-insensitive,
/// trimmed) into canonical bare 64 lowercase hex digits.
pub fn normalize_sha256_digest(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let hex = trimmed.strip_prefix("sha256:").unwrap_or(&trimmed);
    evidence_store::validate_digest(hex)
        .ok()
        .map(|()| hex.to_owned())
}

/// Formats a canonical 64-hex SHA-256 digest with its `sha256:` prefix for API responses.
pub fn format_sha256_digest(hex: &str) -> String {
    format!("sha256:{hex}")
}

/// Database ledger state reported by `verify-recovery`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryDatabaseState {
    Unavailable,
    Empty,
    Pending,
    Incompatible,
    Current,
}

/// Transient sign-in state reported by `verify-recovery`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryTransientSignIn {
    Absent,
    Present,
    NotChecked,
}

/// Private evidence verification state reported by `verify-recovery`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryPrivateEvidence {
    Verified,
    NotReferenced,
    StoreRequired,
    InvalidStore,
    Unverified,
    NotChecked,
}

/// Structured output of `open-compliance-api verify-recovery`, also accepted when recording a
/// restore drill.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecoveryVerificationReport {
    pub database: RecoveryDatabaseState,
    pub transient_sign_in: RecoveryTransientSignIn,
    pub private_evidence: RecoveryPrivateEvidence,
}

impl RecoveryVerificationReport {
    /// True when the restored database ledger, transient sign-in cleanup, and private evidence
    /// all passed `verify-recovery`.
    pub const fn ready(&self) -> bool {
        matches!(self.database, RecoveryDatabaseState::Current)
            && matches!(self.transient_sign_in, RecoveryTransientSignIn::Absent)
            && matches!(
                self.private_evidence,
                RecoveryPrivateEvidence::Verified | RecoveryPrivateEvidence::NotReferenced
            )
    }
}

/// Current identity mode of this Open Compliance installation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum InstallationMode {
    Production,
    Drill,
    Unconfirmed,
}

impl InstallationMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Drill => "drill",
            Self::Unconfirmed => "unconfirmed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "production" => Some(Self::Production),
            "drill" => Some(Self::Drill),
            "unconfirmed" => Some(Self::Unconfirmed),
            _ => None,
        }
    }

    /// True while collection must remain paused (both `unconfirmed` and `drill`).
    pub const fn collection_paused(self) -> bool {
        !matches!(self, Self::Production)
    }
}

/// Identity modes an administrator may confirm an installation as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ConfirmableInstallationMode {
    Production,
    Drill,
}

impl ConfirmableInstallationMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Drill => "drill",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "production" => Some(Self::Production),
            "drill" => Some(Self::Drill),
            _ => None,
        }
    }
}

/// Current installation identity and pause state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InstallationIdentity {
    pub mode: InstallationMode,
    pub collection_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub restored_from_backup_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub source_backup_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub restored_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub confirmed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub confirmed_by: Option<String>,
}

impl InstallationIdentity {
    fn default_production() -> Self {
        Self {
            mode: InstallationMode::Production,
            collection_paused: false,
            restored_from_backup_at: None,
            source_backup_digest: None,
            restored_at: None,
            confirmed_at: None,
            confirmed_by: None,
        }
    }
}

/// API response for reading or confirming installation identity.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InstallationIdentityResponse {
    pub access: Member,
    pub identity: InstallationIdentity,
}

/// Request body for confirming installation identity.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfirmInstallationIdentity {
    pub workspace_id: String,
    pub member_id: String,
    pub mode: ConfirmableInstallationMode,
}

impl ConfirmInstallationIdentity {
    fn validate(&self, member: &Member) -> Result<(), ApiFailure> {
        if self.workspace_id != member.workspace_id {
            return Err(api_error(StatusCode::NOT_FOUND, "not_found"));
        }
        if self.member_id != member.member_id {
            return Err(api_error(StatusCode::FORBIDDEN, "session_binding_mismatch"));
        }
        Ok(())
    }
}

#[derive(FromRow)]
struct IdentityRow {
    mode: String,
    restored_from_backup_at: Option<DateTime<Utc>>,
    source_backup_digest: Option<String>,
    restored_at: Option<DateTime<Utc>>,
    confirmed_at: Option<DateTime<Utc>>,
    confirmed_by_member_id: Option<String>,
    cluster_system_id: Option<String>,
    database_name: Option<String>,
    app_origin: Option<String>,
}

impl IdentityRow {
    fn into_identity(self) -> InstallationIdentity {
        let mode = InstallationMode::parse(&self.mode).unwrap_or(InstallationMode::Unconfirmed);
        InstallationIdentity {
            mode,
            collection_paused: mode.collection_paused(),
            restored_from_backup_at: self.restored_from_backup_at,
            source_backup_digest: self
                .source_backup_digest
                .as_deref()
                .map(format_sha256_digest),
            restored_at: self.restored_at,
            confirmed_at: self.confirmed_at,
            confirmed_by: self.confirmed_by_member_id,
        }
    }
}

const SELECT_ROW: &str = "SELECT mode, restored_from_backup_at, source_backup_digest, restored_at,
                                 confirmed_at, confirmed_by_member_id,
                                 cluster_system_id, database_name, app_origin
                          FROM installation_identity
                          WHERE id";

async fn current_cluster_system_id(conn: &mut PgConnection) -> Result<Option<String>, sqlx::Error> {
    sqlx::query("SAVEPOINT oc_cluster_system_id")
        .execute(&mut *conn)
        .await?;
    let result =
        sqlx::query_scalar::<_, String>("SELECT system_identifier::text FROM pg_control_system()")
            .fetch_one(&mut *conn)
            .await;
    match result {
        Ok(id) => {
            sqlx::query("RELEASE SAVEPOINT oc_cluster_system_id")
                .execute(&mut *conn)
                .await?;
            Ok(Some(id))
        }
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("42501") => {
            sqlx::query("ROLLBACK TO SAVEPOINT oc_cluster_system_id")
                .execute(&mut *conn)
                .await?;
            sqlx::query("RELEASE SAVEPOINT oc_cluster_system_id")
                .execute(&mut *conn)
                .await?;
            Ok(None)
        }
        Err(error) => {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT oc_cluster_system_id")
                .execute(&mut *conn)
                .await;
            Err(error)
        }
    }
}

async fn current_database_name(conn: &mut PgConnection) -> Result<String, sqlx::Error> {
    sqlx::query_scalar("SELECT current_database()")
        .fetch_one(conn)
        .await
}

/// Reconciles installation identity at server startup after migrations have run and before any
/// background collection scheduler starts.
///
/// - Drains `_open_compliance_pending_restore` (written by `workspace-recovery.sh` when restoring
///   an older pre-0157 backup) into `installation_identity` (`mode = 'unconfirmed'`).
/// - On a fresh or newly upgraded database, records `mode = 'production'` with the current
///   instance fingerprint.
/// - On an existing `production` row whose database cluster, database name, or `APP_ORIGIN`
///   changed (e.g., an unassisted restore or clone into another environment), transitions to
///   `mode = 'unconfirmed'` so collection starts paused.
pub async fn reconcile_on_startup(
    pool: &PgPool,
    app_origin: &str,
) -> Result<InstallationIdentity, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let cluster_system_id = current_cluster_system_id(&mut tx).await?;
    let database_name = current_database_name(&mut tx).await?;

    let has_pending: bool = sqlx::query_scalar(
        "SELECT to_regclass('public._open_compliance_pending_restore') IS NOT NULL",
    )
    .fetch_one(&mut *tx)
    .await?;
    if has_pending {
        let pending: Option<(Option<DateTime<Utc>>, Option<String>)> = sqlx::query_as(
            "SELECT backup_taken_at, source_backup_digest
             FROM public._open_compliance_pending_restore
             ORDER BY recorded_at DESC
             LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?;
        sqlx::query("DROP TABLE IF EXISTS public._open_compliance_pending_restore")
            .execute(&mut *tx)
            .await?;
        let (backup_taken_at, raw_digest) = pending.unwrap_or((None, None));
        let digest = raw_digest.as_deref().and_then(normalize_sha256_digest);
        let row = sqlx::query_as::<_, IdentityRow>(
            "INSERT INTO installation_identity (
                 id, mode, restored_from_backup_at, source_backup_digest, restored_at,
                 confirmed_at, confirmed_by_member_id,
                 cluster_system_id, database_name, app_origin, updated_at
             )
             VALUES (
                 true, 'unconfirmed', COALESCE($1, statement_timestamp()), $2, statement_timestamp(),
                 NULL, NULL, $3, $4, $5, statement_timestamp()
             )
             ON CONFLICT (id) DO UPDATE SET
                 mode = 'unconfirmed',
                 restored_from_backup_at = COALESCE(EXCLUDED.restored_from_backup_at, statement_timestamp()),
                 source_backup_digest = EXCLUDED.source_backup_digest,
                 restored_at = statement_timestamp(),
                 confirmed_at = NULL,
                 confirmed_by_member_id = NULL,
                 cluster_system_id = EXCLUDED.cluster_system_id,
                 database_name = EXCLUDED.database_name,
                 app_origin = EXCLUDED.app_origin,
                 updated_at = statement_timestamp()
             RETURNING mode, restored_from_backup_at, source_backup_digest, restored_at,
                       confirmed_at, confirmed_by_member_id,
                       cluster_system_id, database_name, app_origin",
        )
        .bind(backup_taken_at)
        .bind(digest)
        .bind(&cluster_system_id)
        .bind(&database_name)
        .bind(app_origin)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(row.into_identity());
    }

    let existing = sqlx::query_as::<_, IdentityRow>(&format!("{SELECT_ROW} FOR UPDATE"))
        .fetch_optional(&mut *tx)
        .await?;

    let row = match existing {
        None => {
            sqlx::query_as::<_, IdentityRow>(
                "INSERT INTO installation_identity (
                     id, mode, cluster_system_id, database_name, app_origin, updated_at
                 )
                 VALUES (true, 'production', $1, $2, $3, statement_timestamp())
                 RETURNING mode, restored_from_backup_at, source_backup_digest, restored_at,
                           confirmed_at, confirmed_by_member_id,
                           cluster_system_id, database_name, app_origin",
            )
            .bind(&cluster_system_id)
            .bind(&database_name)
            .bind(app_origin)
            .fetch_one(&mut *tx)
            .await?
        }
        Some(row) => {
            let mode = InstallationMode::parse(&row.mode).unwrap_or(InstallationMode::Unconfirmed);
            let cluster_changed = row.cluster_system_id.is_some()
                && cluster_system_id.is_some()
                && row.cluster_system_id != cluster_system_id;
            let db_changed = row
                .database_name
                .as_deref()
                .is_some_and(|stored| stored != database_name);
            let origin_changed = row
                .app_origin
                .as_deref()
                .is_some_and(|stored| stored != app_origin);

            if mode == InstallationMode::Production
                && (cluster_changed || db_changed || origin_changed)
            {
                sqlx::query_as::<_, IdentityRow>(
                    "UPDATE installation_identity
                     SET mode = 'unconfirmed',
                         restored_from_backup_at = COALESCE(restored_from_backup_at, statement_timestamp()),
                         restored_at = statement_timestamp(),
                         confirmed_at = NULL,
                         confirmed_by_member_id = NULL,
                         cluster_system_id = $1,
                         database_name = $2,
                         app_origin = $3,
                         updated_at = statement_timestamp()
                     WHERE id
                     RETURNING mode, restored_from_backup_at, source_backup_digest, restored_at,
                               confirmed_at, confirmed_by_member_id,
                               cluster_system_id, database_name, app_origin",
                )
                .bind(&cluster_system_id)
                .bind(&database_name)
                .bind(app_origin)
                .fetch_one(&mut *tx)
                .await?
            } else if row.app_origin.is_none()
                || row.database_name.is_none()
                || (row.cluster_system_id.is_none() && cluster_system_id.is_some())
            {
                sqlx::query_as::<_, IdentityRow>(
                    "UPDATE installation_identity
                     SET cluster_system_id = COALESCE(cluster_system_id, $1),
                         database_name = COALESCE(database_name, $2),
                         app_origin = COALESCE(app_origin, $3),
                         updated_at = statement_timestamp()
                     WHERE id
                     RETURNING mode, restored_from_backup_at, source_backup_digest, restored_at,
                               confirmed_at, confirmed_by_member_id,
                               cluster_system_id, database_name, app_origin",
                )
                .bind(&cluster_system_id)
                .bind(&database_name)
                .bind(app_origin)
                .fetch_one(&mut *tx)
                .await?
            } else {
                row
            }
        }
    };

    tx.commit().await?;
    Ok(row.into_identity())
}

/// Returns `true` while collection is paused (`unconfirmed` or `drill`), or `false` for
/// `production` (and when no row exists yet).
pub async fn is_paused(pool: &PgPool) -> Result<bool, sqlx::Error> {
    let paused = sqlx::query_scalar::<_, bool>(
        "SELECT mode <> 'production' FROM installation_identity WHERE id",
    )
    .fetch_optional(pool)
    .await?;
    Ok(paused.unwrap_or(false))
}

/// Same as [`is_paused`], holding a `FOR SHARE` lock on the singleton row for the duration of the
/// caller's transaction so a background claim serializes cleanly with identity confirmation.
pub async fn is_paused_held(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    let paused = sqlx::query_scalar::<_, bool>(
        "SELECT mode <> 'production' FROM installation_identity WHERE id FOR SHARE",
    )
    .fetch_optional(conn)
    .await?;
    Ok(paused.unwrap_or(false))
}

/// Reads the current installation identity without mutating the database.
pub async fn read(conn: &mut PgConnection) -> Result<InstallationIdentity, sqlx::Error> {
    let row = sqlx::query_as::<_, IdentityRow>(SELECT_ROW)
        .fetch_optional(conn)
        .await?;
    Ok(row.map_or_else(
        InstallationIdentity::default_production,
        IdentityRow::into_identity,
    ))
}

/// Marks this database as freshly restored from a backup taken at `restored_from_backup_at`,
/// pausing all collection until confirmed.
pub async fn mark_restored(
    conn: &mut PgConnection,
    restored_from_backup_at: DateTime<Utc>,
    source_backup_digest: Option<&str>,
) -> Result<InstallationIdentity, sqlx::Error> {
    let digest = source_backup_digest.and_then(normalize_sha256_digest);
    let row = sqlx::query_as::<_, IdentityRow>(
        "INSERT INTO installation_identity (
             id, mode, restored_from_backup_at, source_backup_digest, restored_at,
             confirmed_at, confirmed_by_member_id, updated_at
         )
         VALUES (true, 'unconfirmed', $1, $2, statement_timestamp(), NULL, NULL, statement_timestamp())
         ON CONFLICT (id) DO UPDATE SET
             mode = 'unconfirmed',
             restored_from_backup_at = EXCLUDED.restored_from_backup_at,
             source_backup_digest = EXCLUDED.source_backup_digest,
             restored_at = statement_timestamp(),
             confirmed_at = NULL,
             confirmed_by_member_id = NULL,
             updated_at = statement_timestamp()
         RETURNING mode, restored_from_backup_at, source_backup_digest, restored_at,
                   confirmed_at, confirmed_by_member_id,
                   cluster_system_id, database_name, app_origin",
    )
    .bind(restored_from_backup_at)
    .bind(digest)
    .fetch_one(conn)
    .await?;
    Ok(row.into_identity())
}

/// Confirms this installation as `production` or `drill`, updating the stored instance fingerprint.
pub async fn confirm(
    conn: &mut PgConnection,
    mode: ConfirmableInstallationMode,
    confirmed_by_member_id: &str,
    app_origin: Option<&str>,
) -> Result<InstallationIdentity, sqlx::Error> {
    let cluster_system_id = current_cluster_system_id(conn).await?;
    let database_name = current_database_name(conn).await?;
    let row = sqlx::query_as::<_, IdentityRow>(
        "INSERT INTO installation_identity (
             id, mode, confirmed_at, confirmed_by_member_id,
             cluster_system_id, database_name, app_origin, updated_at
         )
         VALUES (
             true, $1, statement_timestamp(), $2, $3, $4, $5, statement_timestamp()
         )
         ON CONFLICT (id) DO UPDATE SET
             mode = EXCLUDED.mode,
             confirmed_at = statement_timestamp(),
             confirmed_by_member_id = EXCLUDED.confirmed_by_member_id,
             cluster_system_id = EXCLUDED.cluster_system_id,
             database_name = EXCLUDED.database_name,
             app_origin = EXCLUDED.app_origin,
             updated_at = statement_timestamp()
         RETURNING mode, restored_from_backup_at, source_backup_digest, restored_at,
                   confirmed_at, confirmed_by_member_id,
                   cluster_system_id, database_name, app_origin",
    )
    .bind(mode.as_str())
    .bind(confirmed_by_member_id)
    .bind(&cluster_system_id)
    .bind(&database_name)
    .bind(app_origin)
    .fetch_one(conn)
    .await?;
    Ok(row.into_identity())
}

#[utoipa::path(
    get,
    path = "/api/installation/identity",
    operation_id = "readInstallationIdentity",
    responses(
        (status = 200, description = "Current installation identity and collection pause state", body = InstallationIdentityResponse),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administrator required", body = ApiError),
        (status = 500, description = "Installation identity could not be read", body = ApiError)
    )
)]
pub async fn get_identity(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<InstallationIdentityResponse>, ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let identity = read(&mut tx).await.map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(InstallationIdentityResponse {
        access: member,
        identity,
    }))
}

#[utoipa::path(
    post,
    path = "/api/installation/identity",
    operation_id = "confirmInstallationIdentity",
    request_body = ConfirmInstallationIdentity,
    responses(
        (status = 200, description = "Installation identity confirmed", body = InstallationIdentityResponse),
        (status = 400, description = "Invalid confirmation request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administrator or matching session required", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 500, description = "Installation identity could not be confirmed", body = ApiError)
    )
)]
pub async fn confirm_identity(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<ConfirmInstallationIdentity>, JsonRejection>,
) -> Result<Json<InstallationIdentityResponse>, ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = body.map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_request"))?;
    input.validate(&member)?;
    let identity = confirm(
        &mut tx,
        input.mode,
        &member.member_id,
        Some(state.access.origin()),
    )
    .await
    .map_err(access::unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        CONFIRMED_EVENT_KIND,
        None,
    )
    .await
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(InstallationIdentityResponse {
        access: member,
        identity,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_normalization_accepts_prefixed_and_bare_hex() {
        let hex = "a".repeat(64);
        assert_eq!(normalize_sha256_digest(&hex).as_deref(), Some(hex.as_str()));
        assert_eq!(
            normalize_sha256_digest(&format!("  SHA256:{}  ", "A".repeat(64))).as_deref(),
            Some(hex.as_str())
        );
        assert_eq!(normalize_sha256_digest("not-a-digest"), None);
        assert_eq!(
            normalize_sha256_digest(&format!("sha256:{}", "g".repeat(64))),
            None
        );
    }

    #[test]
    fn pause_semantics_keep_unconfirmed_and_drill_paused() {
        assert!(!InstallationMode::Production.collection_paused());
        assert!(InstallationMode::Drill.collection_paused());
        assert!(InstallationMode::Unconfirmed.collection_paused());
    }
}
