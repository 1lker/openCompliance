//! Writes contract results into the shared check record.

use std::fmt;

use sqlx::{Connection, PgConnection, types::Json};

use super::{CheckResult, Collection};
use crate::access::DEMO_WORKSPACE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StoreError {
    DemoWorkspace,
    Serialization,
    ConflictingRecord,
    Database,
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::DemoWorkspace => "connector checks require a private workspace",
            Self::Serialization => "connector check could not be encoded",
            Self::ConflictingRecord => "connector check conflicts with an existing check",
            Self::Database => "connector check could not be stored",
        })
    }
}

impl std::error::Error for StoreError {}

impl From<sqlx::Error> for StoreError {
    fn from(_: sqlx::Error) -> Self {
        Self::Database
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(_: serde_json::Error) -> Self {
        Self::Serialization
    }
}

/// Records one result as a check with its observations and returns the check ID.
/// A repeated delivery of the same run returns the existing check and writes nothing.
pub(crate) async fn record(
    connection: &mut PgConnection,
    workspace: &str,
    result: &CheckResult,
) -> Result<String, StoreError> {
    if workspace == DEMO_WORKSPACE {
        return Err(StoreError::DemoWorkspace);
    }
    let check_id = result.check_id()?;
    let document = result.document()?;
    let collection = result.collection();
    let mut write = connection.begin().await?;
    let created = sqlx::query_scalar::<_, String>(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, $3, $4, $5, $6, $7::text::check_status, $8)
         ON CONFLICT (workspace_id, id) DO NOTHING
         RETURNING id",
    )
    .bind(workspace)
    .bind(&check_id)
    .bind(collection.rule.title)
    .bind(result.description())
    .bind(&collection.target.name)
    .bind(collection.run.finished_at)
    .bind(result.outcome().as_str())
    .bind(collection.rule.statement)
    .fetch_optional(&mut *write)
    .await?
    .is_some();
    if created {
        sqlx::query(
            "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
             SELECT $1, $2 || ':' || facts.key, $2, facts.label, facts.detail, facts.\"observedAt\", facts.source
             FROM jsonb_to_recordset($3::jsonb)
                  AS facts(key text, label text, detail text, \"observedAt\" timestamptz, source text)",
        )
        .bind(workspace)
        .bind(&check_id)
        .bind(Json(result.observations()))
        .execute(&mut *write)
        .await?;
        insert(&mut write, workspace, &check_id, collection, &document).await?;
        // A failed run of a rule and target an approved exception covers is recorded as covered now.
        crate::check_review::exceptions::coverage::record_run(&mut write, workspace, &check_id)
            .await?;
    } else {
        let stored = sqlx::query_scalar::<_, Json<serde_json::Value>>(
            "SELECT record FROM connector_check_records WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(workspace)
        .bind(&check_id)
        .fetch_optional(&mut *write)
        .await?;
        if stored.map(|record| record.0) != Some(document) {
            return Err(StoreError::ConflictingRecord);
        }
    }
    write.commit().await?;
    Ok(check_id)
}

/// Records the contract document of a check a provider store has just created
/// under its own capture identifier.
pub(crate) async fn record_capture(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
    result: &CheckResult,
) -> Result<(), StoreError> {
    let document = result.document()?;
    insert(
        connection,
        workspace,
        check_id,
        result.collection(),
        &document,
    )
    .await
}

async fn insert(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
    collection: &Collection,
    document: &serde_json::Value,
) -> Result<(), StoreError> {
    let reasons: Vec<&str> = collection
        .coverage
        .reasons()
        .iter()
        .map(|reason| reason.as_str())
        .collect();
    sqlx::query(
        "INSERT INTO connector_check_records
             (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
              coverage, coverage_reasons, record)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(collection.rule.provider.as_str())
    .bind(collection.rule.id)
    .bind(collection.rule.version)
    .bind(&collection.target.id)
    .bind(&collection.target.name)
    .bind(collection.coverage.state().as_str())
    .bind(reasons)
    .bind(Json(document))
    .execute(connection)
    .await?;
    Ok(())
}
