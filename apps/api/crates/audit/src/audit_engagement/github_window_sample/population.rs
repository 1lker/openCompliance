use std::{collections::BTreeSet, num::NonZeroU64, ops::Range};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::{FromRow, PgConnection};

use crate::{
    AppError, ErrorCode,
    canonical_json::sha256_prefixed,
    errors,
    evidence_store::EvidenceStore,
    github_approval::{self, ApprovalSnapshot, Outcome},
    github_source::has_required_facts,
    github_store::{self, CaptureLocation},
    github_transport::Repository,
};

use super::{MAX_POPULATION, invalid_population};

#[derive(FromRow)]
struct CaptureRow {
    check_id: String,
    tombstoned: bool,
    #[sqlx(flatten)]
    location: CaptureLocation,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CaptureRecord {
    format_version: u8,
    /// The GitHub it was read from, when that is not github.com.
    #[serde(rename = "server")]
    _server: Option<serde::de::IgnoredAny>,
    repository: String,
    repository_id: NonZeroU64,
    pull_request: NonZeroU64,
    evaluation: RecordedEvaluation,
    snapshot: ApprovalSnapshot,
    review_failure: Option<serde::de::IgnoredAny>,
    dismissal_failure: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedEvaluation {
    rule_version: String,
    outcome: Outcome,
}

pub(super) struct PopulationCapture {
    pub(super) check_id: String,
    pub(super) pull_request: NonZeroU64,
    pub(super) capture_digest: String,
    pub(super) outcome: Outcome,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn validate(
    connection: &mut PgConnection,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
    repository_id: NonZeroU64,
    window: Range<DateTime<Utc>>,
    check_ids: &[String],
    count: i64,
    lock_for_share: bool,
) -> Result<Vec<PopulationCapture>, AppError> {
    if check_ids.len() > MAX_POPULATION
        || count != check_ids.len() as i64
        || window.start >= window.end
    {
        return Err(invalid_population());
    }
    // Query checks (CR.0) before github_change_captures (CR.1) in COLLATE "C" ASC order so
    // tombstoned checks whose capture row was deleted return 409 evidence_tombstoned instead of
    // being dropped by an INNER JOIN and reported as 400 invalid_population.
    let check_lock = if lock_for_share {
        " FOR SHARE OF c"
    } else {
        ""
    };
    let check_rows: Vec<(String, bool)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT c.id, (c.tombstoned_at IS NOT NULL) AS tombstoned
         FROM checks c
         WHERE c.workspace_id = $1 AND c.id = ANY($2)
         ORDER BY c.id COLLATE \"C\" ASC{check_lock}"
    )))
    .bind(workspace)
    .bind(check_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if check_rows.iter().any(|(_, tombstoned)| *tombstoned) {
        return Err(errors::conflict(ErrorCode::EvidenceTombstoned));
    }
    if check_rows.len() != check_ids.len() {
        return Err(invalid_population());
    }

    let capture_lock = if lock_for_share {
        " FOR SHARE OF g"
    } else {
        ""
    };
    let rows = sqlx::query_as::<_, CaptureRow>(sqlx::AssertSqlSafe(format!(
        "SELECT g.check_id,
                (g.tombstoned_at IS NOT NULL) AS tombstoned,
                g.record, g.artifact_digest
         FROM github_change_captures g
         WHERE g.workspace_id = $1 AND g.check_id = ANY($2)
         ORDER BY g.check_id COLLATE \"C\" ASC{capture_lock}"
    )))
    .bind(workspace)
    .bind(check_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if rows.iter().any(|row| row.tombstoned) {
        return Err(errors::conflict(ErrorCode::EvidenceTombstoned));
    }
    if rows.len() != check_ids.len() {
        return Err(invalid_population());
    }
    let mut population = Vec::with_capacity(rows.len());
    let mut pull_requests = BTreeSet::new();
    for row in rows {
        let mut document = row
            .location
            .read(evidence_store)
            .await
            .map_err(|_| invalid_population())?;
        let (identity, _) =
            github_store::capture_identity(document.clone()).map_err(|_| invalid_population())?;
        document.sort_all_objects();
        let bytes = serde_json::to_vec(&document).map_err(|_| invalid_population())?;
        let record: CaptureRecord =
            serde_json::from_value(document).map_err(|_| invalid_population())?;
        let (owner, name) = record
            .repository
            .split_once('/')
            .ok_or_else(invalid_population)?;
        let evaluation = github_approval::evaluate(&record.snapshot);
        if identity != row.check_id
            || record.format_version != 1
            || record.repository_id != repository_id
            || !(Repository { owner, name }).valid()
            || !record.snapshot.reviews_complete
            || !record.snapshot.dismissal_history_complete
            || record.review_failure.is_some()
            || record.dismissal_failure.is_some()
            || !has_required_facts(&record.snapshot)
            || record
                .snapshot
                .merged_at
                .is_none_or(|merged| !window.contains(&merged))
            || record.evaluation.rule_version != evaluation.rule_version
            || record.evaluation.outcome != evaluation.outcome
            || !pull_requests.insert(record.pull_request)
        {
            return Err(invalid_population());
        }
        population.push(PopulationCapture {
            check_id: row.check_id,
            pull_request: record.pull_request,
            capture_digest: sha256_prefixed(&bytes),
            outcome: evaluation.outcome,
        });
    }
    Ok(population)
}
