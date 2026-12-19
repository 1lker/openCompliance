//! Later failing runs an approved exception covers. A connector run that fails while an exception
//! of the same rule, rule version and target is in force is recorded as covered when it arrives;
//! `connector_check_covering_exception` holds the conditions, and reads never derive coverage
//! again. Recording a run and approving an exception of the same subject are serialized, so the
//! rows end the same whichever of the two commits first.

use open_compliance_core::canonical_json::hex_lower;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;

use crate::checks;

/// Takes the coverage lock of the subject of `check_id` (provider, rule and target) until the
/// transaction ends; a GitHub change approval capture has no subject and takes none. Recording a run and
/// approving an exception take it before reading what the other writes, so whichever commits
/// first, the second sees it.
pub async fn lock_subject(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('exception-coverage'::text, $1::text, found.subject)::text, 0
         ))
         FROM (SELECT check_exception_subject($1, $2) AS subject) found
         WHERE found.subject IS NOT NULL",
    )
    .bind(workspace)
    .bind(check_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// Records the run `check_id` as covered when an approved exception covers it. Called in the
/// transaction that records the run. A complete pass that arrives after later failing runs ends
/// their coverage, as it would have had it arrived first.
pub(crate) async fn record_run(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
) -> Result<(), sqlx::Error> {
    lock_subject(connection, workspace, check_id).await?;
    let changed = sqlx::query_scalar::<_, String>(
        "DELETE FROM check_exception_coverage coverage
         USING connector_check_records this_record, checks this_run, connector_check_records later_record,
               checks later
         WHERE (this_record.workspace_id, this_record.check_id) = ($1, $2) AND this_record.rule_id <> 'github.change-approval'
           AND (this_run.workspace_id, this_run.id) = (this_record.workspace_id, this_record.check_id)
           AND (later_record.workspace_id, later_record.provider, later_record.rule_id, later_record.target_id)
             = (this_record.workspace_id, this_record.provider, this_record.rule_id, this_record.target_id)
           AND (later.workspace_id, later.id) = (later_record.workspace_id, later_record.check_id)
           AND later.checked_at > this_run.checked_at
           AND (coverage.workspace_id, coverage.covered_check_id) = (later.workspace_id, later.id)
           AND connector_check_covering_exception($1, later.id) IS DISTINCT FROM coverage.exception_id
         RETURNING coverage.covered_check_id",
    )
    .bind(workspace)
    .bind(check_id)
    .fetch_all(&mut *connection)
    .await?;
    for run in changed.iter().map(String::as_str).chain([check_id]) {
        write(connection, workspace, run).await?;
    }
    Ok(())
}

/// Records the failed runs of the subject of `excepted` that arrived after it and that an approved
/// exception covers but no coverage row names yet: runs recorded while an approval was being
/// written. Called in the transaction that approves an exception of `excepted`.
pub async fn record_after_approval(
    connection: &mut PgConnection,
    workspace: &str,
    excepted: &str,
) -> Result<(), sqlx::Error> {
    lock_subject(connection, workspace, excepted).await?;
    let runs = sqlx::query_scalar::<_, String>(
        "SELECT later.id
         FROM connector_check_records excepted_record
         JOIN checks excepted
           ON (excepted.workspace_id, excepted.id) = (excepted_record.workspace_id, excepted_record.check_id)
         JOIN connector_check_records later_record
           ON (later_record.workspace_id, later_record.provider, later_record.rule_id, later_record.target_id)
            = (excepted_record.workspace_id, excepted_record.provider, excepted_record.rule_id,
               excepted_record.target_id)
         JOIN checks later ON (later.workspace_id, later.id) = (later_record.workspace_id, later_record.check_id)
         WHERE (excepted_record.workspace_id, excepted_record.check_id) = ($1, $2)
           AND excepted_record.rule_id <> 'github.change-approval'
           AND later.checked_at > excepted.checked_at AND later.status = 'failed'
           AND NOT EXISTS (
               SELECT 1 FROM check_exception_coverage coverage
               WHERE (coverage.workspace_id, coverage.covered_check_id) = (later.workspace_id, later.id)
           )
           AND connector_check_covering_exception($1, later.id) IS NOT NULL
         ORDER BY later.checked_at, later.id",
    )
    .bind(workspace)
    .bind(excepted)
    .fetch_all(&mut *connection)
    .await?;
    for run in &runs {
        write(connection, workspace, run).await?;
    }
    Ok(())
}

/// Writes the coverage row of the run `check_id` when an approved exception covers it.
async fn write(
    connection: &mut PgConnection,
    workspace: &str,
    check_id: &str,
) -> Result<(), sqlx::Error> {
    let covering = sqlx::query_as::<_, (String, i64, String)>(
        "SELECT proposal.check_id, proposal.id, record.rule_version
         FROM check_exception_proposals proposal
         JOIN connector_check_records record ON (record.workspace_id, record.check_id) = ($1, $2)
         WHERE proposal.workspace_id = $1 AND proposal.id = connector_check_covering_exception($1, $2)",
    )
    .bind(workspace)
    .bind(check_id)
    .fetch_optional(&mut *connection)
    .await?;
    let Some((excepted, exception, rule_version)) = covering else {
        return Ok(());
    };
    let check = checks::read_for_operators(connection, workspace, check_id)
        .await?
        .pop()
        .ok_or(sqlx::Error::RowNotFound)?;
    let unencodable = || sqlx::Error::Protocol("could not encode the covered run".into());
    let evidence = serde_json::to_value(check).map_err(|_| unencodable())?;
    let digest = revision_digest(workspace, &evidence, None).map_err(|_| unencodable())?;
    sqlx::query(
        "INSERT INTO check_exception_coverage
             (workspace_id, check_id, exception_id, covered_check_id, rule_version, covered_evidence_revision_digest)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(workspace)
    .bind(&excepted)
    .bind(exception)
    .bind(check_id)
    .bind(&rule_version)
    .bind(&digest)
    .execute(connection)
    .await?;
    Ok(())
}

pub fn revision_digest(
    workspace: &str,
    evidence: &Value,
    capture_digest: Option<&str>,
) -> Result<String, sqlx::Error> {
    let mut evidence = evidence.clone();
    evidence.sort_all_objects();
    let encoded = serde_json::to_vec(&(workspace, &evidence, capture_digest))
        .map_err(|_| sqlx::Error::Protocol("could not encode review evidence revision".into()))?;
    let mut hash = Sha256::new();
    hash.update(b"oc-check-revision-v1\0");
    hash.update(encoded);
    Ok(format!("sha256:{}", hex_lower(hash.finalize())))
}
