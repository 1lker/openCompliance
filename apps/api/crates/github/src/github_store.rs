use open_compliance_core::canonical_json::hex_lower;
use std::{collections::HashMap, fmt, num::NonZeroU64};

use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::canonical_json::{sha256_hex, sha256_prefixed};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{Acquire, PgConnection, Postgres, Transaction, types::Json};

use crate::{
    access::DEMO_WORKSPACE,
    connector_contract,
    evidence_store::EvidenceStore,
    github_approval::{self, ApprovalSnapshot, Evaluation, Outcome, ReviewDecision, ReviewState},
    github_transport::{Capture, Repository, SourceError},
};

/// How a recorded review names its author when the capture holds no GitHub login for them: every
/// capture made before logins were stored, and an account whose login GitHub did not send.
pub(crate) const UNRECORDED_LOGIN: &str = "a GitHub account whose login was not recorded";

#[derive(Debug)]
pub struct StoredCapture {
    pub check_id: String,
    pub outcome: Outcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    DemoWorkspace,
    Serialization,
    ConflictingRecord,
    Artifact,
    Database,
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::DemoWorkspace => "GitHub captures require a private workspace",
            Self::Serialization => "GitHub capture could not be encoded",
            Self::ConflictingRecord => "GitHub capture conflicts with an existing check",
            Self::Artifact => "GitHub evidence artifact is unavailable",
            Self::Database => "GitHub capture could not be stored",
        })
    }
}

impl std::error::Error for StoreError {}

impl From<sqlx::Error> for StoreError {
    fn from(_: sqlx::Error) -> Self {
        Self::Database
    }
}

#[derive(sqlx::FromRow)]
pub struct CaptureLocation {
    record: Option<Json<serde_json::Value>>,
    artifact_digest: Option<String>,
}

impl CaptureLocation {
    pub async fn read(
        self,
        evidence_store: Option<&EvidenceStore>,
    ) -> Result<serde_json::Value, StoreError> {
        match (self.record, self.artifact_digest) {
            (Some(Json(record)), None) => Ok(record),
            (None, Some(digest)) => {
                let store = evidence_store.ok_or(StoreError::Artifact)?;
                let bytes = store
                    .read(&digest)
                    .await
                    .map_err(|_| StoreError::Artifact)?;
                serde_json::from_slice(&bytes).map_err(|_| StoreError::Artifact)
            }
            _ => Err(StoreError::Database),
        }
    }
}

pub struct ReviewCapture {
    pub digest: String,
    pub merged_on: Option<NaiveDate>,
    pub change_approval_outcome: Option<Outcome>,
    pub synthetic_example: bool,
}

pub async fn review_capture(
    connection: &mut PgConnection,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
    check_id: &str,
    repository: &str,
) -> Result<Option<ReviewCapture>, StoreError> {
    let location = sqlx::query_as::<_, CaptureLocation>(
        "SELECT record, artifact_digest FROM github_change_captures WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(workspace)
    .bind(check_id)
    .fetch_optional(connection)
    .await?;
    capture_at(location, evidence_store, check_id, repository).await
}

/// The review captures of several checks of a workspace, each a check ID and its repository, in
/// their order, from one query. A capture that cannot be read fails only its own check.
pub async fn review_captures(
    connection: &mut PgConnection,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
    checks: &[(&str, &str)],
) -> Result<Vec<Result<Option<ReviewCapture>, StoreError>>, StoreError> {
    let ids: Vec<&str> = checks.iter().map(|(check_id, _)| *check_id).collect();
    let mut locations: HashMap<String, CaptureLocation> = sqlx::query_as::<
        _,
        (String, Option<Json<serde_json::Value>>, Option<String>),
    >(
        "SELECT check_id, record, artifact_digest FROM github_change_captures WHERE workspace_id = $1 AND check_id = ANY($2)",
    )
    .bind(workspace)
    .bind(&ids)
    .fetch_all(connection)
    .await?
    .into_iter()
    .map(|(check_id, record, artifact_digest)| {
        (
            check_id,
            CaptureLocation {
                record,
                artifact_digest,
            },
        )
    })
    .collect();
    let mut captures = Vec::with_capacity(checks.len());
    for (check_id, repository) in checks {
        let location = locations.remove(*check_id);
        captures.push(capture_at(location, evidence_store, check_id, repository).await);
    }
    Ok(captures)
}

/// The review capture of a check from its stored location, if it has one.
async fn capture_at(
    location: Option<CaptureLocation>,
    evidence_store: Option<&EvidenceStore>,
    check_id: &str,
    repository: &str,
) -> Result<Option<ReviewCapture>, StoreError> {
    let Some(location) = location else {
        return if check_id.starts_with("github-approval-") {
            Err(StoreError::Artifact)
        } else {
            Ok(None)
        };
    };
    let mut record = location.read(evidence_store).await?;
    let (identity, _) = capture_identity(record.clone())?;
    if identity != check_id
        || record.get("repository").and_then(serde_json::Value::as_str) != Some(repository)
    {
        return Err(StoreError::ConflictingRecord);
    }
    let merged_on = record
        .pointer("/snapshot/mergedAt")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .map(|time| time.with_timezone(&Utc).date_naive());
    let synthetic_example =
        record.get("source").and_then(serde_json::Value::as_str) == Some("synthetic_example");
    let known_rule_and_source = (record.get("source").is_none() || synthetic_example)
        && record
            .pointer("/evaluation/ruleVersion")
            .and_then(serde_json::Value::as_str)
            == Some(github_approval::RULE_VERSION);
    let change_approval_outcome = match (
        known_rule_and_source,
        record
            .pointer("/evaluation/outcome")
            .and_then(serde_json::Value::as_str),
    ) {
        (true, Some("failed")) => Some(Outcome::Failed),
        (true, Some("passed")) => Some(Outcome::Passed),
        _ => None,
    };
    record.sort_all_objects();
    let bytes = serde_json::to_vec(&record).map_err(|_| StoreError::Serialization)?;
    Ok(Some(ReviewCapture {
        digest: sha256_prefixed(&bytes),
        merged_on,
        change_approval_outcome,
        synthetic_example,
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    format_version: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repository_id: Option<NonZeroU64>,
    repository: String,
    pull_request: NonZeroU64,
    evaluation: Evaluation,
    snapshot: ApprovalSnapshot,
    review_failure: Option<SourceError>,
    dismissal_failure: Option<SourceError>,
}

#[derive(Serialize)]
struct Observation {
    id: String,
    label: &'static str,
    detail: String,
    recorded_at: DateTime<Utc>,
    source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    identifiers: Option<[Identifier; 2]>,
}

/// A number GitHub gave a record, kept for the check's Details.
#[derive(Serialize)]
struct Identifier {
    label: &'static str,
    value: String,
}

impl Observation {
    fn into_contract(self) -> connector_contract::Observation {
        connector_contract::Observation {
            key: self.id,
            label: self.label.to_owned(),
            detail: self.detail,
            source: self.source.to_owned(),
            observed_at: self.recorded_at,
        }
    }
}

/// Save a capture in the workspace already authorized by the caller.
pub async fn store_capture(
    transaction: &mut Transaction<'_, Postgres>,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
    repository: &Repository<'_>,
    number: NonZeroU64,
    capture: Capture,
) -> Result<StoredCapture, StoreError> {
    store(
        transaction,
        evidence_store,
        workspace,
        repository,
        number,
        capture,
        None,
    )
    .await
}

pub async fn store_example(
    transaction: &mut Transaction<'_, Postgres>,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
    number: NonZeroU64,
    snapshot: ApprovalSnapshot,
) -> Result<StoredCapture, StoreError> {
    store(
        transaction,
        evidence_store,
        workspace,
        &Repository {
            owner: "1lker",
            name: "opencompliance",
        },
        number,
        Capture {
            repository_id: None,
            snapshot,
            review_failure: None,
            dismissal_failure: None,
        },
        Some("synthetic_example"),
    )
    .await
}

pub(crate) struct PreparedCapture {
    number: NonZeroU64,
    record: Record,
    encoded: String,
    check_id: String,
    identity: serde_json::Value,
    outcome: Outcome,
    contract_outcome: connector_contract::Outcome,
    coverage: connector_contract::Coverage,
    status: &'static str,
    title: String,
    description: String,
}

impl PreparedCapture {
    pub(crate) fn check_id(&self) -> &str {
        &self.check_id
    }
}

pub(crate) fn prepare_capture(
    workspace: &str,
    repository: &Repository<'_>,
    number: NonZeroU64,
    capture: Capture,
    source: Option<&'static str>,
) -> Result<PreparedCapture, StoreError> {
    if workspace == DEMO_WORKSPACE {
        return Err(StoreError::DemoWorkspace);
    }

    let Capture {
        repository_id,
        mut snapshot,
        review_failure,
        dismissal_failure,
    } = capture;
    snapshot.reviews_complete &= review_failure.is_none() && snapshot.reviews.is_some();
    snapshot.dismissal_history_complete &=
        dismissal_failure.is_none() && snapshot.dismissals.is_some();
    canonicalize(&mut snapshot);

    let record = Record {
        format_version: 1,
        source,
        repository_id,
        repository: format!("{}/{}", repository.owner, repository.name).to_ascii_lowercase(),
        pull_request: number,
        evaluation: github_approval::evaluate(&snapshot),
        snapshot,
        review_failure,
        dismissal_failure,
    };
    let mut document = serde_json::to_value(&record).map_err(|_| StoreError::Serialization)?;
    document.sort_all_objects();
    let encoded = serde_json::to_string(&document).map_err(|_| StoreError::Serialization)?;
    let (check_id, identity) = capture_identity(document)?;
    let outcome = record.evaluation.outcome;
    let coverage = connector_contract::github::coverage(
        &record.snapshot,
        record.review_failure,
        record.dismissal_failure,
    );
    let contract_outcome = connector_contract::github::outcome(&coverage, outcome);
    let status = contract_outcome.as_str();
    let description = github_approval::explain(&record.snapshot, number);
    let title = if source.is_some() {
        format!("Change approval #{number}")
    } else {
        "Change approval".to_owned()
    };
    Ok(PreparedCapture {
        number,
        record,
        encoded,
        check_id,
        identity,
        outcome,
        contract_outcome,
        coverage,
        status,
        title,
        description,
    })
}

async fn store(
    transaction: &mut Transaction<'_, Postgres>,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
    repository: &Repository<'_>,
    number: NonZeroU64,
    capture: Capture,
    source: Option<&'static str>,
) -> Result<StoredCapture, StoreError> {
    let prepared = prepare_capture(workspace, repository, number, capture, source)?;
    store_prepared(transaction, evidence_store, workspace, prepared, None).await
}

pub(crate) async fn store_prepared(
    transaction: &mut Transaction<'_, Postgres>,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
    prepared: PreparedCapture,
    alert_batch_key: Option<&str>,
) -> Result<StoredCapture, StoreError> {
    let PreparedCapture {
        number,
        record,
        encoded,
        check_id,
        identity,
        outcome,
        contract_outcome,
        coverage,
        status,
        title,
        description,
    } = prepared;

    // Follow canonical evidence-retention lock order (L2(S, CR) -> L3(S, CR) -> checks FOR SHARE)
    // documented in `open_compliance_audit::evidence_retention::engine`.
    sqlx::query(
        "SELECT pg_advisory_xact_lock_shared(
             hashtextextended('evidence-retention-lifecycle:' || $1 || ':connector_receipts', 0)
         )",
    )
    .bind(workspace)
    .execute(&mut **transaction)
    .await?;

    let mut write = transaction.begin().await?;
    let mut wrote_digest: Option<String> = None;

    let write_outcome: Result<(), StoreError> = async {
        let recorded_at = sqlx::query_scalar::<_, DateTime<Utc>>(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, $2, $3, $4, $5, statement_timestamp(), $6::text::check_status,
                     'The latest effective decision by an independent reviewer must approve the final pull request head before merge.')
             ON CONFLICT (workspace_id, id) DO NOTHING
             RETURNING checked_at",
        )
        .bind(workspace)
        .bind(&check_id)
        .bind(&title)
        .bind(description)
        .bind(&record.repository)
        .bind(status)
        .fetch_optional(&mut *write)
        .await?;

        if let Some(recorded_at) = recorded_at {
            let (inline, artifact_digest) = if let Some(store) = evidence_store {
                // Hold the shared object advisory lock across EvidenceStore::write and transaction
                // commit so retention's post-commit blob cleanup never unlinks an uncommitted blob.
                let bytes = encoded.into_bytes();
                let digest = sha256_hex(&bytes);
                sqlx::query(
                    "SELECT pg_advisory_xact_lock_shared(hashtextextended('evidence-object:' || $1, 0))",
                )
                .bind(&digest)
                .execute(&mut *write)
                .await?;
                let stored_digest = store.write(bytes).await.map_err(|_| StoreError::Artifact)?;
                if stored_digest != digest {
                    return Err(StoreError::Artifact);
                }
                wrote_digest = Some(stored_digest.clone());
                (None, Some(stored_digest))
            } else {
                (Some(encoded), None)
            };
            sqlx::query(
                "INSERT INTO github_change_captures (workspace_id, check_id, record, artifact_digest)
                 VALUES ($1, $2, $3::text::jsonb, $4)",
            )
            .bind(workspace)
            .bind(&check_id)
            .bind(inline)
            .bind(artifact_digest)
            .execute(&mut *write)
            .await?;

            let facts = observations(&record, recorded_at);
            sqlx::query(
                "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source, identifiers)
                 SELECT $1, $2 || ':' || facts.id, $2, facts.label, facts.detail, facts.recorded_at, facts.source,
                        facts.identifiers
                 FROM jsonb_to_recordset($3::jsonb)
                      AS facts(id text, label text, detail text, recorded_at timestamptz, source text,
                               identifiers jsonb)",
            )
            .bind(workspace)
            .bind(&check_id)
            .bind(Json(&facts))
            .execute(&mut *write)
            .await?;

            let result = connector_contract::github::result(
                connector_contract::github::collection(
                    record.repository_id,
                    &record.repository,
                    number,
                    coverage,
                    recorded_at,
                ),
                outcome,
                facts.into_iter().map(Observation::into_contract).collect(),
            );
            connector_contract::store::record_capture(&mut write, workspace, &check_id, &result)
                .await
                .map_err(|_| StoreError::Database)?;
            if record.source.is_none()
                && matches!(
                    contract_outcome,
                    connector_contract::Outcome::Failed
                        | connector_contract::Outcome::InsufficientEvidence
                )
            {
                let batch_key = match alert_batch_key {
                    Some(batch_key) => batch_key.to_owned(),
                    None => {
                        let txid: i64 = sqlx::query_scalar("SELECT txid_current()")
                            .fetch_one(&mut *write)
                            .await?;
                        format!("check_failed:github:tx:{txid}")
                    }
                };
                connector_contract::store::emit_check_failed_if_eligible(
                    &mut write,
                    workspace,
                    &check_id,
                    &title,
                    contract_outcome,
                    &batch_key,
                    connector_contract::store::CheckAlertSubject::Connector {
                        provider: connector_contract::Provider::Github,
                        rule_id: connector_contract::github::RULE.id,
                        target_id: &result.collection().target.id,
                        target_name: &result.collection().target.name,
                        pull_request: Some(number.get()),
                    },
                )
                .await?;
            }
        } else {
            let tombstoned: bool = sqlx::query_scalar(
                "SELECT tombstoned_at IS NOT NULL FROM checks
                 WHERE workspace_id = $1 AND id = $2
                 FOR SHARE",
            )
            .bind(workspace)
            .bind(&check_id)
            .fetch_optional(&mut *write)
            .await?
            .ok_or(StoreError::ConflictingRecord)?;
            if tombstoned {
                return Ok(());
            }
            let existing: CaptureLocation = sqlx::query_as(
                "SELECT record, artifact_digest FROM github_change_captures
                 WHERE workspace_id = $1 AND check_id = $2",
            )
            .bind(workspace)
            .bind(&check_id)
            .fetch_optional(&mut *write)
            .await?
            .ok_or(StoreError::ConflictingRecord)?;
            let (_, prior_identity) = capture_identity(existing.read(evidence_store).await?)?;
            if identity != prior_identity {
                return Err(StoreError::ConflictingRecord);
            }
        }
        Ok(())
    }
    .await;

    if let Err(error) = write_outcome {
        let _ = write.rollback().await;
        if let (Some(store), Some(digest)) = (evidence_store, wrote_digest.as_deref()) {
            discard_unreferenced_capture_object(transaction, store, digest).await;
        }
        return Err(error);
    }

    write.commit().await?;
    Ok(StoredCapture { check_id, outcome })
}

async fn discard_unreferenced_capture_object(
    transaction: &mut Transaction<'_, Postgres>,
    store: &EvidenceStore,
    digest: &str,
) {
    let Ok(mut cleanup) = transaction.begin().await else {
        return;
    };
    let acquired = sqlx::query_scalar::<_, bool>(
        "SELECT pg_try_advisory_xact_lock(hashtextextended('evidence-object:' || $1, 0))",
    )
    .bind(digest)
    .fetch_one(&mut *cleanup)
    .await
    .unwrap_or(false);
    if !acquired {
        let _ = cleanup.rollback().await;
        return;
    }
    let referenced = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
             SELECT 1 FROM evidence_document_versions
             WHERE content_digest = $1 AND tombstoned_at IS NULL
         )
         OR EXISTS (
             SELECT 1 FROM evidence_redactions
             WHERE redacted_content_digest = $1 AND tombstoned_at IS NULL
         )
         OR EXISTS (
             SELECT 1 FROM external_finding_report_files
             WHERE content_digest = $1
         )
         OR EXISTS (
             SELECT 1 FROM training_material_files
             WHERE content_digest = $1
         )
         OR EXISTS (SELECT 1 FROM record_comment_files WHERE content_digest = $1)
         OR EXISTS (
             SELECT 1 FROM github_change_captures
             WHERE artifact_digest = $1 AND tombstoned_at IS NULL
         )
         OR EXISTS (
             SELECT 1 FROM prowler_scan_imports
             WHERE source_sha256 = $1 AND tombstoned_at IS NULL
         )",
    )
    .bind(digest)
    .fetch_one(&mut *cleanup)
    .await;
    if matches!(referenced, Ok(false)) {
        let _ = store.remove(digest).await;
    }
    let _ = cleanup.rollback().await;
}

/// Identify the recorded revision, including the original display slug for legacy captures. A
/// reviewer's login is a label for readers and is not part of the identity: a capture made before
/// logins were stored and one made after it of the same pull request are the same revision.
pub fn capture_identity(
    mut document: serde_json::Value,
) -> Result<(String, serde_json::Value), StoreError> {
    let fields = document.as_object_mut().ok_or(StoreError::Serialization)?;
    if fields
        .get("repositoryId")
        .and_then(serde_json::Value::as_u64)
        .is_some_and(|id| id > 0)
    {
        fields.remove("repository");
    }
    if let Some(reviews) = document
        .pointer_mut("/snapshot/reviews")
        .and_then(serde_json::Value::as_array_mut)
    {
        for review in reviews {
            if let Some(fields) = review.as_object_mut() {
                fields.remove("reviewerLogin");
            }
        }
    }
    document.sort_all_objects();
    let digest =
        Sha256::digest(serde_json::to_vec(&document).map_err(|_| StoreError::Serialization)?);
    Ok((format!("github-approval-{}", hex_lower(digest)), document))
}

fn canonicalize(snapshot: &mut ApprovalSnapshot) {
    if let Some(reviews) = &mut snapshot.reviews {
        reviews.sort();
        reviews.dedup();
    }
    if let Some(dismissals) = &mut snapshot.dismissals {
        dismissals.sort_by_key(|dismissal| {
            (
                dismissal.event_id,
                dismissal.review_id,
                dismissal.dismissed_at,
                dismissal.prior_state,
            )
        });
        dismissals.dedup();
    }
}

fn observations(record: &Record, recorded_at: DateTime<Utc>) -> Vec<Observation> {
    let snapshot = &record.snapshot;
    let source = |live| {
        if record.source.is_some() {
            "Bundled example snapshot"
        } else {
            live
        }
    };
    let reporter = if record.source.is_some() {
        "The bundled snapshot"
    } else {
        "GitHub"
    };
    let coverage = |complete| if complete { "complete" } else { "incomplete" };
    let mut coverage_detail = format!(
        "Submitted review coverage is {}. Dismissal history coverage is {}.",
        coverage(snapshot.reviews_complete),
        coverage(snapshot.dismissal_history_complete),
    );
    if let Some(reason) = record.review_failure {
        coverage_detail.push_str(&format!(" Review collection reported {reason}."));
    }
    if let Some(reason) = record.dismissal_failure {
        coverage_detail.push_str(&format!(" Dismissal collection reported {reason}."));
    }
    let mut facts = vec![Observation {
        id: "coverage".to_owned(),
        label: "GitHub source coverage",
        detail: coverage_detail,
        recorded_at,
        source: source("GitHub REST collection"),
        identifiers: None,
    }];

    if let Some(merged_at) = snapshot.merged_at {
        let mut detail = format!(
            "{reporter} records the merge of pull request #{}.",
            record.pull_request
        );
        if let Some(head_sha) = &snapshot.head_sha {
            detail.push_str(&format!(" Final head commit {}.", head_sha.as_str()));
        }
        facts.push(Observation {
            id: "merge".to_owned(),
            label: "Pull request merged",
            detail,
            recorded_at: merged_at,
            source: source("GitHub REST pull request"),
            identifiers: None,
        });
    }

    if let Some(reviews) = &snapshot.reviews {
        for (index, review) in reviews.iter().enumerate() {
            let (Some(review_id), Some(reviewer_id), Some(submitted_at), Some(state)) = (
                review.id,
                review.reviewer_id,
                review.submitted_at,
                review.state,
            ) else {
                continue;
            };
            let state = match state {
                ReviewState::Approved => "approved",
                ReviewState::ChangesRequested => "changes requested",
                ReviewState::Commented => "commented",
                ReviewState::Dismissed => "dismissed",
            };
            let reviewer = review.reviewer_login.as_deref().unwrap_or(UNRECORDED_LOGIN);
            let mut detail = format!("{reporter} records a review by {reviewer} as {state}.");
            if let Some(commit_sha) = &review.commit_sha {
                detail.push_str(&format!(" Reviewed commit {}.", commit_sha.as_str()));
            }
            facts.push(Observation {
                id: format!("review-{index}"),
                label: "Pull request review",
                detail,
                recorded_at: submitted_at,
                source: source("GitHub REST pull request reviews"),
                identifiers: Some([
                    Identifier {
                        label: "GitHub account",
                        value: reviewer_id.to_string(),
                    },
                    Identifier {
                        label: "Review",
                        value: review_id.to_string(),
                    },
                ]),
            });
        }
    }

    if let Some(dismissals) = &snapshot.dismissals {
        for (index, dismissal) in dismissals.iter().enumerate() {
            let (Some(event), Some(review), Some(dismissed_at), Some(prior_state)) = (
                dismissal.event_id,
                dismissal.review_id,
                dismissal.dismissed_at,
                dismissal.prior_state,
            ) else {
                continue;
            };
            let original = match prior_state {
                ReviewDecision::Approved => "approved",
                ReviewDecision::ChangesRequested => "changes requested",
                ReviewDecision::Commented => "commented",
            };
            facts.push(Observation {
                id: format!("dismissal-{index}"),
                label: "Pull request review dismissed",
                detail: format!(
                    "{reporter} event #{event} dismissed review #{review}. Its original state was {original}."
                ),
                recorded_at: dismissed_at,
                source: source("GitHub REST pull request issue events"),
                identifiers: None,
            });
        }
    }

    facts
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use sqlx::PgConnection;

    use super::*;
    use crate::{
        checks,
        github_approval::{CommitSha, Dismissal, Review},
    };

    fn id(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }

    const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn head() -> Option<CommitSha> {
        Some(CommitSha::try_from(HEAD.to_owned()).unwrap())
    }

    fn timestamp(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_764_000_000 + seconds, 0).unwrap()
    }

    fn approved() -> Review {
        Review {
            id: Some(id(3)),
            reviewer_id: Some(id(2)),
            reviewer_login: None,
            submitted_at: Some(timestamp(10)),
            state: Some(ReviewState::Approved),
            commit_sha: head(),
        }
    }

    fn capture(reordered: bool) -> Capture {
        let dismissed = Review {
            id: Some(id(4)),
            reviewer_id: Some(id(5)),
            reviewer_login: None,
            submitted_at: Some(timestamp(11)),
            state: Some(ReviewState::Dismissed),
            commit_sha: head(),
        };
        let (mut reviews, mut dismissals) = (vec![approved(), dismissed], vec![dismissal()]);
        if reordered {
            reviews.push(approved());
            reviews.reverse();
            dismissals.push(dismissal());
        }
        Capture {
            repository_id: None,
            snapshot: ApprovalSnapshot {
                author_id: Some(id(1)),
                merged_at: Some(timestamp(20)),
                head_sha: head(),
                reviews_complete: true,
                dismissal_history_complete: true,
                reviews: Some(reviews),
                dismissals: Some(dismissals),
            },
            review_failure: None,
            dismissal_failure: None,
        }
    }

    fn dismissal() -> Dismissal {
        Dismissal {
            event_id: Some(id(6)),
            review_id: Some(id(4)),
            dismissed_at: Some(timestamp(15)),
            prior_state: Some(ReviewDecision::Commented),
        }
    }

    #[test]
    fn canonicalization_preserves_conflicting_facts() {
        let mut snapshot = capture(true).snapshot;
        let reviews = snapshot.reviews.as_mut().unwrap();
        let mut contradictory = approved();
        contradictory.reviewer_id = Some(id(1));
        reviews.push(contradictory);
        canonicalize(&mut snapshot);
        assert_eq!(snapshot.reviews.as_ref().unwrap().len(), 3);
        assert_eq!(snapshot.dismissals.as_ref().unwrap().len(), 1);
        assert_eq!(
            github_approval::evaluate(&snapshot).outcome,
            Outcome::InsufficientEvidence
        );
    }

    fn review_sentences(login: Option<&str>) -> Vec<String> {
        let mut capture = capture(false);
        for review in capture.snapshot.reviews.as_mut().unwrap() {
            review.reviewer_login = login.map(str::to_owned);
        }
        let record = Record {
            format_version: 1,
            source: None,
            repository_id: None,
            repository: "example/approval".to_owned(),
            pull_request: id(7),
            evaluation: github_approval::evaluate(&capture.snapshot),
            snapshot: capture.snapshot,
            review_failure: None,
            dismissal_failure: None,
        };
        observations(&record, timestamp(30))
            .into_iter()
            .filter(|fact| fact.label == "Pull request review")
            .map(|fact| fact.detail)
            .collect()
    }

    #[test]
    fn a_new_capture_names_the_reviewer_by_login_and_never_by_an_account_or_review_number() {
        assert_eq!(
            review_sentences(Some("octocat")),
            [
                "GitHub records a review by octocat as approved. Reviewed commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.",
                "GitHub records a review by octocat as dismissed. Reviewed commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.",
            ]
        );
        for sentence in review_sentences(None) {
            assert!(sentence.contains(UNRECORDED_LOGIN), "{sentence}");
            assert!(!sentence.contains("actor #") && !sentence.contains("review #"));
        }
    }

    #[test]
    fn a_reviewers_login_is_not_part_of_the_recorded_revision() {
        let record = |login: Option<&str>| {
            let mut capture = capture(false);
            for review in capture.snapshot.reviews.as_mut().unwrap() {
                review.reviewer_login = login.map(str::to_owned);
            }
            serde_json::json!({
                "formatVersion": 1, "repositoryId": 61, "repository": "example/approval",
                "pullRequest": 7, "snapshot": serde_json::to_value(&capture.snapshot).unwrap(),
            })
        };
        let without = capture_identity(record(None)).unwrap();
        let with = capture_identity(record(Some("octocat"))).unwrap();
        assert_eq!(with, without);
        assert!(
            with.1
                .pointer("/snapshot/reviews/0/reviewerLogin")
                .is_none()
        );
        assert_ne!(
            capture_identity(record(Some("octocat"))).unwrap().0,
            capture_identity(serde_json::json!({"formatVersion": 1, "pullRequest": 8}))
                .unwrap()
                .0
        );
    }

    async fn check_count(connection: &mut PgConnection, workspace: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM checks WHERE workspace_id = $1")
            .bind(workspace)
            .fetch_one(connection)
            .await
            .unwrap()
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
    async fn postgres_capture_storage_is_idempotent_workspace_scoped_and_atomic() {
        let pool = open_compliance_core::test_support::connect_and_migrate_env(
            "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
            &open_compliance_migrations::MIGRATOR,
        )
        .await;
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO workspaces (id) VALUES ('capture-a'), ('capture-b')")
            .execute(&mut *tx)
            .await
            .unwrap();
        let operator = |workspace: &str| {
            crate::access::Member::new(
                workspace,
                "operator",
                crate::access::Role::Operator,
                &open_compliance_core::capabilities::UNCHANGED_INTERNAL_MEMBER,
            )
        };
        let operator_a = operator("capture-a");
        let operator_b = operator("capture-b");

        let repository = Repository {
            owner: "sample",
            name: "synthetic",
        };
        let number = id(77);
        let first = store_capture(
            &mut tx,
            None,
            "capture-a",
            &repository,
            number,
            capture(false),
        )
        .await
        .unwrap();
        assert_eq!(first.outcome, Outcome::Passed);
        assert_eq!(
            first
                .check_id
                .strip_prefix("github-approval-")
                .unwrap()
                .len(),
            64
        );
        let original = serde_json::to_value(
            checks::read(&mut tx, Some(&operator_a), &first.check_id)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(original[0]["status"], "passed");
        assert_eq!(original[0]["observations"].as_array().unwrap().len(), 5);
        let mut record: Json<serde_json::Value> = sqlx::query_scalar(
            "SELECT record FROM github_change_captures WHERE workspace_id = 'capture-a' AND check_id = $1"
        ).bind(&first.check_id).fetch_one(&mut *tx).await.unwrap();
        assert_eq!(
            record.0["evaluation"]["ruleVersion"],
            github_approval::RULE_VERSION
        );
        assert_eq!(record.0["snapshot"]["reviewsComplete"], true);
        assert_eq!(record.0["pullRequest"], 77);
        assert_eq!(record.0["repository"], "sample/synthetic");
        assert!(record.0.get("repositoryId").is_none());
        assert_eq!(record.0["snapshot"]["headSha"], HEAD);
        assert_eq!(record.0["snapshot"]["reviews"][0]["commitSha"], HEAD);
        for label in ["Pull request merged", "Pull request review"] {
            assert!(
                original[0]["observations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|observation| observation["label"] == label
                        && observation["detail"].as_str().unwrap().contains(HEAD))
            );
        }

        record.0.sort_all_objects();
        let stored_digest = Sha256::digest(record.0.to_string().as_bytes());
        assert_eq!(
            first.check_id,
            format!("github-approval-{}", hex_lower(stored_digest))
        );

        let case_only = Repository {
            owner: "Sample",
            name: "SYNTHETIC",
        };
        for (retry_repository, reordered) in [(&repository, true), (&case_only, false)] {
            let repeat = store_capture(
                &mut tx,
                None,
                "capture-a",
                retry_repository,
                number,
                capture(reordered),
            )
            .await
            .unwrap();
            assert_eq!(first.check_id, repeat.check_id);
        }
        let revisited = serde_json::to_value(
            checks::read(&mut tx, Some(&operator_a), &first.check_id)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(revisited, original);
        assert!(
            checks::read(&mut tx, Some(&operator_b), &first.check_id)
                .await
                .unwrap()
                .is_empty()
        );

        let separate = store_capture(
            &mut tx,
            None,
            "capture-b",
            &repository,
            number,
            capture(false),
        )
        .await
        .unwrap();
        assert_eq!(separate.check_id, first.check_id);
        assert_eq!(check_count(&mut tx, "capture-b").await, 1);

        let mut partial = capture(false);
        partial.review_failure = Some(SourceError::RateLimited);
        partial.dismissal_failure = Some(SourceError::ScopeDenied);
        let changed = store_capture(&mut tx, None, "capture-a", &repository, number, partial)
            .await
            .unwrap();
        assert_ne!(changed.check_id, first.check_id);
        assert_eq!(changed.outcome, Outcome::InsufficientEvidence);
        let partial_record: Json<serde_json::Value> = sqlx::query_scalar(
            "SELECT record FROM github_change_captures WHERE workspace_id = 'capture-a' AND check_id = $1"
        ).bind(&changed.check_id).fetch_one(&mut *tx).await.unwrap();
        assert_eq!(partial_record.0["snapshot"]["reviewsComplete"], false);
        assert_eq!(partial_record.0["reviewFailure"], "rate_limited");
        assert_eq!(partial_record.0["dismissalFailure"], "scope_denied");
        let partial_check = serde_json::to_value(
            checks::read(&mut tx, Some(&operator_a), &changed.check_id)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            partial_check[0]["observations"]
                .as_array()
                .unwrap()
                .iter()
                .any(
                    |observation| observation["label"] == "GitHub source coverage"
                        && observation["detail"]
                            .as_str()
                            .unwrap()
                            .contains(&SourceError::RateLimited.to_string())
                        && observation["detail"]
                            .as_str()
                            .unwrap()
                            .contains(&SourceError::ScopeDenied.to_string())
                )
        );

        assert_eq!(
            partial_record.0["evaluation"]["outcome"],
            "insufficient_evidence"
        );

        let demo_checks_before = check_count(&mut tx, DEMO_WORKSPACE).await;
        let forbidden = store_capture(
            &mut tx,
            None,
            DEMO_WORKSPACE,
            &repository,
            number,
            capture(false),
        )
        .await;
        assert!(matches!(forbidden, Err(StoreError::DemoWorkspace)));
        assert_eq!(
            check_count(&mut tx, DEMO_WORKSPACE).await,
            demo_checks_before
        );

        sqlx::query("DELETE FROM github_change_captures WHERE workspace_id = 'capture-b'")
            .execute(&mut *tx)
            .await
            .unwrap();
        let collision = store_capture(
            &mut tx,
            None,
            "capture-b",
            &repository,
            number,
            capture(false),
        )
        .await;
        assert!(matches!(collision, Err(StoreError::ConflictingRecord)));
        assert_eq!(check_count(&mut tx, "capture-b").await, 1);

        let mut bad_time = capture(false);
        bad_time.snapshot.merged_at = DateTime::from_timestamp(253_402_300_800, 0);
        let failing_write =
            store_capture(&mut tx, None, "capture-a", &repository, number, bad_time).await;
        assert!(matches!(failing_write, Err(StoreError::Database)));
        assert_eq!(check_count(&mut tx, "capture-a").await, 2);
        let captures: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM github_change_captures WHERE workspace_id = 'capture-a'",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(captures, 2);

        tx.rollback().await.unwrap();
        let mut connection = pool.acquire().await.unwrap();
        assert_eq!(check_count(&mut connection, "capture-a").await, 0);
        assert_eq!(check_count(&mut connection, "capture-b").await, 0);

        let create = || async {
            let mut parallel = pool.begin().await.unwrap();
            let stored = store_capture(
                &mut parallel,
                None,
                "default",
                &repository,
                id(80),
                capture(false),
            )
            .await
            .unwrap();
            parallel.commit().await.unwrap();
            stored.check_id
        };
        let (first, retry) = tokio::join!(create(), create());
        assert_eq!(first, retry);
        assert_eq!(check_count(&mut connection, "default").await, 1);
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
    async fn postgres_capture_identity_survives_repository_rename() {
        let pool = open_compliance_core::test_support::connect_and_migrate_env(
            "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
            &open_compliance_migrations::MIGRATOR,
        )
        .await;
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO workspaces (id) VALUES ('capture-identity')")
            .execute(&mut *tx)
            .await
            .unwrap();
        let repo = Repository {
            owner: "sample",
            name: "first-slug",
        };
        let renamed = Repository {
            owner: "new-owner",
            name: "renamed",
        };
        let with_id = |repository_id| {
            let mut fixture = capture(false);
            fixture.repository_id = Some(id(repository_id));
            fixture
        };
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let evidence_store = EvidenceStore::open(directory.path().to_path_buf()).unwrap();
        let first = store_capture(
            &mut tx,
            None,
            "capture-identity",
            &repo,
            id(77),
            with_id(42),
        )
        .await
        .unwrap();
        let retry = store_capture(
            &mut tx,
            Some(&evidence_store),
            "capture-identity",
            &renamed,
            id(77),
            with_id(42),
        )
        .await
        .unwrap();
        assert_eq!(first.check_id, retry.check_id);
        let replacement = store_capture(
            &mut tx,
            Some(&evidence_store),
            "capture-identity",
            &repo,
            id(77),
            with_id(43),
        )
        .await
        .unwrap();
        assert_ne!(first.check_id, replacement.check_id);
        let external_retry = store_capture(
            &mut tx,
            Some(&evidence_store),
            "capture-identity",
            &renamed,
            id(77),
            with_id(43),
        )
        .await
        .unwrap();
        assert_eq!(replacement.check_id, external_retry.check_id);
        let location: CaptureLocation = sqlx::query_as(
            "SELECT record, artifact_digest FROM github_change_captures WHERE workspace_id = 'capture-identity' AND check_id = $1"
        ).bind(&replacement.check_id).fetch_one(&mut *tx).await.unwrap();
        assert!(location.record.is_none());
        assert!(location.artifact_digest.is_some());
        let external = location.read(Some(&evidence_store)).await.unwrap();
        assert_eq!(external["repository"], "sample/first-slug");
        assert_eq!(external["repositoryId"], 43);
        assert_eq!(check_count(&mut tx, "capture-identity").await, 2);

        let archived: (String, Json<serde_json::Value>) = sqlx::query_as(
            "SELECT checks.repository, capture.record FROM checks
             JOIN github_change_captures capture ON capture.workspace_id = checks.workspace_id AND capture.check_id = checks.id
             WHERE checks.workspace_id = 'capture-identity' AND checks.id = $1",
        )
        .bind(&first.check_id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(archived.0, "sample/first-slug");
        let mut record = archived.1.0;
        assert_eq!(record["repository"], "sample/first-slug");
        assert_eq!(record["repositoryId"], 42);
        record.as_object_mut().unwrap().remove("repository");
        record.sort_all_objects();
        let digest = Sha256::digest(record.to_string().as_bytes());
        assert_eq!(
            first.check_id,
            format!("github-approval-{}", hex_lower(digest))
        );
        tx.rollback().await.unwrap();
    }
}
