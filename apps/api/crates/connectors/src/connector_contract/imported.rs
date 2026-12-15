//! Owned-string IAN-82 check results for imported scanner findings recorded inside a caller's
//! transaction without nested savepoints.

use chrono::{DateTime, Utc};
use open_compliance_core::canonical_json::hex_lower;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, types::Json};

use super::{Coverage, Observation, Outcome, Provider, Target, settle, store::StoreError};
use crate::access::DEMO_WORKSPACE;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedRuleIdentity {
    pub id: String,
    pub version: String,
    pub provider: Provider,
    pub permissions: Vec<String>,
    #[serde(skip)]
    pub check_prefix: String,
    #[serde(skip)]
    pub title: String,
    #[serde(skip)]
    pub statement: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedCollectionRun {
    pub requested_scope: Vec<String>,
    pub window_from: Option<DateTime<Utc>>,
    pub as_of: DateTime<Utc>,
    pub collector_version: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedCollection {
    pub rule: ImportedRuleIdentity,
    pub target: Target,
    pub run: ImportedCollectionRun,
    pub coverage: Coverage,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedCheckResult {
    #[serde(flatten)]
    collection: ImportedCollection,
    outcome: Outcome,
    observations: Vec<Observation>,
    #[serde(skip)]
    description: String,
}

impl ImportedCheckResult {
    /// The only constructor: the stored outcome always passes through [`settle`].
    pub fn new(
        mut collection: ImportedCollection,
        evaluated: Outcome,
        mut observations: Vec<Observation>,
        description: String,
    ) -> Self {
        collection.run.requested_scope.sort_unstable();
        collection.run.requested_scope.dedup();
        observations.sort_by(|a, b| (a.observed_at, &a.key).cmp(&(b.observed_at, &b.key)));
        observations.dedup();
        Self {
            outcome: settle(&collection.coverage, evaluated),
            collection,
            observations,
            description,
        }
    }

    pub fn collection(&self) -> &ImportedCollection {
        &self.collection
    }

    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    pub fn observations(&self) -> &[Observation] {
        &self.observations
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    /// Canonical document: the stored record and the source of the check ID.
    pub fn document(&self) -> Result<serde_json::Value, serde_json::Error> {
        let mut document = serde_json::to_value(self)?;
        document.sort_all_objects();
        Ok(document)
    }

    /// The same imported finding always maps to the same check ID.
    pub fn check_id(&self) -> Result<String, serde_json::Error> {
        let digest = Sha256::digest(serde_json::to_vec(&self.document()?)?);
        Ok(format!(
            "{}-{}",
            self.collection.rule.check_prefix,
            hex_lower(digest)
        ))
    }
}

/// Records one imported check result directly on the caller's transaction connection, without
/// opening a nested savepoint. A repeated delivery with an identical canonical document returns
/// the existing check ID; a conflicting document returns [`StoreError::ConflictingRecord`].
pub async fn record_in_tx(
    connection: &mut PgConnection,
    workspace: &str,
    result: &ImportedCheckResult,
) -> Result<String, StoreError> {
    if workspace == DEMO_WORKSPACE {
        return Err(StoreError::DemoWorkspace);
    }
    let check_id = result.check_id()?;
    let document = result.document()?;
    let collection = result.collection();
    let created = sqlx::query_scalar::<_, String>(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, $3, $4, $5, $6, $7::text::check_status, $8)
         ON CONFLICT (workspace_id, id) DO NOTHING
         RETURNING id",
    )
    .bind(workspace)
    .bind(&check_id)
    .bind(&collection.rule.title)
    .bind(result.description())
    .bind(&collection.target.name)
    .bind(collection.run.finished_at)
    .bind(result.outcome().as_str())
    .bind(&collection.rule.statement)
    .fetch_optional(&mut *connection)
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
        .execute(&mut *connection)
        .await?;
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
        .bind(&check_id)
        .bind(collection.rule.provider.as_str())
        .bind(&collection.rule.id)
        .bind(&collection.rule.version)
        .bind(&collection.target.id)
        .bind(&collection.target.name)
        .bind(collection.coverage.state().as_str())
        .bind(reasons)
        .bind(Json(&document))
        .execute(&mut *connection)
        .await?;
        // A failed run of a rule and target an approved exception covers is recorded as covered now.
        super::exception_coverage::record_run(connection, workspace, &check_id).await?;
        if matches!(
            result.outcome(),
            Outcome::Failed | Outcome::InsufficientEvidence
        ) {
            let txid: i64 = sqlx::query_scalar("SELECT txid_current()")
                .fetch_one(&mut *connection)
                .await?;
            let batch_key = format!(
                "check_failed:{}:import:tx:{txid}",
                collection.rule.provider.as_str()
            );
            super::store::emit_check_failed_if_eligible(
                connection,
                workspace,
                &check_id,
                &collection.rule.title,
                result.outcome(),
                &batch_key,
                super::store::CheckAlertSubject::Connector {
                    provider: collection.rule.provider,
                    rule_id: &collection.rule.id,
                    target_id: &collection.target.id,
                    target_name: &collection.target.name,
                    pull_request: None,
                },
            )
            .await?;
        }
    } else {
        let stored = sqlx::query_scalar::<_, Json<serde_json::Value>>(
            "SELECT record FROM connector_check_records WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(workspace)
        .bind(&check_id)
        .fetch_optional(&mut *connection)
        .await?;
        if stored.map(|record| record.0) != Some(document) {
            return Err(StoreError::ConflictingRecord);
        }
    }
    Ok(check_id)
}

#[cfg(test)]
mod tests {
    use chrono::DateTime;

    use super::*;
    use crate::connector_contract::{
        CheckResult, Collection, CollectionRun, CoverageReason, RuleIdentity,
    };

    #[test]
    fn document_and_check_id_match_static_check_result() {
        let observed = DateTime::from_timestamp(1_767_225_600, 0).unwrap();
        let target = Target {
            id: "prowler:111122223333:eu-west-1:s3_bucket_object_lock:arn:aws:s3:::example-bucket"
                .to_owned(),
            name: "111122223333 · eu-west-1 · s3 · example-bucket".to_owned(),
        };
        let observations = vec![
            Observation {
                key: "scanner-suppression".to_owned(),
                label: "Scanner suppression (muted)".to_owned(),
                detail: "Muted in Prowler scan".to_owned(),
                source: "Prowler 5.53.0 mutelist".to_owned(),
                observed_at: observed,
            },
            Observation {
                key: "finding".to_owned(),
                label: "Prowler finding".to_owned(),
                detail: "Finding #0 reported FAIL".to_owned(),
                source: "Prowler 5.53.0 JSON-OCSF".to_owned(),
                observed_at: observed,
            },
        ];

        let static_result = CheckResult::new(
            Collection {
                rule: RuleIdentity {
                    id: "aws-s3-object-lock-compliance",
                    version: "aws-s3-object-lock-compliance@1",
                    provider: Provider::Aws,
                    permissions: &["prowler:json-ocsf"],
                    check_prefix: "prowler",
                    record_addressed: true,
                    title: "S3 bucket object lock enabled",
                    statement: "Prowler check s3_bucket_object_lock",
                },
                target: target.clone(),
                run: CollectionRun {
                    requested_scope: vec![
                        "region:eu-west-1".to_owned(),
                        "account:111122223333".to_owned(),
                        "region:eu-west-1".to_owned(),
                    ],
                    window_from: None,
                    as_of: observed,
                    collector_version: "prowler/5.53.0",
                    started_at: observed,
                    finished_at: observed,
                },
                coverage: Coverage::complete(),
            },
            Outcome::Failed,
            observations.clone(),
            "Prowler imported finding".to_owned(),
        );

        let imported_result = ImportedCheckResult::new(
            ImportedCollection {
                rule: ImportedRuleIdentity {
                    id: "aws-s3-object-lock-compliance".to_owned(),
                    version: "aws-s3-object-lock-compliance@1".to_owned(),
                    provider: Provider::Aws,
                    permissions: vec!["prowler:json-ocsf".to_owned()],
                    check_prefix: "prowler".to_owned(),
                    title: "S3 bucket object lock enabled".to_owned(),
                    statement: "Prowler check s3_bucket_object_lock".to_owned(),
                },
                target,
                run: ImportedCollectionRun {
                    requested_scope: vec![
                        "account:111122223333".to_owned(),
                        "region:eu-west-1".to_owned(),
                    ],
                    window_from: None,
                    as_of: observed,
                    collector_version: "prowler/5.53.0".to_owned(),
                    started_at: observed,
                    finished_at: observed,
                },
                coverage: Coverage::complete(),
            },
            Outcome::Failed,
            observations.into_iter().rev().collect(),
            "Prowler imported finding".to_owned(),
        );

        assert_eq!(
            imported_result.document().unwrap(),
            static_result.document().unwrap()
        );
        assert_eq!(
            imported_result.check_id().unwrap(),
            static_result.check_id().unwrap()
        );
        let check_id = imported_result.check_id().unwrap();
        assert!(check_id.starts_with("prowler-"));
        assert_eq!(imported_result.outcome(), Outcome::Failed);
        let recorded = imported_result.observations();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].key, "finding");
        assert_eq!(recorded[1].key, "scanner-suppression");
    }

    #[test]
    fn constructor_settles_outcome_with_coverage_and_deduplicates_scope_and_observations() {
        let observed = DateTime::from_timestamp(1_767_225_600, 0).unwrap();
        let make_collection = |coverage| ImportedCollection {
            rule: ImportedRuleIdentity {
                id: "prowler.custom_check".to_owned(),
                version: "prowler.custom_check@1".to_owned(),
                provider: Provider::Aws,
                permissions: Vec::new(),
                check_prefix: "prowler".to_owned(),
                title: "Custom check".to_owned(),
                statement: "Custom statement".to_owned(),
            },
            target: Target {
                id: "prowler:111122223333:us-east-1:custom_check:res-1".to_owned(),
                name: "111122223333 · us-east-1 · ec2 · res-1".to_owned(),
            },
            run: ImportedCollectionRun {
                requested_scope: vec![
                    "service:ec2".to_owned(),
                    "account:111122223333".to_owned(),
                    "service:ec2".to_owned(),
                ],
                window_from: None,
                as_of: observed,
                collector_version: "prowler/5.54.0".to_owned(),
                started_at: observed,
                finished_at: observed,
            },
            coverage,
        };
        let obs = Observation {
            key: "finding".to_owned(),
            label: "Prowler finding".to_owned(),
            detail: "Detail".to_owned(),
            source: "Prowler 5.54.0".to_owned(),
            observed_at: observed,
        };

        let partial = Coverage::interrupted(true, CoverageReason::PaginationGap);
        let partial_pass = ImportedCheckResult::new(
            make_collection(partial.clone()),
            Outcome::Passed,
            vec![obs.clone(), obs.clone()],
            "Description".to_owned(),
        );
        assert_eq!(partial_pass.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            partial_pass.collection().run.requested_scope,
            vec!["account:111122223333", "service:ec2"]
        );
        assert_eq!(partial_pass.observations().len(), 1);
        assert_eq!(partial_pass.description(), "Description");

        let partial_fail = ImportedCheckResult::new(
            make_collection(partial),
            Outcome::Failed,
            vec![obs],
            "Description".to_owned(),
        );
        assert_eq!(partial_fail.outcome(), Outcome::Failed);
    }
}
