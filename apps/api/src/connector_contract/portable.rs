//! Portable export and offline replay of any check recorded through the contract.

use std::io::{self, Read};

use chrono::{DateTime, Utc};
use open_compliance_api::google_workspace::portable::{MAX_BYTES, digest};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use super::{Coverage, CoverageReason, CoverageState, Outcome, Provider, github, google, settle};

pub(crate) const FORMAT: &str = "open-compliance.connector-check.v1";

/// Rules whose recorded checks can be replayed offline.
fn rules() -> impl Iterator<Item = super::RuleIdentity> {
    [github::RULE, google::RULE, google::ADMIN_RULE]
        .into_iter()
        .chain(crate::email_domain::CATALOG.iter().map(|entry| entry.rule))
        .chain(crate::azure::rules::RULES)
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConnectorCheckExportV1)]
pub(crate) struct Bundle {
    pub(crate) format: String,
    pub(crate) workspace_id: String,
    pub(crate) check_id: String,
    /// The recorded rule, target, collection run, coverage, outcome and observations.
    #[schema(value_type = Object)]
    pub(crate) record: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Record {
    rule: RecordedRule,
    target: RecordedTarget,
    run: RecordedRun,
    coverage: RecordedCoverage,
    outcome: Outcome,
    observations: Vec<RecordedObservation>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedRule {
    id: String,
    version: String,
    provider: Provider,
    permissions: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedTarget {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedRun {
    requested_scope: Vec<String>,
    window_from: Option<DateTime<Utc>>,
    as_of: DateTime<Utc>,
    collector_version: String,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedCoverage {
    state: CoverageState,
    reasons: Vec<CoverageReason>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedObservation {
    key: String,
    label: String,
    detail: String,
    source: String,
    observed_at: DateTime<Utc>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Verification {
    pub(crate) check_id: String,
    pub(crate) rule_version: &'static str,
    pub(crate) coverage: CoverageState,
    pub(crate) outcome: Outcome,
}

/// A record-addressed check ID is the rule prefix and the record's digest; a
/// capture-addressed one is the rule prefix and the provider capture's digest.
fn addresses(check_id: &str, rule: super::RuleIdentity, record_digest: &str) -> bool {
    let Some(digest) = check_id
        .strip_prefix(rule.check_prefix)
        .and_then(|rest| rest.strip_prefix('-'))
    else {
        return false;
    };
    if rule.record_addressed {
        digest == record_digest
    } else {
        digest.len() == record_digest.len()
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid connector check record")
}

impl Bundle {
    /// Confirms the check ID addresses this exact record, the rule is known, and
    /// the outcome obeys the coverage rule.
    pub(crate) fn replay(&self) -> io::Result<Verification> {
        let record: Record = serde_json::from_value(self.record.clone()).map_err(|_| invalid())?;
        let rule = rules()
            .find(|rule| {
                rule.id == record.rule.id
                    && rule.version == record.rule.version
                    && rule.provider == record.rule.provider
                    && rule.permissions.iter().copied().eq(record
                        .rule
                        .permissions
                        .iter()
                        .map(String::as_str))
            })
            .ok_or_else(invalid)?;
        let mut document = self.record.clone();
        document.sort_all_objects();
        let address = Sha256::digest(serde_json::to_vec(&document).map_err(|_| invalid())?);
        let coverage = Coverage {
            state: record.coverage.state,
            reasons: record.coverage.reasons,
        };
        let observed_in_run = record.observations.iter().all(|fact| {
            !fact.key.is_empty()
                && !fact.label.is_empty()
                && !fact.detail.is_empty()
                && !fact.source.is_empty()
                && fact.observed_at <= record.run.finished_at
        });
        if self.format != FORMAT
            || !crate::valid_id(&self.workspace_id)
            || !addresses(&self.check_id, rule, &format!("{address:x}"))
            || record.target.id.is_empty()
            || record.target.name.is_empty()
            || record.run.requested_scope.is_empty()
            || record.run.collector_version.is_empty()
            || record.run.started_at > record.run.finished_at
            || record
                .run
                .window_from
                .is_some_and(|from| from > record.run.as_of)
            || !observed_in_run
            || (coverage.state == CoverageState::Complete) != coverage.reasons.is_empty()
            || settle(&coverage, record.outcome) != record.outcome
        {
            return Err(invalid());
        }
        Ok(Verification {
            check_id: self.check_id.clone(),
            rule_version: rule.version,
            coverage: coverage.state,
            outcome: record.outcome,
        })
    }
}

/// Verifies a downloaded export against the digest the server returned with it.
pub(crate) fn verify(reader: impl Read, expected: &str) -> io::Result<Verification> {
    let mut bytes = Vec::new();
    reader.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES || digest(&bytes) != expected {
        return Err(invalid());
    }
    serde_json::from_slice::<Bundle>(&bytes)
        .map_err(|_| invalid())?
        .replay()
}
