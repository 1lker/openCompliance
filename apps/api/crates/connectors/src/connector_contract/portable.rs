//! Portable export and offline replay of any check recorded through the contract.

use open_compliance_core::canonical_json::hex_lower;
use std::{
    cell::Cell,
    io::{self, Read},
};

use chrono::{DateTime, Utc};
pub use open_compliance_google_workspace::portable::MAX_BYTES;
use open_compliance_google_workspace::portable::digest;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use super::{CheckResult, Coverage, CoverageReason, CoverageState, Outcome, Provider, settle};
use crate::test_settings::{Setting, Settings};

pub const FORMAT: &str = "open-compliance.connector-check.v1";

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConnectorCheckExportV1)]
pub struct Bundle {
    pub format: String,
    pub workspace_id: String,
    pub check_id: String,
    /// The recorded rule, target, collection run, coverage, outcome and observations.
    #[schema(value_type = Object)]
    pub record: serde_json::Value,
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
    #[serde(default)]
    settings: Vec<Setting>,
    #[serde(default, deserialize_with = "deserialize_present_string_vec")]
    blocking_settings: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_present_string_vec")]
    overlapping_settings: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_present_string_vec")]
    entered_settings: Option<Vec<String>>,
    #[serde(default)]
    judged: Option<serde_json::Value>,
    /// Read so a record that names them replays; replay judges the outcome, not the list.
    #[serde(default, rename = "failingResources")]
    _failing_resources: Vec<super::FailingResource>,
    finding: Option<super::CheckFinding>,
}

fn deserialize_present_string_vec<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<String>::deserialize(deserializer).map(Some)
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
pub struct Verification {
    pub check_id: String,
    pub(crate) rule_version: &'static str,
    pub(crate) coverage: CoverageState,
    pub outcome: Outcome,
    /// The operator settings the record says the rule judged with, which replay used.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub settings: Vec<Setting>,
}

/// What a rule's replay judges: the recorded settings and the recorded inputs, as of the run's
/// end. Never the live settings.
pub struct Judged<'a> {
    pub settings: Settings,
    pub judged: &'a serde_json::Value,
    pub finished_at: DateTime<Utc>,
}

thread_local! {
    static REPLAY_COVERAGE_STATE: Cell<Option<CoverageState>> = const { Cell::new(None) };
}

struct ReplayCoverageGuard(Option<CoverageState>);

impl ReplayCoverageGuard {
    fn enter(state: CoverageState) -> Self {
        Self(REPLAY_COVERAGE_STATE.with(|slot| slot.replace(Some(state))))
    }
}

impl Drop for ReplayCoverageGuard {
    fn drop(&mut self) {
        REPLAY_COVERAGE_STATE.with(|slot| slot.set(self.0));
    }
}

/// The coverage state of the record currently being replayed inside [`Bundle::replay_judged`],
/// or `None` outside replay.
pub fn replay_coverage_state() -> Option<CoverageState> {
    REPLAY_COVERAGE_STATE.with(Cell::get)
}

impl Judged<'_> {
    /// The coverage state of the record currently being replayed inside [`Bundle::replay_judged`],
    /// or `None` when [`Judged`] was constructed directly outside replay.
    pub fn coverage_state(&self) -> Option<CoverageState> {
        replay_coverage_state()
    }
}

/// A rule version whose record carries what it judged, and the function that judges it again.
/// `None` when the recorded inputs cannot be read. A judge reads one version's record shape
/// only: a record of another version of the same rule never reaches it.
#[derive(Clone, Copy)]
pub struct Judge {
    pub rule_id: &'static str,
    pub rule_version: &'static str,
    pub judge: fn(&Judged<'_>) -> Option<Outcome>,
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
    /// This check as it was recorded when its rule still asked for `permissions`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn recorded_with_permissions(mut self, permissions: &[&str]) -> Self {
        let digest = |record: &serde_json::Value| {
            let mut sorted = record.clone();
            sorted.sort_all_objects();
            hex_lower(Sha256::digest(serde_json::to_vec(&sorted).unwrap()))
        };
        let before = digest(&self.record);
        self.record["rule"]["permissions"] = serde_json::json!(permissions);
        self.check_id = self.check_id.replace(&before, &digest(&self.record));
        self
    }

    /// Confirms the check ID addresses this exact record, the rule is one of `rules`, and
    /// the outcome obeys the coverage rule.
    pub fn replay(
        &self,
        rules: impl IntoIterator<Item = super::RuleIdentity>,
    ) -> io::Result<Verification> {
        self.replay_judged(rules, &[])
    }

    /// [`Self::replay`], and for a rule of `judges` also judges the recorded inputs again with
    /// the recorded settings: the outcome must be the recorded one. A record that carries
    /// inputs or settings no judge reads does not replay.
    pub fn replay_judged(
        &self,
        rules: impl IntoIterator<Item = super::RuleIdentity>,
        judges: &[Judge],
    ) -> io::Result<Verification> {
        let record: Record = serde_json::from_value(self.record.clone()).map_err(|_| invalid())?;
        let rule = rules
            .into_iter()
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
            || !addresses(&self.check_id, rule, &hex_lower(address))
            || record.target.id.is_empty()
            || record.target.name.is_empty()
            || record.run.requested_scope.is_empty()
            || record.run.collector_version.is_empty()
            || record.run.started_at > record.run.finished_at
            || record
                .run
                .window_from
                .is_some_and(|from| from > record.run.as_of)
            || record
                .finding
                .as_ref()
                .is_some_and(|finding| !finding.valid_for(record.outcome))
            || !observed_in_run
            || !unique_observation_keys(&record.observations)
            || (coverage.state == CoverageState::Complete) != coverage.reasons.is_empty()
            || settle(&coverage, record.outcome) != record.outcome
            || !settings_recorded(&record.settings)
            || (coverage.reasons.contains(&CoverageReason::SettingNotSet)
                && record.outcome != Outcome::InsufficientEvidence)
            || (coverage
                .reasons
                .contains(&CoverageReason::OverlappingSettings)
                && record.outcome != Outcome::InsufficientEvidence)
            || !setting_keys_valid(
                record.blocking_settings.as_deref(),
                &record.settings,
                &coverage,
                record.outcome,
                CoverageReason::SettingNotSet,
            )
            || !setting_keys_valid(
                record.overlapping_settings.as_deref(),
                &record.settings,
                &coverage,
                record.outcome,
                CoverageReason::OverlappingSettings,
            )
            || record.entered_settings.as_ref().is_some_and(|keys| {
                record.outcome != Outcome::Passed
                    || keys.is_empty()
                    || record.settings.is_empty()
                    || !setting_keys_recorded(keys, &record.settings)
            })
        {
            return Err(invalid());
        }
        let judge = judges
            .iter()
            .find(|judge| judge.rule_id == rule.id && judge.rule_version == rule.version);
        match (judge, &record.judged) {
            (None, None) if record.settings.is_empty() => {}
            (Some(judge), Some(judged)) => {
                let _coverage = ReplayCoverageGuard::enter(coverage.state);
                let evaluated = (judge.judge)(&Judged {
                    settings: Settings::new(record.settings.clone()),
                    judged,
                    finished_at: record.run.finished_at,
                })
                .ok_or_else(invalid)?;
                if settle(&coverage, evaluated) != record.outcome {
                    return Err(invalid());
                }
            }
            // A judged rule's record without its inputs cannot be judged again, and inputs or
            // settings nothing reads prove nothing.
            _ => return Err(invalid()),
        }
        Ok(Verification {
            check_id: self.check_id.clone(),
            rule_version: rule.version,
            coverage: coverage.state,
            outcome: record.outcome,
            settings: record.settings,
        })
    }
}

/// Each recorded observation names a distinct key, matching `store::record`'s primary key.
fn unique_observation_keys(observations: &[RecordedObservation]) -> bool {
    let keys: std::collections::BTreeSet<&str> =
        observations.iter().map(|fact| fact.key.as_str()).collect();
    keys.len() == observations.len()
}

/// Each recorded setting names its parameter once, with a label.
fn settings_recorded(settings: &[Setting]) -> bool {
    let keys: std::collections::BTreeSet<&str> = settings
        .iter()
        .map(|setting| setting.key.as_str())
        .collect();
    keys.len() == settings.len()
        && settings
            .iter()
            .all(|setting| !setting.key.is_empty() && !setting.label.is_empty())
}

/// When `blockingSettings` or `overlappingSettings` is present on the record, it must be
/// non-empty, paired with `Outcome::InsufficientEvidence` and its corresponding `required_reason`,
/// and name unique, non-empty entries that — when the record carries `settings` — exist in
/// `settings`.
fn setting_keys_valid(
    keys: Option<&[String]>,
    settings: &[Setting],
    coverage: &Coverage,
    outcome: Outcome,
    required_reason: CoverageReason,
) -> bool {
    let Some(keys) = keys else {
        return true;
    };
    !keys.is_empty()
        && outcome == Outcome::InsufficientEvidence
        && coverage.reasons.contains(&required_reason)
        && setting_keys_recorded(keys, settings)
}

/// Each recorded setting key is non-empty, unique, and — when the record carries `settings` —
/// names a key present in `settings`.
fn setting_keys_recorded(keys: &[String], settings: &[Setting]) -> bool {
    let unique: std::collections::BTreeSet<&str> = keys.iter().map(String::as_str).collect();
    unique.len() == keys.len()
        && keys.iter().all(|key| {
            !key.is_empty()
                && (settings.is_empty() || settings.iter().any(|setting| setting.key == *key))
        })
}

/// The export of `result` for `workspace_id`, as `POST /api/checks/{id}/connector-record` builds
/// it once the result is recorded.
pub fn export(workspace_id: &str, result: &CheckResult) -> Result<Bundle, serde_json::Error> {
    Ok(Bundle {
        format: FORMAT.into(),
        workspace_id: workspace_id.to_owned(),
        check_id: result.check_id()?,
        record: result.document()?,
    })
}

/// Whether the export of `result` for `workspace_id` stays within the size [`verify`] reads.
pub fn fits(workspace_id: &str, result: &CheckResult) -> bool {
    export(workspace_id, result)
        .and_then(|bundle| serde_json::to_vec(&bundle))
        .is_ok_and(|bytes| bytes.len() <= MAX_BYTES)
}

/// `result` without its failing resources when its export would not fit within [`MAX_BYTES`]
/// otherwise. The readable names go first, then the list. Dropping the list fails closed: an exception that names resources then covers nothing.
pub fn without_unfit_resources(workspace_id: &str, result: CheckResult) -> CheckResult {
    if result.failing_resources().is_empty() || fits(workspace_id, &result) {
        return result;
    }
    let by_id = result.with_failing_resources_by_id();
    if fits(workspace_id, &by_id) {
        by_id
    } else {
        by_id.with_failing_resources(None)
    }
}

/// Builds a [`CheckResult`] whose portable export fits within [`MAX_BYTES`], binary-searching the
/// largest prefix `0..=count` of variable observations that `keeping` may retain.
pub fn fit_check(
    workspace_id: &str,
    count: usize,
    keeping: impl Fn(usize) -> CheckResult,
) -> CheckResult {
    let whole = keeping(count);
    if count == 0 || fits(workspace_id, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, count);
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if fits(workspace_id, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    keeping(fitting)
}

/// Verifies a downloaded export against the digest the server returned with it; `rules` are
/// the rules whose records can be replayed.
pub fn verify(
    reader: impl Read,
    expected: &str,
    rules: impl IntoIterator<Item = super::RuleIdentity>,
) -> io::Result<Verification> {
    verify_judged(reader, expected, rules, &[])
}

/// [`verify`], judging the recorded inputs of the rules of `judges` again.
pub fn verify_judged(
    reader: impl Read,
    expected: &str,
    rules: impl IntoIterator<Item = super::RuleIdentity>,
    judges: &[Judge],
) -> io::Result<Verification> {
    let mut bytes = Vec::new();
    reader.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES || digest(&bytes) != expected {
        return Err(invalid());
    }
    serde_json::from_slice::<Bundle>(&bytes)
        .map_err(|_| invalid())?
        .replay_judged(rules, judges)
}
