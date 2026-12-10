//! Portable export and offline replay of any check recorded through the contract.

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
    #[serde(default)]
    judged: Option<serde_json::Value>,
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

pub use super::rebuilt_coverage;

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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::{
        connector_contract::{Collection, CollectionRun, Observation, RuleIdentity, Target},
        test_settings::{Kind, Parameter, Value, any_name},
    };

    const JUDGED_RULE: RuleIdentity = RuleIdentity {
        id: "example.judged-blocking",
        version: "example.judged-blocking@1",
        provider: Provider::Github,
        permissions: &["example:read"],
        check_prefix: "example-judged-blocking",
        record_addressed: true,
        title: "Judged rule",
        statement: "Example judged rule.",
    };

    const UNJUDGED_RULE: RuleIdentity = RuleIdentity {
        id: "example.unjudged-blocking",
        version: "example.unjudged-blocking@1",
        provider: Provider::EmailDomain,
        permissions: &["dns:read"],
        check_prefix: "example-unjudged-blocking",
        record_addressed: true,
        title: "Unjudged rule",
        statement: "Example non-judged rule.",
    };

    const DAYS: Parameter = Parameter {
        key: "days",
        label: "Remediation time",
        description: "Days allowed.",
        kind: Kind::Days,
        default: None,
        valid_name: any_name,
        name_hint: "",
        ignore_case: false,
    };

    fn judge(judged: &Judged<'_>) -> Option<Outcome> {
        let open = judged.judged.get("open")?.as_u64()?;
        Some(match judged.settings.days(DAYS.key) {
            None if open > 0 => Outcome::InsufficientEvidence,
            None => Outcome::Passed,
            Some(days) if open > u64::from(days) => Outcome::Failed,
            Some(_) => Outcome::Passed,
        })
    }

    const JUDGE: Judge = Judge {
        rule_id: JUDGED_RULE.id,
        rule_version: JUDGED_RULE.version,
        judge,
    };

    fn test_collection(rule: RuleIdentity, coverage: Coverage) -> Collection {
        let at = DateTime::parse_from_rfc3339("2026-12-06T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        Collection {
            rule,
            target: Target {
                id: "target-1".to_owned(),
                name: "Example target".to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec!["target-1".to_owned()],
                window_from: None,
                as_of: at,
                collector_version: "example@1",
                started_at: at,
                finished_at: at,
            },
            coverage,
        }
    }

    fn readdressed(result: &CheckResult, edit: impl FnOnce(&mut serde_json::Value)) -> Bundle {
        let mut document = result.document().unwrap();
        edit(&mut document);
        document.sort_all_objects();
        let address = Sha256::digest(serde_json::to_vec(&document).unwrap());
        Bundle {
            format: FORMAT.to_owned(),
            workspace_id: "northwind".to_owned(),
            check_id: format!("{}-{address:x}", result.collection().rule.check_prefix),
            record: document,
        }
    }

    #[test]
    fn replay_judged_validates_blocking_settings_invariants_and_compat() {
        // 1. Valid blockingSettings key present in recorded settings replays cleanly.
        let valid = CheckResult::new(
            test_collection(
                JUDGED_RULE,
                Coverage::complete().and(true, CoverageReason::SettingNotSet),
            ),
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Waiting for days".to_owned(),
        )
        .with_blocking_settings([DAYS.key])
        .with_settings(Settings::defaults(&[DAYS]))
        .with_judged(json!({"open": 1}));
        let verified = export("northwind", &valid)
            .unwrap()
            .replay_judged([JUDGED_RULE], &[JUDGE])
            .unwrap();
        assert_eq!(verified.outcome, Outcome::InsufficientEvidence);
        assert_eq!(verified.coverage, CoverageState::Partial);

        // 2. Unknown, duplicate, empty-string, empty-array, or null blockingSettings are rejected.
        for bad in [
            json!(["unknown_key"]),
            json!([DAYS.key, DAYS.key]),
            json!([""]),
            json!([]),
            json!(null),
        ] {
            let forged = readdressed(&valid, |doc| {
                doc["blockingSettings"] = bad;
            });
            assert!(forged.replay_judged([JUDGED_RULE], &[JUDGE]).is_err());
        }

        // 3. blockingSettings without SettingNotSet reason is rejected.
        let wrong_reason = readdressed(&valid, |doc| {
            doc["coverage"]["reasons"] = json!(["unconfirmed_roster"]);
        });
        assert!(wrong_reason.replay_judged([JUDGED_RULE], &[JUDGE]).is_err());

        // 4. Outcome::Failed and Outcome::Passed reject SettingNotSet (with or without
        //    blockingSettings), non-empty blockingSettings, empty blockingSettings, and null
        //    blockingSettings; omitting blockingSettings on clean exports keeps replaying.
        let zero_days = Settings::defaults(&[DAYS]).with(DAYS.key, Value::Days { days: 0 });
        let failed = CheckResult::new(
            test_collection(JUDGED_RULE, Coverage::complete()),
            Outcome::Failed,
            Vec::new(),
            "Failed".to_owned(),
        )
        .with_settings(zero_days.clone())
        .with_judged(json!({"open": 1}));
        assert_eq!(
            export("northwind", &failed)
                .unwrap()
                .replay_judged([JUDGED_RULE], &[JUDGE])
                .unwrap()
                .outcome,
            Outcome::Failed
        );

        let passed = CheckResult::new(
            test_collection(JUDGED_RULE, Coverage::complete()),
            Outcome::Passed,
            Vec::new(),
            "Passed".to_owned(),
        )
        .with_settings(zero_days)
        .with_judged(json!({"open": 0}));
        assert_eq!(
            export("northwind", &passed)
                .unwrap()
                .replay_judged([JUDGED_RULE], &[JUDGE])
                .unwrap()
                .outcome,
            Outcome::Passed
        );

        let failed_with_blocking = readdressed(&failed, |doc| {
            doc["coverage"] = json!({"state": "partial", "reasons": ["setting_not_set"]});
            doc["blockingSettings"] = json!([DAYS.key]);
        });
        assert!(
            failed_with_blocking
                .replay_judged([JUDGED_RULE], &[JUDGE])
                .is_err()
        );

        // Failed with SettingNotSet and blockingSettings omitted is rejected.
        let failed_with_setting_not_set_only = readdressed(&failed, |doc| {
            doc["coverage"] = json!({"state": "partial", "reasons": ["setting_not_set"]});
            doc.as_object_mut().unwrap().remove("blockingSettings");
        });
        assert!(
            failed_with_setting_not_set_only
                .replay_judged([JUDGED_RULE], &[JUDGE])
                .is_err()
        );

        // Passed with non-empty blockingSettings (complete or partial+setting_not_set) is rejected.
        let passed_with_blocking = readdressed(&passed, |doc| {
            doc["blockingSettings"] = json!([DAYS.key]);
        });
        assert!(
            passed_with_blocking
                .replay_judged([JUDGED_RULE], &[JUDGE])
                .is_err()
        );
        let passed_with_setting_not_set_and_blocking = readdressed(&passed, |doc| {
            doc["coverage"] = json!({"state": "partial", "reasons": ["setting_not_set"]});
            doc["blockingSettings"] = json!([DAYS.key]);
        });
        assert!(
            passed_with_setting_not_set_and_blocking
                .replay_judged([JUDGED_RULE], &[JUDGE])
                .is_err()
        );

        // Explicit empty or null blockingSettings is rejected on passed, failed, and
        // unconfirmed_roster outcomes.
        for bad in [json!([]), json!(null)] {
            for base in [&passed, &failed] {
                let forged = readdressed(base, |doc| {
                    doc["blockingSettings"] = bad.clone();
                });
                assert!(forged.replay_judged([JUDGED_RULE], &[JUDGE]).is_err());
            }
            let unconfirmed_bad = readdressed(&valid, |doc| {
                doc["coverage"]["reasons"] = json!(["unconfirmed_roster"]);
                doc["blockingSettings"] = bad;
            });
            assert!(
                unconfirmed_bad
                    .replay_judged([JUDGED_RULE], &[JUDGE])
                    .is_err()
            );
        }

        // 5. Pre-PR record omitting blockingSettings replays cleanly.
        let pre_pr_unconfirmed = readdressed(&valid, |doc| {
            doc.as_object_mut().unwrap().remove("blockingSettings");
            doc["coverage"]["reasons"] = json!(["unconfirmed_roster"]);
        });
        assert_eq!(
            pre_pr_unconfirmed
                .replay_judged([JUDGED_RULE], &[JUDGE])
                .unwrap()
                .outcome,
            Outcome::InsufficientEvidence
        );
        let pre_pr_setting_not_set = readdressed(&valid, |doc| {
            doc.as_object_mut().unwrap().remove("blockingSettings");
        });
        assert_eq!(
            pre_pr_setting_not_set
                .replay_judged([JUDGED_RULE], &[JUDGE])
                .unwrap()
                .outcome,
            Outcome::InsufficientEvidence
        );

        // 6. Non-judged rule with empty settings and display label in blockingSettings replays,
        //    and enforces the same invariants through Bundle::replay().
        let unjudged = CheckResult::new(
            test_collection(
                UNJUDGED_RULE,
                Coverage::complete().and(true, CoverageReason::SettingNotSet),
            ),
            Outcome::InsufficientEvidence,
            Vec::new(),
            "DKIM selectors missing".to_owned(),
        )
        .with_blocking_settings(["DKIM selectors"]);
        assert_eq!(
            export("northwind", &unjudged)
                .unwrap()
                .replay([UNJUDGED_RULE])
                .unwrap()
                .outcome,
            Outcome::InsufficientEvidence
        );
        let unjudged_failed = readdressed(&unjudged, |doc| {
            doc["outcome"] = json!("failed");
        });
        assert!(unjudged_failed.replay([UNJUDGED_RULE]).is_err());
        let unjudged_failed_without_blocking = readdressed(&unjudged, |doc| {
            doc["outcome"] = json!("failed");
            doc.as_object_mut().unwrap().remove("blockingSettings");
        });
        assert!(
            unjudged_failed_without_blocking
                .replay([UNJUDGED_RULE])
                .is_err()
        );
        let unjudged_passed_with_blocking = readdressed(&unjudged, |doc| {
            doc["outcome"] = json!("passed");
            doc["coverage"] = json!({"state": "complete", "reasons": []});
        });
        assert!(
            unjudged_passed_with_blocking
                .replay([UNJUDGED_RULE])
                .is_err()
        );
        for bad in [json!([]), json!(null)] {
            let unjudged_bad = readdressed(&unjudged, |doc| {
                doc["blockingSettings"] = bad;
            });
            assert!(unjudged_bad.replay([UNJUDGED_RULE]).is_err());
        }
    }

    #[test]
    fn rebuilt_coverage_preserves_state_and_reasons() {
        let complete = rebuilt_coverage(CoverageState::Complete, &[]);
        assert_eq!(complete.state(), CoverageState::Complete);
        assert!(complete.reasons().is_empty());

        let partial = rebuilt_coverage(
            CoverageState::Partial,
            &[CoverageReason::RateLimit, CoverageReason::PaginationGap],
        );
        assert_eq!(partial.state(), CoverageState::Partial);
        assert_eq!(
            partial.reasons(),
            &[CoverageReason::PaginationGap, CoverageReason::RateLimit]
        );

        let unknown =
            rebuilt_coverage(CoverageState::Unknown, &[CoverageReason::SourceUnavailable]);
        assert_eq!(unknown.state(), CoverageState::Unknown);
        assert_eq!(unknown.reasons(), &[CoverageReason::SourceUnavailable]);
    }

    #[test]
    fn fit_check_keeps_maximum_observations_within_portable_max_bytes() {
        let at = DateTime::parse_from_rfc3339("2026-12-06T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let detail = "x".repeat(1024);
        let build = |keep: usize| {
            let observations = (0..keep)
                .map(|idx| Observation {
                    key: format!("obs-{idx:04}"),
                    label: "Item".to_owned(),
                    detail: detail.clone(),
                    source: "Example".to_owned(),
                    observed_at: at,
                })
                .collect();
            CheckResult::new(
                test_collection(UNJUDGED_RULE, Coverage::complete()),
                Outcome::Passed,
                observations,
                "Example".to_owned(),
            )
        };

        let small = fit_check("northwind", 3, build);
        assert_eq!(small.observations().len(), 3);
        assert!(fits("northwind", &small));

        let fitted = fit_check("northwind", 120, build);
        let kept = fitted.observations().len();
        assert!(kept > 0 && kept < 120);
        assert!(fits("northwind", &fitted));
        assert!(!fits("northwind", &build(kept + 1)));
    }

    #[test]
    fn replay_judged_validates_overlapping_settings_invariants_and_compat() {
        let valid = CheckResult::new(
            test_collection(
                JUDGED_RULE,
                Coverage::complete().and(true, CoverageReason::OverlappingSettings),
            ),
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Overlapping settings".to_owned(),
        )
        .with_overlapping_settings([DAYS.key])
        .with_settings(Settings::defaults(&[DAYS]))
        .with_judged(json!({"open": 1}));
        let verified = export("northwind", &valid)
            .unwrap()
            .replay_judged([JUDGED_RULE], &[JUDGE])
            .unwrap();
        assert_eq!(verified.outcome, Outcome::InsufficientEvidence);
        assert_eq!(verified.coverage, CoverageState::Partial);

        // Unknown, duplicate, empty-string, empty-array, or null overlappingSettings are rejected.
        for bad in [
            json!(["unknown_key"]),
            json!([DAYS.key, DAYS.key]),
            json!([""]),
            json!([]),
            json!(null),
        ] {
            let forged = readdressed(&valid, |doc| {
                doc["overlappingSettings"] = bad;
            });
            assert!(forged.replay_judged([JUDGED_RULE], &[JUDGE]).is_err());
        }

        // overlappingSettings without OverlappingSettings reason is rejected.
        let wrong_reason = readdressed(&valid, |doc| {
            doc["coverage"]["reasons"] = json!(["setting_not_set"]);
        });
        assert!(wrong_reason.replay_judged([JUDGED_RULE], &[JUDGE]).is_err());

        // Outcome::Failed and Outcome::Passed reject OverlappingSettings and overlappingSettings.
        let zero_days = Settings::defaults(&[DAYS]).with(DAYS.key, Value::Days { days: 0 });
        let failed = CheckResult::new(
            test_collection(JUDGED_RULE, Coverage::complete()),
            Outcome::Failed,
            Vec::new(),
            "Failed".to_owned(),
        )
        .with_settings(zero_days.clone())
        .with_judged(json!({"open": 1}));
        let passed = CheckResult::new(
            test_collection(JUDGED_RULE, Coverage::complete()),
            Outcome::Passed,
            Vec::new(),
            "Passed".to_owned(),
        )
        .with_settings(zero_days)
        .with_judged(json!({"open": 0}));

        let failed_with_overlap = readdressed(&failed, |doc| {
            doc["coverage"] = json!({"state": "partial", "reasons": ["overlapping_settings"]});
            doc["overlappingSettings"] = json!([DAYS.key]);
        });
        assert!(
            failed_with_overlap
                .replay_judged([JUDGED_RULE], &[JUDGE])
                .is_err()
        );
        let failed_with_reason_only = readdressed(&failed, |doc| {
            doc["coverage"] = json!({"state": "partial", "reasons": ["overlapping_settings"]});
        });
        assert!(
            failed_with_reason_only
                .replay_judged([JUDGED_RULE], &[JUDGE])
                .is_err()
        );
        let passed_with_overlap = readdressed(&passed, |doc| {
            doc["overlappingSettings"] = json!([DAYS.key]);
        });
        assert!(
            passed_with_overlap
                .replay_judged([JUDGED_RULE], &[JUDGE])
                .is_err()
        );
        for bad in [json!([]), json!(null)] {
            for base in [&passed, &failed] {
                let forged = readdressed(base, |doc| {
                    doc["overlappingSettings"] = bad.clone();
                });
                assert!(forged.replay_judged([JUDGED_RULE], &[JUDGE]).is_err());
            }
        }

        // Omitting overlappingSettings on an OverlappingSettings record replays cleanly.
        let without_keys = readdressed(&valid, |doc| {
            doc.as_object_mut().unwrap().remove("overlappingSettings");
        });
        assert_eq!(
            without_keys
                .replay_judged([JUDGED_RULE], &[JUDGE])
                .unwrap()
                .outcome,
            Outcome::InsufficientEvidence
        );

        // Simultaneous blockingSettings and overlappingSettings both replay cleanly.
        let both = CheckResult::new(
            test_collection(
                JUDGED_RULE,
                Coverage::complete()
                    .and(true, CoverageReason::SettingNotSet)
                    .and(true, CoverageReason::OverlappingSettings),
            ),
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Unset and overlapping".to_owned(),
        )
        .with_blocking_settings([DAYS.key])
        .with_overlapping_settings([DAYS.key])
        .with_settings(Settings::defaults(&[DAYS]))
        .with_judged(json!({"open": 1}));
        assert_eq!(
            export("northwind", &both)
                .unwrap()
                .replay_judged([JUDGED_RULE], &[JUDGE])
                .unwrap()
                .outcome,
            Outcome::InsufficientEvidence
        );

        // Non-judged rule with empty settings and display labels in overlappingSettings replays.
        let unjudged = CheckResult::new(
            test_collection(
                UNJUDGED_RULE,
                Coverage::complete().and(true, CoverageReason::OverlappingSettings),
            ),
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Statuses overlap".to_owned(),
        )
        .with_overlapping_settings(["Approved statuses", "Implemented statuses"]);
        assert_eq!(
            export("northwind", &unjudged)
                .unwrap()
                .replay([UNJUDGED_RULE])
                .unwrap()
                .outcome,
            Outcome::InsufficientEvidence
        );
    }
}
