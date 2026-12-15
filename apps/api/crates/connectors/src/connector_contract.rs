//! Provider-neutral contract every connector rule implements.
//!
//! A rule turns one collection run into a [`CheckResult`]. Coverage, outcome,
//! connection health and reviewer disposition are separate facts: the outcome
//! is derived here from the rule's evaluation and the run's coverage, health is
//! recorded by [`health`], and dispositions stay with check review.

pub mod catalog;
pub mod exception_coverage;
pub mod github;
pub mod google;
pub mod google_directory;
pub mod health;
pub mod identity_evidence;
pub mod imported;
pub mod leavers;
pub mod portable;
pub mod schedule;
pub mod store;

use chrono::{DateTime, Utc};
use open_compliance_core::canonical_json::hex_lower;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorProvider)]
pub enum Provider {
    Github,
    GoogleWorkspace,
    GoogleCloud,
    Slack,
    EmailDomain,
    Azure,
    Aws,
    Entra,
    Okta,
    Rippling,
    Jumpcloud,
    Supabase,
    Vercel,
    Cloudflare,
    Netlify,
    Heroku,
    Render,
    Digitalocean,
    MongodbAtlas,
    Intune,
    JamfPro,
    Kandji,
    AzureDevops,
    Bitbucket,
    Gitlab,
    CrowdstrikeFalcon,
    MicrosoftDefenderEndpoint,
    Datadog,
    Knowbe4,
    Onepassword,
    Pagerduty,
    Bamboohr,
    Deel,
    Jira,
    Linear,
    Snyk,
    PeopleJoins,
    SophosCentral,
    Snowflake,
    TenableVm,
    QualysVmdr,
    Fleet,
}

impl Provider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::GoogleWorkspace => "google_workspace",
            Self::GoogleCloud => "google_cloud",
            Self::Slack => "slack",
            Self::EmailDomain => "email_domain",
            Self::Azure => "azure",
            Self::Aws => "aws",
            Self::Entra => "entra",
            Self::Okta => "okta",
            Self::Rippling => "rippling",
            Self::Jumpcloud => "jumpcloud",
            Self::Supabase => "supabase",
            Self::Vercel => "vercel",
            Self::Cloudflare => "cloudflare",
            Self::Netlify => "netlify",
            Self::Heroku => "heroku",
            Self::Render => "render",
            Self::Digitalocean => "digitalocean",
            Self::MongodbAtlas => "mongodb_atlas",
            Self::Intune => "intune",
            Self::JamfPro => "jamf_pro",
            Self::Kandji => "kandji",
            Self::AzureDevops => "azure_devops",
            Self::Bitbucket => "bitbucket",
            Self::Gitlab => "gitlab",
            Self::CrowdstrikeFalcon => "crowdstrike_falcon",
            Self::MicrosoftDefenderEndpoint => "microsoft_defender_endpoint",
            Self::Datadog => "datadog",
            Self::Knowbe4 => "knowbe4",
            Self::Onepassword => "onepassword",
            Self::Pagerduty => "pagerduty",
            Self::Bamboohr => "bamboohr",
            Self::Deel => "deel",
            Self::Jira => "jira",
            Self::Linear => "linear",
            Self::Snyk => "snyk",
            Self::PeopleJoins => "people_joins",
            Self::SophosCentral => "sophos_central",
            Self::Snowflake => "snowflake",
            Self::TenableVm => "tenable_vm",
            Self::QualysVmdr => "qualys_vmdr",
            Self::Fleet => "fleet",
        }
    }

    /// The inverse of [`Self::as_str`].
    pub fn parse(value: &str) -> Option<Self> {
        parse_stored(value)
    }
}

/// Reads a stored `as_str` value back through the serde names, which match every
/// `as_str` here, so a new variant is never silently dropped.
fn parse_stored<T: serde::de::DeserializeOwned>(value: &str) -> Option<T> {
    use serde::de::{IntoDeserializer, value::Error};
    T::deserialize(IntoDeserializer::<Error>::into_deserializer(value)).ok()
}

/// Stable identity of a rule. Presentation text is not part of a result's identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleIdentity {
    pub id: &'static str,
    pub version: &'static str,
    pub provider: Provider,
    pub permissions: &'static [&'static str],
    #[serde(skip)]
    pub check_prefix: &'static str,
    /// Whether the check ID is the content address of the recorded document.
    /// Otherwise the provider derives it from its own capture.
    #[serde(skip)]
    pub record_addressed: bool,
    #[serde(skip)]
    pub title: &'static str,
    #[serde(skip)]
    pub statement: &'static str,
}

/// Immutable provider identifier plus the display name seen at observation time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Target {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectionRun {
    pub requested_scope: Vec<String>,
    /// Start of the observed window; `None` for an as-of observation.
    pub window_from: Option<DateTime<Utc>>,
    pub as_of: DateTime<Utc>,
    pub collector_version: &'static str,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorCoverage)]
pub enum CoverageState {
    Complete,
    Partial,
    Unknown,
}

impl CoverageState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Unknown => "unknown",
        }
    }

    /// The inverse of [`Self::as_str`].
    pub fn parse(value: &str) -> Option<Self> {
        parse_stored(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorCoverageReason)]
pub enum CoverageReason {
    MissingPermission,
    PaginationGap,
    RateLimit,
    SourceUnavailable,
    OutOfLicence,
    /// The source names records the operator has not yet accepted into or excluded from the
    /// expected population.
    UnconfirmedRoster,
    /// A test setting the verdict depends on is not set.
    SettingNotSet,
    /// Two or more test settings overlap, so the verdict cannot be decided.
    OverlappingSettings,
}

impl CoverageReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MissingPermission => "missing_permission",
            Self::PaginationGap => "pagination_gap",
            Self::RateLimit => "rate_limit",
            Self::SourceUnavailable => "source_unavailable",
            Self::OutOfLicence => "out_of_licence",
            Self::UnconfirmedRoster => "unconfirmed_roster",
            Self::SettingNotSet => "setting_not_set",
            Self::OverlappingSettings => "overlapping_settings",
        }
    }

    /// Whether this reason reflects a provider or connection gap (and therefore may degrade
    /// connection health), as opposed to an operator configuration or roster decision.
    pub fn is_connection_gap(self) -> bool {
        !matches!(
            self,
            Self::UnconfirmedRoster | Self::SettingNotSet | Self::OverlappingSettings
        )
    }

    /// The inverse of [`Self::as_str`].
    pub fn parse(value: &str) -> Option<Self> {
        parse_stored(value)
    }
}

/// SQL expression returning the labels of the blocking settings recorded at run time in
/// `record.record->'blockingSettings'` (resolved against `record.record->'settings'` labels
/// when present) for a `connector_check_records` alias named `record` whose `coverage_reasons`
/// contains `'setting_not_set'`.
pub const UNSET_SETTINGS_SQL: &str = "CASE WHEN 'setting_not_set' = ANY(record.coverage_reasons)
    AND jsonb_typeof(record.record->'blockingSettings') = 'array'
THEN ARRAY(
    SELECT COALESCE(
        (
            SELECT setting->>'label'
            FROM jsonb_array_elements(
                CASE WHEN jsonb_typeof(record.record->'settings') = 'array'
                     THEN record.record->'settings'
                     ELSE '[]'::jsonb
                END
            ) AS setting
            WHERE setting->>'key' = blocking.key
              AND NULLIF(setting->>'label', '') IS NOT NULL
            LIMIT 1
        ),
        blocking.key
    )
    FROM jsonb_array_elements_text(record.record->'blockingSettings')
         WITH ORDINALITY AS blocking(key, ord)
    WHERE NULLIF(blocking.key, '') IS NOT NULL
    ORDER BY blocking.ord
)
ELSE ARRAY[]::text[]
END";

/// SQL expression returning the labels of the overlapping settings recorded at run time in
/// `record.record->'overlappingSettings'` (resolved against `record.record->'settings'` labels
/// when present) for a `connector_check_records` alias named `record` whose `coverage_reasons`
/// contains `'overlapping_settings'`.
pub const OVERLAPPING_SETTINGS_SQL: &str =
    "CASE WHEN 'overlapping_settings' = ANY(record.coverage_reasons)
    AND jsonb_typeof(record.record->'overlappingSettings') = 'array'
THEN ARRAY(
    SELECT COALESCE(
        (
            SELECT setting->>'label'
            FROM jsonb_array_elements(
                CASE WHEN jsonb_typeof(record.record->'settings') = 'array'
                     THEN record.record->'settings'
                     ELSE '[]'::jsonb
                END
            ) AS setting
            WHERE setting->>'key' = overlapping.key
              AND NULLIF(setting->>'label', '') IS NOT NULL
            LIMIT 1
        ),
        overlapping.key
    )
    FROM jsonb_array_elements_text(record.record->'overlappingSettings')
         WITH ORDINALITY AS overlapping(key, ord)
    WHERE NULLIF(overlapping.key, '') IS NOT NULL
    ORDER BY overlapping.ord
)
ELSE ARRAY[]::text[]
END";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Coverage {
    state: CoverageState,
    reasons: Vec<CoverageReason>,
}

impl Coverage {
    pub fn complete() -> Self {
        Self {
            state: CoverageState::Complete,
            reasons: Vec::new(),
        }
    }

    /// Coverage of a source that stopped early: partial when some records arrived.
    pub fn interrupted(observed_any: bool, reason: CoverageReason) -> Self {
        Self::complete().and(observed_any, reason)
    }

    /// Adds a gap. Coverage never returns to complete once a gap is recorded.
    pub fn and(mut self, observed_any: bool, reason: CoverageReason) -> Self {
        let state = if observed_any {
            CoverageState::Partial
        } else {
            CoverageState::Unknown
        };
        self.state = match (self.state, state) {
            (CoverageState::Complete, state) => state,
            (CoverageState::Partial, _) | (_, CoverageState::Partial) => CoverageState::Partial,
            _ => CoverageState::Unknown,
        };
        if let Err(index) = self.reasons.binary_search(&reason) {
            self.reasons.insert(index, reason);
        }
        self
    }

    pub fn state(&self) -> CoverageState {
        self.state
    }

    pub fn reasons(&self) -> &[CoverageReason] {
        &self.reasons
    }

    /// Whether this coverage has no provider or connection gap: either `Complete`, or its only
    /// reasons are non-connection-gap decisions (such as `SettingNotSet` or `UnconfirmedRoster`).
    pub fn complete_for_connection(&self) -> bool {
        self.state == CoverageState::Complete
            || (!self.reasons.is_empty()
                && self
                    .reasons
                    .iter()
                    .all(|reason| !reason.is_connection_gap()))
    }

    /// Removes `CoverageReason::SettingNotSet` when a check settled to a decided outcome
    /// (such as `Outcome::Failed`), restoring `CoverageState::Complete` if no other reason
    /// remains.
    pub fn without_setting_not_set(mut self) -> Self {
        if let Some(pos) = self
            .reasons
            .iter()
            .position(|reason| *reason == CoverageReason::SettingNotSet)
        {
            self.reasons.remove(pos);
            if self.reasons.is_empty() {
                self.state = CoverageState::Complete;
            }
        }
        self
    }

    /// Removes `CoverageReason::OverlappingSettings` when a check settled to a decided outcome
    /// (such as `Outcome::Failed`), restoring `CoverageState::Complete` if no other reason
    /// remains.
    pub fn without_overlapping_settings(mut self) -> Self {
        if let Some(pos) = self
            .reasons
            .iter()
            .position(|reason| *reason == CoverageReason::OverlappingSettings)
        {
            self.reasons.remove(pos);
            if self.reasons.is_empty() {
                self.state = CoverageState::Complete;
            }
        }
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::InsufficientEvidence => "insufficient_evidence",
            Self::NotApplicable => "not_applicable",
        }
    }
}

/// The single coverage rule. Only complete coverage keeps a passing or
/// not-applicable evaluation; a failure observed in partial data stays a failure.
pub fn settle(coverage: &Coverage, evaluated: Outcome) -> Outcome {
    match (coverage.state, evaluated) {
        (CoverageState::Complete, outcome) | (_, outcome @ Outcome::Failed) => outcome,
        _ => Outcome::InsufficientEvidence,
    }
}

/// Rebuilds a [`Coverage`] value from its recorded [`CoverageState`] and [`CoverageReason`] list.
pub fn rebuilt_coverage(state: CoverageState, reasons: &[CoverageReason]) -> Coverage {
    let observed_any = state == CoverageState::Partial;
    reasons
        .iter()
        .fold(Coverage::complete(), |coverage, reason| {
            coverage.and(observed_any, *reason)
        })
}

/// Formats an optional UTC timestamp for rule observations (`"%-d %b %Y, %H:%M UTC"`),
/// returning `absent` when the timestamp is missing.
pub fn format_when(value: Option<DateTime<Utc>>, absent: &str) -> String {
    value.map_or_else(
        || absent.to_owned(),
        |value| value.format("%-d %b %Y, %H:%M UTC").to_string(),
    )
}

/// A normalized fact with its source reference and observation time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub key: String,
    pub label: String,
    pub detail: String,
    pub source: String,
    pub observed_at: DateTime<Utc>,
}

/// Rule, target, run and coverage of one collection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Collection {
    pub rule: RuleIdentity,
    pub target: Target,
    pub run: CollectionRun,
    pub coverage: Coverage,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckResult {
    #[serde(flatten)]
    collection: Collection,
    outcome: Outcome,
    observations: Vec<Observation>,
    /// The operator settings the rule judged with, as they stood when the run read them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    settings: Vec<crate::test_settings::Setting>,
    /// Setting parameter keys (for `RuleParameters` rules) or display labels (for rules
    /// without recorded `settings`) that blocked this run's verdict when `setting_not_set`
    /// is recorded. Written once at run time so historical runs never depend on live settings.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    blocking_settings: Vec<String>,
    /// Setting parameter keys (for `RuleParameters` rules) or display labels (for rules
    /// without recorded `settings`) whose overlapping values blocked this run's verdict when
    /// `overlapping_settings` is recorded. Written once at run time so historical runs never
    /// depend on live settings.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    overlapping_settings: Vec<String>,
    /// What the rule judged, in the shape its replay judges again with the recorded settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    judged: Option<serde_json::Value>,
    #[serde(skip)]
    description: String,
}

impl CheckResult {
    /// The only constructor: the stored outcome always passes through [`settle`].
    pub fn new(
        mut collection: Collection,
        evaluated: Outcome,
        mut observations: Vec<Observation>,
        description: String,
    ) -> Self {
        collection.run.requested_scope.sort_unstable();
        collection.run.requested_scope.dedup();
        observations.sort_by(|a, b| (a.observed_at, &a.key).cmp(&(b.observed_at, &b.key)));
        observations.dedup();
        let outcome = settle(&collection.coverage, evaluated);
        if outcome != Outcome::InsufficientEvidence {
            collection.coverage = collection
                .coverage
                .without_setting_not_set()
                .without_overlapping_settings();
        }
        Self {
            outcome,
            collection,
            observations,
            settings: Vec::new(),
            blocking_settings: Vec::new(),
            overlapping_settings: Vec::new(),
            judged: None,
            description,
        }
    }

    /// The same result recording the settings it was judged with. Each setting is also an
    /// observation, so the record and its page name each value and where it comes from.
    pub fn with_settings(mut self, settings: crate::test_settings::Settings) -> Self {
        let observed_at = self.collection.run.finished_at;
        for setting in settings.all() {
            self.observations.push(Observation {
                key: format!("setting-{}", setting.key),
                label: format!("Setting: {}", setting.label),
                detail: crate::test_settings::setting_text(setting),
                source: "Open Compliance test settings".to_owned(),
                observed_at,
            });
        }
        self.observations
            .sort_by(|a, b| (a.observed_at, &a.key).cmp(&(b.observed_at, &b.key)));
        self.settings = settings.into_vec();
        self
    }

    /// The same result with additional `observations`, preserving its existing coverage and outcome.
    pub fn with_observations(mut self, observations: Vec<Observation>) -> Self {
        self.observations.extend(observations);
        self.observations
            .sort_by(|a, b| (a.observed_at, &a.key).cmp(&(b.observed_at, &b.key)));
        self.observations.dedup();
        self
    }

    /// Records the setting parameter keys (or display labels for rules without recorded
    /// `settings`) that blocked this run's verdict. Ignored unless the settled result is
    /// `Outcome::InsufficientEvidence` carrying `CoverageReason::SettingNotSet`.
    pub fn with_blocking_settings<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        if self.outcome == Outcome::InsufficientEvidence
            && self
                .collection
                .coverage
                .reasons()
                .contains(&CoverageReason::SettingNotSet)
        {
            for key in keys {
                let key = key.into();
                if !key.is_empty() && !self.blocking_settings.contains(&key) {
                    self.blocking_settings.push(key);
                }
            }
        }
        self
    }

    pub fn blocking_settings(&self) -> &[String] {
        &self.blocking_settings
    }

    /// Records the setting parameter keys (or display labels for rules without recorded
    /// `settings`) whose overlapping values blocked this run's verdict. Ignored unless the
    /// settled result is `Outcome::InsufficientEvidence` carrying
    /// `CoverageReason::OverlappingSettings`.
    pub fn with_overlapping_settings<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        if self.outcome == Outcome::InsufficientEvidence
            && self
                .collection
                .coverage
                .reasons()
                .contains(&CoverageReason::OverlappingSettings)
        {
            for key in keys {
                let key = key.into();
                if !key.is_empty() && !self.overlapping_settings.contains(&key) {
                    self.overlapping_settings.push(key);
                }
            }
        }
        self
    }

    pub fn overlapping_settings(&self) -> &[String] {
        &self.overlapping_settings
    }

    /// The same result as insufficient evidence, with `observations` saying what it waits for:
    /// a setting the verdict depends on is not set.
    pub fn undecided(mut self, observations: Vec<Observation>) -> Self {
        let observed_any = self.collection.coverage.state() != CoverageState::Unknown;
        self.collection.coverage = self
            .collection
            .coverage
            .and(observed_any, CoverageReason::SettingNotSet);
        self.outcome = settle(&self.collection.coverage, Outcome::InsufficientEvidence);
        self.with_observations(observations)
    }

    /// The same result as insufficient evidence waiting on `blocking` setting keys (or labels),
    /// with `observations` saying what it waits for.
    pub fn undecided_for<I, S>(self, blocking: I, observations: Vec<Observation>) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.undecided(observations)
            .with_blocking_settings(blocking)
    }

    /// The same result recording what its rule judged, for replay to judge again.
    pub fn with_judged(mut self, judged: serde_json::Value) -> Self {
        self.judged = Some(judged);
        self
    }

    pub fn settings(&self) -> &[crate::test_settings::Setting] {
        &self.settings
    }

    pub fn collection(&self) -> &Collection {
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
    pub(crate) fn document(&self) -> Result<serde_json::Value, serde_json::Error> {
        let mut document = serde_json::to_value(self)?;
        document.sort_all_objects();
        Ok(document)
    }

    /// The same delivered run always maps to the same check.
    pub(crate) fn check_id(&self) -> Result<String, serde_json::Error> {
        let digest = Sha256::digest(serde_json::to_vec(&self.document()?)?);
        Ok(format!(
            "{}-{}",
            self.collection.rule.check_prefix,
            hex_lower(digest)
        ))
    }
}

/// Outcome of a lightweight live readiness probe for an operator-configured connector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveProbeOutcome {
    /// Upstream read-only verification succeeded with the configured credential file.
    Verified,
    /// Credential file is readable and valid; live upstream verification awaits workspace IDs.
    Configured,
    /// Credential file is missing, unreadable, non-regular, oversized, or malformed.
    CredentialUnreadable,
    /// Upstream refused the credential (for example HTTP 401/403).
    CredentialRefused,
    /// Upstream could not be reached or answered with an unexpected error.
    Unreachable,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::test_settings::{Kind, Parameter, Settings, any_name};

    const TEST_RULE: RuleIdentity = RuleIdentity {
        id: "example.setting-contract",
        version: "example.setting-contract@1",
        provider: Provider::Github,
        permissions: &["example:read"],
        check_prefix: "example-setting-contract",
        record_addressed: true,
        title: "Example contract rule",
        statement: "Example rule testing setting coverage invariants.",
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

    fn timestamp() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-06T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn test_collection(coverage: Coverage) -> Collection {
        let at = timestamp();
        Collection {
            rule: TEST_RULE,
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

    #[test]
    fn coverage_complete_for_connection_distinguishes_connection_gaps() {
        assert!(Coverage::complete().complete_for_connection());
        assert!(
            Coverage::complete()
                .and(true, CoverageReason::SettingNotSet)
                .complete_for_connection()
        );
        assert!(
            Coverage::complete()
                .and(true, CoverageReason::OverlappingSettings)
                .complete_for_connection()
        );
        assert!(
            Coverage::interrupted(false, CoverageReason::OverlappingSettings)
                .complete_for_connection()
        );
        assert!(
            Coverage::interrupted(false, CoverageReason::SettingNotSet).complete_for_connection()
        );
        assert!(
            Coverage::complete()
                .and(true, CoverageReason::UnconfirmedRoster)
                .complete_for_connection()
        );
        assert!(
            !Coverage::complete()
                .and(true, CoverageReason::PaginationGap)
                .complete_for_connection()
        );
        assert!(
            !Coverage::complete()
                .and(true, CoverageReason::SettingNotSet)
                .and(true, CoverageReason::MissingPermission)
                .complete_for_connection()
        );
        assert!(
            !Coverage::complete()
                .and(true, CoverageReason::OverlappingSettings)
                .and(true, CoverageReason::MissingPermission)
                .complete_for_connection()
        );
    }

    #[test]
    fn failed_check_strips_setting_not_set_and_ignores_blocking_settings() {
        let setting_not_set = || Coverage::complete().and(true, CoverageReason::SettingNotSet);

        let restored = CheckResult::new(
            test_collection(setting_not_set()),
            Outcome::Failed,
            Vec::new(),
            "Failed with unset setting".to_owned(),
        )
        .with_blocking_settings([DAYS.key]);
        assert_eq!(restored.outcome(), Outcome::Failed);
        assert_eq!(
            restored.collection().coverage.state(),
            CoverageState::Complete
        );
        assert!(restored.collection().coverage.reasons().is_empty());
        assert!(restored.blocking_settings().is_empty());
        assert!(
            restored
                .document()
                .unwrap()
                .get("blockingSettings")
                .is_none()
        );

        let with_gap = CheckResult::new(
            test_collection(
                Coverage::complete()
                    .and(true, CoverageReason::PaginationGap)
                    .and(true, CoverageReason::SettingNotSet),
            ),
            Outcome::Failed,
            Vec::new(),
            "Failed with pagination gap and unset setting".to_owned(),
        )
        .with_blocking_settings([DAYS.key]);
        assert_eq!(with_gap.outcome(), Outcome::Failed);
        assert_eq!(
            with_gap.collection().coverage.state(),
            CoverageState::Partial
        );
        assert_eq!(
            with_gap.collection().coverage.reasons(),
            [CoverageReason::PaginationGap]
        );
        assert!(with_gap.blocking_settings().is_empty());

        let pagination_gap = Coverage::complete().and(true, CoverageReason::PaginationGap);
        let without_reason = CheckResult::new(
            test_collection(pagination_gap),
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Insufficient without setting_not_set".to_owned(),
        )
        .with_blocking_settings([DAYS.key]);
        assert_eq!(without_reason.outcome(), Outcome::InsufficientEvidence);
        assert!(without_reason.blocking_settings().is_empty());

        let deduped = CheckResult::new(
            test_collection(setting_not_set()),
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Insufficient with blocking settings".to_owned(),
        )
        .with_blocking_settings(["", "first", "second", "first", ""]);
        assert_eq!(deduped.blocking_settings(), ["first", "second"]);
        assert_eq!(
            deduped.document().unwrap()["blockingSettings"],
            json!(["first", "second"])
        );
    }

    #[test]
    fn blocking_settings_and_undecided_for_are_order_independent_with_settings_and_judged() {
        let settings = Settings::defaults(&[DAYS]);
        let judged = json!({"oldestDays": 10});
        let setting_not_set = Coverage::complete().and(true, CoverageReason::SettingNotSet);

        let base = || {
            CheckResult::new(
                test_collection(setting_not_set.clone()),
                Outcome::InsufficientEvidence,
                Vec::new(),
                "Waiting for setting".to_owned(),
            )
        };
        let order_a = base()
            .with_blocking_settings([DAYS.key])
            .with_settings(settings.clone())
            .with_judged(judged.clone());
        let order_b = base()
            .with_settings(settings.clone())
            .with_judged(judged.clone())
            .with_blocking_settings([DAYS.key]);
        let order_c = base()
            .with_judged(judged.clone())
            .with_blocking_settings([DAYS.key])
            .with_settings(settings.clone());

        for result in [&order_a, &order_b, &order_c] {
            assert_eq!(result.blocking_settings(), [DAYS.key]);
            assert_eq!(result.document().unwrap(), order_a.document().unwrap());
            assert_eq!(result.check_id().unwrap(), order_a.check_id().unwrap());
        }

        let obs = || {
            vec![Observation {
                key: "setting-missing".to_owned(),
                label: "Setting not set".to_owned(),
                detail: "Remediation time is not set.".to_owned(),
                source: "Open Compliance test settings".to_owned(),
                observed_at: timestamp(),
            }]
        };
        let complete_base = || {
            CheckResult::new(
                test_collection(Coverage::complete()),
                Outcome::Failed,
                Vec::new(),
                "Waiting for setting".to_owned(),
            )
        };
        let undecided_first = complete_base()
            .undecided_for([DAYS.key], obs())
            .with_judged(judged.clone())
            .with_settings(settings.clone());
        let undecided_last = complete_base()
            .with_settings(settings)
            .with_judged(judged)
            .undecided_for([DAYS.key], obs());

        assert_eq!(undecided_first.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            undecided_first.collection().coverage.reasons(),
            [CoverageReason::SettingNotSet]
        );
        assert_eq!(undecided_first.blocking_settings(), [DAYS.key]);
        assert_eq!(
            undecided_first.document().unwrap(),
            undecided_last.document().unwrap()
        );
        assert_eq!(
            undecided_first.check_id().unwrap(),
            undecided_last.check_id().unwrap()
        );
    }

    #[test]
    fn format_when_and_rebuilt_coverage_preserve_observation_and_coverage_semantics() {
        assert_eq!(format_when(None, "never"), "never");
        assert_eq!(
            format_when(None, "none in last 120 days"),
            "none in last 120 days"
        );
        assert_eq!(
            format_when(Some(timestamp()), "never"),
            "6 Dec 2026, 10:00 UTC"
        );

        assert_eq!(
            rebuilt_coverage(CoverageState::Complete, &[]),
            Coverage::complete()
        );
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
            rebuilt_coverage(CoverageState::Unknown, &[CoverageReason::MissingPermission]);
        assert_eq!(unknown.state(), CoverageState::Unknown);
        assert_eq!(unknown.reasons(), &[CoverageReason::MissingPermission]);
    }

    #[test]
    fn overlapping_settings_strip_on_failed_and_stay_order_independent() {
        let overlap = || Coverage::complete().and(true, CoverageReason::OverlappingSettings);

        let failed = CheckResult::new(
            test_collection(overlap()),
            Outcome::Failed,
            Vec::new(),
            "Failed with overlapping settings".to_owned(),
        )
        .with_overlapping_settings(["approved_statuses", "implemented_statuses"]);
        assert_eq!(failed.outcome(), Outcome::Failed);
        assert_eq!(
            failed.collection().coverage.state(),
            CoverageState::Complete
        );
        assert!(failed.collection().coverage.reasons().is_empty());
        assert!(failed.overlapping_settings().is_empty());
        assert!(
            failed
                .document()
                .unwrap()
                .get("overlappingSettings")
                .is_none()
        );

        let setting_not_set = Coverage::complete().and(true, CoverageReason::SettingNotSet);
        let wrong_reason = CheckResult::new(
            test_collection(setting_not_set),
            Outcome::InsufficientEvidence,
            Vec::new(),
            "Insufficient without overlapping_settings".to_owned(),
        )
        .with_overlapping_settings(["approved_statuses", "implemented_statuses"]);
        assert!(wrong_reason.overlapping_settings().is_empty());
        assert!(
            wrong_reason
                .document()
                .unwrap()
                .get("overlappingSettings")
                .is_none()
        );

        let settings = Settings::defaults(&[DAYS]);
        let judged = json!({"oldestDays": 10});
        let both = Coverage::complete()
            .and(true, CoverageReason::SettingNotSet)
            .and(true, CoverageReason::OverlappingSettings);
        let base = || {
            CheckResult::new(
                test_collection(both.clone()),
                Outcome::InsufficientEvidence,
                Vec::new(),
                "Unset and overlapping".to_owned(),
            )
        };
        let order_a = base()
            .with_blocking_settings([DAYS.key])
            .with_overlapping_settings([
                "",
                "approved_statuses",
                "implemented_statuses",
                "approved_statuses",
            ])
            .with_settings(settings.clone())
            .with_judged(judged.clone());
        let order_b = base()
            .with_settings(settings)
            .with_judged(judged)
            .with_overlapping_settings(["approved_statuses", "implemented_statuses"])
            .with_blocking_settings([DAYS.key]);

        assert_eq!(order_a.blocking_settings(), [DAYS.key]);
        assert_eq!(
            order_a.overlapping_settings(),
            ["approved_statuses", "implemented_statuses"]
        );
        assert_eq!(
            order_a.document().unwrap()["overlappingSettings"],
            json!(["approved_statuses", "implemented_statuses"])
        );
        assert_eq!(order_a.document().unwrap(), order_b.document().unwrap());
        assert_eq!(order_a.check_id().unwrap(), order_b.check_id().unwrap());
    }
}
