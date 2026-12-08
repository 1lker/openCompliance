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
    AzureDevops,
    Bitbucket,
    Gitlab,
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
            Self::AzureDevops => "azure_devops",
            Self::Bitbucket => "bitbucket",
            Self::Gitlab => "gitlab",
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
        }
    }

    /// Whether this reason reflects a provider or connection gap (and therefore may degrade
    /// connection health), as opposed to an operator configuration or roster decision.
    pub fn is_connection_gap(self) -> bool {
        !matches!(self, Self::UnconfirmedRoster | Self::SettingNotSet)
    }

    /// The inverse of [`Self::as_str`].
    pub fn parse(value: &str) -> Option<Self> {
        parse_stored(value)
    }
}

/// SQL expression returning the labels of recorded test settings that are unset (or confirmed
/// empty when no setting is `unset`) for a `connector_check_records` alias named `record` whose
/// `coverage_reasons` contains `'setting_not_set'`.
pub const UNSET_SETTINGS_SQL: &str = "CASE WHEN 'setting_not_set' = ANY(record.coverage_reasons)
    AND jsonb_typeof(record.record->'settings') = 'array'
THEN COALESCE(
    NULLIF(
        ARRAY(
            SELECT setting->>'label'
            FROM jsonb_array_elements(record.record->'settings') WITH ORDINALITY AS entry(setting, ord)
            WHERE setting->>'state' = 'unset'
              AND NULLIF(setting->>'label', '') IS NOT NULL
            ORDER BY entry.ord
        ),
        ARRAY[]::text[]
    ),
    ARRAY(
        SELECT setting->>'label'
        FROM jsonb_array_elements(record.record->'settings') WITH ORDINALITY AS entry(setting, ord)
        WHERE setting->>'state' = 'none'
          AND NULLIF(setting->>'label', '') IS NOT NULL
        ORDER BY entry.ord
    )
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
        Self {
            outcome: settle(&collection.coverage, evaluated),
            collection,
            observations,
            settings: Vec::new(),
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
        Ok(format!("{}-{digest:x}", self.collection.rule.check_prefix))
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
