//! Provider-neutral contract every connector rule implements.
//!
//! A rule turns one collection run into a [`CheckResult`]. Coverage, outcome,
//! connection health and reviewer disposition are separate facts: the outcome
//! is derived here from the rule's evaluation and the run's coverage, health is
//! recorded by [`health`], and dispositions stay with check review.

pub(crate) mod catalog;
pub(crate) mod exception_coverage;
pub(crate) mod github;
pub(crate) mod google;
pub(crate) mod health;
pub(crate) mod portable;
pub(crate) mod routes;
pub(crate) mod schedule;
pub(crate) mod store;

#[cfg(test)]
mod tests;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorProvider)]
pub(crate) enum Provider {
    Github,
    GoogleWorkspace,
    GoogleCloud,
    Slack,
    EmailDomain,
    Azure,
}

impl Provider {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::GoogleWorkspace => "google_workspace",
            Self::GoogleCloud => "google_cloud",
            Self::Slack => "slack",
            Self::EmailDomain => "email_domain",
            Self::Azure => "azure",
        }
    }

    /// The inverse of [`Self::as_str`].
    pub(crate) fn parse(value: &str) -> Option<Self> {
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
pub(crate) struct RuleIdentity {
    pub(crate) id: &'static str,
    pub(crate) version: &'static str,
    pub(crate) provider: Provider,
    pub(crate) permissions: &'static [&'static str],
    #[serde(skip)]
    pub(crate) check_prefix: &'static str,
    /// Whether the check ID is the content address of the recorded document.
    /// Otherwise the provider derives it from its own capture.
    #[serde(skip)]
    pub(crate) record_addressed: bool,
    #[serde(skip)]
    pub(crate) title: &'static str,
    #[serde(skip)]
    pub(crate) statement: &'static str,
}

/// Immutable provider identifier plus the display name seen at observation time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Target {
    pub(crate) id: String,
    pub(crate) name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CollectionRun {
    pub(crate) requested_scope: Vec<String>,
    /// Start of the observed window; `None` for an as-of observation.
    pub(crate) window_from: Option<DateTime<Utc>>,
    pub(crate) as_of: DateTime<Utc>,
    pub(crate) collector_version: &'static str,
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorCoverage)]
pub(crate) enum CoverageState {
    Complete,
    Partial,
    Unknown,
}

impl CoverageState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Unknown => "unknown",
        }
    }

    /// The inverse of [`Self::as_str`].
    pub(crate) fn parse(value: &str) -> Option<Self> {
        parse_stored(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ConnectorCoverageReason)]
pub(crate) enum CoverageReason {
    MissingPermission,
    PaginationGap,
    RateLimit,
    SourceUnavailable,
    OutOfLicence,
    /// The source names records the operator has not yet accepted into or excluded from the
    /// expected population.
    UnconfirmedRoster,
}

impl CoverageReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::MissingPermission => "missing_permission",
            Self::PaginationGap => "pagination_gap",
            Self::RateLimit => "rate_limit",
            Self::SourceUnavailable => "source_unavailable",
            Self::OutOfLicence => "out_of_licence",
            Self::UnconfirmedRoster => "unconfirmed_roster",
        }
    }

    /// The inverse of [`Self::as_str`].
    pub(crate) fn parse(value: &str) -> Option<Self> {
        parse_stored(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Coverage {
    state: CoverageState,
    reasons: Vec<CoverageReason>,
}

impl Coverage {
    pub(crate) fn complete() -> Self {
        Self {
            state: CoverageState::Complete,
            reasons: Vec::new(),
        }
    }

    /// Coverage of a source that stopped early: partial when some records arrived.
    pub(crate) fn interrupted(observed_any: bool, reason: CoverageReason) -> Self {
        Self::complete().and(observed_any, reason)
    }

    /// Adds a gap. Coverage never returns to complete once a gap is recorded.
    pub(crate) fn and(mut self, observed_any: bool, reason: CoverageReason) -> Self {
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

    pub(crate) fn state(&self) -> CoverageState {
        self.state
    }

    pub(crate) fn reasons(&self) -> &[CoverageReason] {
        &self.reasons
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl Outcome {
    pub(crate) fn as_str(self) -> &'static str {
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
pub(crate) fn settle(coverage: &Coverage, evaluated: Outcome) -> Outcome {
    match (coverage.state, evaluated) {
        (CoverageState::Complete, outcome) | (_, outcome @ Outcome::Failed) => outcome,
        _ => Outcome::InsufficientEvidence,
    }
}

/// A normalized fact with its source reference and observation time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Observation {
    pub(crate) key: String,
    pub(crate) label: String,
    pub(crate) detail: String,
    pub(crate) source: String,
    pub(crate) observed_at: DateTime<Utc>,
}

/// Rule, target, run and coverage of one collection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Collection {
    pub(crate) rule: RuleIdentity,
    pub(crate) target: Target,
    pub(crate) run: CollectionRun,
    pub(crate) coverage: Coverage,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckResult {
    #[serde(flatten)]
    collection: Collection,
    outcome: Outcome,
    observations: Vec<Observation>,
    #[serde(skip)]
    description: String,
}

impl CheckResult {
    /// The only constructor: the stored outcome always passes through [`settle`].
    pub(crate) fn new(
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
            description,
        }
    }

    pub(crate) fn collection(&self) -> &Collection {
        &self.collection
    }

    pub(crate) fn outcome(&self) -> Outcome {
        self.outcome
    }

    pub(crate) fn observations(&self) -> &[Observation] {
        &self.observations
    }

    pub(crate) fn description(&self) -> &str {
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
