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
pub mod untested;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use open_compliance_core::canonical_json::hex_lower;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

/// One record per ID, ordered by ID. The last occurrence wins, so a record that a paged listing
/// served twice counts once.
pub fn latest_by_id<T>(items: &[T], id: impl Fn(&T) -> &str) -> Vec<&T> {
    let mut latest = BTreeMap::new();
    for item in items {
        latest.insert(id(item), item);
    }
    latest.into_values().collect()
}

/// How many `items` match `predicate`, or `None` when the count does not fit the observation field.
pub fn checked_count<T>(items: &[T], predicate: impl Fn(&T) -> bool) -> Option<u32> {
    u32::try_from(items.iter().filter(|item| predicate(item)).count()).ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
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
    Personio,
    Hibob,
    Auth0,
    Tailscale,
    Sentinelone,
    Oci,
    Anthropic,
    Openai,
    Clerk,
    Doppler,
    Hetzner,
    Terraform,
    Kubernetes,
    Sentry,
    Posthog,
    Notion,
    Confluence,
    Zendesk,
}

impl Provider {
    /// Whether every result this connector records names the one account it reads, or the provider
    /// itself while no run could tell the account. A result on another target then says that the
    /// connector reads another account now, and nothing reads the former one again.
    pub(crate) fn reads_one_account(self) -> bool {
        matches!(
            self,
            Self::GoogleWorkspace
                | Self::Slack
                | Self::Entra
                | Self::Okta
                | Self::Jumpcloud
                | Self::Supabase
                | Self::Vercel
                | Self::Cloudflare
                | Self::Netlify
                | Self::Render
                | Self::Digitalocean
                | Self::MongodbAtlas
                | Self::Intune
                | Self::JamfPro
                | Self::Kandji
                | Self::CrowdstrikeFalcon
                | Self::MicrosoftDefenderEndpoint
                | Self::Datadog
                | Self::Knowbe4
                | Self::Onepassword
                | Self::Pagerduty
                | Self::Bamboohr
                | Self::Jira
                | Self::Linear
                | Self::Snyk
                | Self::Snowflake
                | Self::TenableVm
                | Self::QualysVmdr
                | Self::Fleet
                | Self::Personio
                | Self::Hibob
                | Self::Auth0
                | Self::Tailscale
                | Self::Sentinelone
                | Self::Oci
                | Self::Anthropic
                | Self::Openai
                | Self::Clerk
                | Self::Doppler
                | Self::Hetzner
                | Self::Terraform
                | Self::Kubernetes
                | Self::Sentry
                | Self::Posthog
                | Self::Notion
                | Self::Confluence
                | Self::Zendesk
        )
    }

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
            Self::Personio => "personio",
            Self::Hibob => "hibob",
            Self::Auth0 => "auth0",
            Self::Tailscale => "tailscale",
            Self::Sentinelone => "sentinelone",
            Self::Oci => "oci",
            Self::Anthropic => "anthropic",
            Self::Openai => "openai",
            Self::Clerk => "clerk",
            Self::Doppler => "doppler",
            Self::Hetzner => "hetzner",
            Self::Terraform => "terraform",
            Self::Kubernetes => "kubernetes",
            Self::Sentry => "sentry",
            Self::Posthog => "posthog",
            Self::Notion => "notion",
            Self::Confluence => "confluence",
            Self::Zendesk => "zendesk",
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

/// The longest target name a record keeps (`connector_check_records.target_name`).
pub const TARGET_NAME_MAX: usize = 256;

/// Characters that change how text around them reads without showing themselves: zero-width
/// characters, bidirectional embeddings, overrides and isolates, and the byte-order mark.
fn hides_or_reorders(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

impl Target {
    /// A target under the name its source reported for it (an organization's name), so people
    /// can tell which account it is, or under `fallback` when the source reported no name that
    /// fits: empty, too long, or holding control characters or ones that hide or reorder text.
    pub fn named(id: String, reported: Option<&str>, fallback: String) -> Self {
        let name = reported
            .map(str::trim)
            .filter(|name| {
                !name.is_empty()
                    && name.chars().count() <= TARGET_NAME_MAX
                    && !name.chars().any(|c| c.is_control() || hides_or_reorders(c))
            })
            .map_or(fallback, str::to_owned);
        Self { id, name }
    }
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
    /// The saved credential did not work: the source refused it (for example HTTP 401), or the server
    /// could not read it. Not a missing permission, and not an outage.
    CredentialRefused,
    OutOfLicence,
    /// The source names records the operator has not yet accepted into or excluded from the
    /// expected population.
    UnconfirmedRoster,
    /// A test setting the verdict depends on is not set.
    SettingNotSet,
    /// Two or more test settings overlap, so the verdict cannot be decided.
    OverlappingSettings,
    /// No HR connector has read a people roster for the workspace yet, so a leaver test has
    /// nothing to judge against. The connector itself read its source.
    NoPeopleRoster,
    /// The source answered, but its answer did not state enough to decide the test: a field was
    /// missing, or a list that is never empty came back empty. The connection itself works.
    NotStated,
    /// The source answered that the feature the test reads is switched off or holds nothing.
    NotInUse,
    /// The source answered, but what the test waits for cannot have happened yet, for example the
    /// first backup of a new database.
    TooEarly,
    /// The source's answer contradicts itself, for example an incident resolved before it began.
    Contradictory,
    /// An administrator left out everything the connection lists, so a run has nothing to read.
    EverythingLeftOut,
}

impl CoverageReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MissingPermission => "missing_permission",
            Self::PaginationGap => "pagination_gap",
            Self::RateLimit => "rate_limit",
            Self::SourceUnavailable => "source_unavailable",
            Self::CredentialRefused => "credential_refused",
            Self::OutOfLicence => "out_of_licence",
            Self::UnconfirmedRoster => "unconfirmed_roster",
            Self::SettingNotSet => "setting_not_set",
            Self::OverlappingSettings => "overlapping_settings",
            Self::NoPeopleRoster => "no_people_roster",
            Self::NotStated => "not_stated",
            Self::NotInUse => "not_in_use",
            Self::TooEarly => "too_early",
            Self::Contradictory => "contradictory",
            Self::EverythingLeftOut => "everything_left_out",
        }
    }

    /// Whether this reason reflects a provider or connection gap (and therefore may degrade
    /// connection health), as opposed to an operator configuration, a roster decision or
    /// an answer that does not decide the test.
    pub fn is_connection_gap(self) -> bool {
        !matches!(
            self,
            Self::UnconfirmedRoster
                | Self::SettingNotSet
                | Self::OverlappingSettings
                | Self::NoPeopleRoster
                | Self::NotStated
                | Self::NotInUse
                | Self::TooEarly
                | Self::Contradictory
                | Self::EverythingLeftOut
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

/// SQL expression returning the labels of the settings a pass rests on although its source does
/// not report their value, recorded at run time in `record.record->'enteredSettings'` (resolved
/// against `record.record->'settings'` labels) for a `connector_check_records` alias `record`.
pub const ENTERED_SETTINGS_SQL: &str =
    "CASE WHEN jsonb_typeof(record.record->'enteredSettings') = 'array'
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
            WHERE setting->>'key' = entered.key
              AND NULLIF(setting->>'label', '') IS NOT NULL
            LIMIT 1
        ),
        entered.key
    )
    FROM jsonb_array_elements_text(record.record->'enteredSettings')
         WITH ORDINALITY AS entered(key, ord)
    WHERE NULLIF(entered.key, '') IS NOT NULL
    ORDER BY entered.ord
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

pub use open_compliance_core::outcome::Outcome;

/// The single coverage rule. Only complete coverage keeps a passing or
/// not-applicable evaluation; a failure observed in partial data stays a failure.
pub fn settle(coverage: &Coverage, evaluated: Outcome) -> Outcome {
    match (coverage.state, evaluated) {
        (CoverageState::Complete, outcome) | (_, outcome @ Outcome::Failed) => outcome,
        _ => Outcome::InsufficientEvidence,
    }
}

/// The outcome of a rule that found no failure in what it judged. A source that has nothing the
/// rule applies to proves nothing, so an empty population is not a pass.
pub const fn passed_unless_empty(judged: usize) -> Outcome {
    if judged == 0 {
        Outcome::NotApplicable
    } else {
        Outcome::Passed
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

/// The most failing resources one result names. A run that fails on more names none, so an
/// exception can only accept its whole rule and target.
pub const FAILING_RESOURCES_MAX: usize = 100;

/// The longest ID or name of a failing resource, in characters.
const FAILING_RESOURCE_TEXT_MAX: usize = 256;

/// One resource a failed run failed on (a bucket, a function, a user), named so an exception can
/// accept that resource alone.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FailingResource {
    /// Stable identifier at the source (an ARN, a bucket name, a user ID); at most 256 characters.
    pub id: String,
    /// What people call it; at most 256 characters.
    pub name: String,
}

impl FailingResource {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
        }
    }

    /// Named by what people call it, or by `fallback` (its ID at the source) when the source gave
    /// no name a result can show.
    pub fn named_or_id(id: impl Into<String>, name: Option<&str>, fallback: &str) -> Self {
        let name = name
            .map(str::trim)
            .filter(|name| Self::fits(name) && !name.chars().any(char::is_control))
            .unwrap_or(fallback);
        Self::new(id, name)
    }

    fn fits(text: &str) -> bool {
        !text.trim().is_empty() && text.chars().count() <= FAILING_RESOURCE_TEXT_MAX
    }

    fn valid(&self) -> bool {
        Self::fits(&self.id) && Self::fits(&self.name)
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

/// The population the connector actually judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum FindingUnit {
    Resource,
    Region,
    Bucket,
    ConsoleUser,
    Administrator,
    Policy,
}

/// A sample of evidence, independent of the exhaustive list used for exceptions.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CheckFinding {
    unit: FindingUnit,
    failing: usize,
    /// Absent when a connector names failures without counting the population.
    #[serde(skip_serializing_if = "Option::is_none")]
    total: Option<usize>,
    item_labels: Vec<String>,
}

impl std::fmt::Debug for CheckFinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckFinding")
            .field("unit", &self.unit)
            .field("failing", &self.failing)
            .field("total", &self.total)
            .finish_non_exhaustive()
    }
}

impl CheckFinding {
    /// Count before sampling. Only display names already approved for evidence belong here.
    pub fn new(unit: FindingUnit, total: usize, labels: &[String]) -> Self {
        Self {
            unit,
            failing: labels.len(),
            total: Some(total),
            item_labels: labels
                .iter()
                .take(open_compliance_core::limits::PAGE_SIZE)
                .cloned()
                .collect(),
        }
    }

    pub fn unit(&self) -> FindingUnit {
        self.unit
    }

    fn valid_for(&self, outcome: Outcome) -> bool {
        matches!(outcome, Outcome::Failed | Outcome::InsufficientEvidence)
            && self.failing > 0
            && self
                .total
                .map_or(self.unit == FindingUnit::Resource, |total| {
                    self.failing <= total
                })
            && self.item_labels.len() == self.failing.min(open_compliance_core::limits::PAGE_SIZE)
            && self
                .item_labels
                .iter()
                .all(|label| !label.trim().is_empty() && !label.chars().any(char::is_control))
    }

    /// One item per source ID, even when several requirements failed on the same resource.
    /// The number of failures is not a denominator. Count before bounding the label sample.
    pub fn resources<'a>(items: impl IntoIterator<Item = &'a FailingResource>) -> Option<Self> {
        let mut resources = std::collections::BTreeMap::new();
        for item in items {
            if item.valid() && !item.name.chars().any(char::is_control) {
                resources.insert(&item.id, &item.name);
            }
        }
        (!resources.is_empty()).then(|| Self {
            unit: FindingUnit::Resource,
            failing: resources.len(),
            total: None,
            item_labels: resources
                .into_values()
                .take(open_compliance_core::limits::PAGE_SIZE)
                .cloned()
                .collect(),
        })
    }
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
    /// Keys of the settings a pass rests on although the source does not report their value: an
    /// operator entered it and nothing checks it. Recorded so that every reader of the pass,
    /// an exported record included, can say so.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    entered_settings: Vec<String>,
    /// What the rule judged, in the shape its replay judges again with the recorded settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    judged: Option<serde_json::Value>,
    /// Every resource a failed run failed on, sorted by ID. Empty when the run did not fail, when
    /// any of its failures names no resource, or when more than [`FAILING_RESOURCES_MAX`] failed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    failing_resources: Vec<FailingResource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    finding: Option<CheckFinding>,
    #[serde(skip)]
    description: String,
    /// See [`CheckResult::passing_over`]. Stored beside the record, not in it.
    #[serde(skip)]
    passed_over: Option<Vec<String>>,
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
            finding: None,
            outcome,
            collection,
            observations,
            settings: Vec::new(),
            blocking_settings: Vec::new(),
            overlapping_settings: Vec::new(),
            entered_settings: Vec::new(),
            judged: None,
            failing_resources: Vec::new(),
            description,
            passed_over: None,
        }
    }

    pub fn with_finding(mut self, finding: CheckFinding) -> Self {
        if finding.valid_for(self.outcome) {
            self.finding = Some(finding);
        }
        self
    }

    /// The same result naming the resources it failed on. `resources` must hold every failure of
    /// the run: pass `None` when any failure names no resource. Kept only on a failed result,
    /// and only when every resource is valid and there are at most [`FAILING_RESOURCES_MAX`].
    pub fn with_failing_resources(mut self, resources: Option<Vec<FailingResource>>) -> Self {
        self.failing_resources = match resources {
            Some(mut resources) if self.outcome == Outcome::Failed => {
                if self.finding.is_none()
                    && matches!(
                        self.collection.rule.provider,
                        Provider::Vercel
                            | Provider::Netlify
                            | Provider::Cloudflare
                            | Provider::Supabase
                    )
                {
                    self.finding = CheckFinding::resources(&resources);
                }
                resources.sort();
                resources.dedup_by(|a, b| a.id == b.id);
                if resources.is_empty()
                    || resources.len() > FAILING_RESOURCES_MAX
                    || !resources.iter().all(FailingResource::valid)
                {
                    Vec::new()
                } else {
                    resources
                }
            }
            _ => Vec::new(),
        };
        self
    }

    /// The same result with its failing resources, and a finding made from them, named by their ID
    /// at the source, for a record too large to carry the readable names.
    fn with_failing_resources_by_id(mut self) -> Self {
        if self.finding == CheckFinding::resources(&self.failing_resources) {
            self.finding = None;
        }
        let by_id = self
            .failing_resources
            .iter()
            .map(|resource| {
                let name = resource.id.split_once('/').map_or("", |(_, id)| id);
                FailingResource::named_or_id(&resource.id, Some(name), &resource.id)
            })
            .collect();
        self.with_failing_resources(Some(by_id))
    }

    pub fn failing_resources(&self) -> &[FailingResource] {
        &self.failing_resources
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

    /// Records the setting keys a pass rests on although the source does not report their value.
    /// Ignored unless the settled result is `Outcome::Passed`.
    pub fn with_entered_settings<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        if self.outcome == Outcome::Passed {
            for key in keys {
                let key = key.into();
                if !key.is_empty() && !self.entered_settings.contains(&key) {
                    self.entered_settings.push(key);
                }
            }
        }
        self
    }

    pub fn entered_settings(&self) -> &[String] {
        &self.entered_settings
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
        self.finding = None;
        self.entered_settings.clear();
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

    /// The same result telling what the run did not test although it still exists, such as a stopped
    /// server: IDs of failing resources, or the leading parts that several of them share. A pass that
    /// passed over what had failed proves nothing fixed ([`untested`]). A test that can pass resources
    /// over tells it on every run, also when there were none.
    pub fn passing_over(mut self, resources: Vec<String>) -> Self {
        self.passed_over = Some(resources);
        self
    }

    pub fn passed_over(&self) -> Option<&[String]> {
        self.passed_over.as_deref()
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
