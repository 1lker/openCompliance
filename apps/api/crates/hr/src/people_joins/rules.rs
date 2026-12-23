//! Pure rule definitions, parameter metadata, evaluation logic, compact zero-PII judged inputs,
//! offline replay judges, portable export fitting, and full sanitized receipt replay for the three
//! `people-joins` rules (`IAN-222` & `IAN-558`).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Days, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    COLLECTOR_VERSION, PROVIDER,
    parser::{
        INVALID_HRIS_SCREENING_SENTINEL, ScreeningRecord, ScreeningStatus, TrainingImportRecord,
        sanitize_hris_screening, sha256_hex,
    },
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        leavers::fit_within_export,
        portable::{Judge, Judged},
    },
    hr_roster::{
        self, FieldConflictKind, Person, PersonFieldConflict, PersonScreening, Recorded, Roster,
        Status,
    },
    limits,
    test_settings::{
        self, Bounds, Control, Kind, MAX_DAYS, Parameter, ParameterInput, RuleParameterInput,
        RuleParameters, Setting, Settings,
    },
    training_roster::{TrainingRecord, TrainingSnapshot, TrainingStatus},
};

/// Stable target identifier and display name shared by all three `people-joins` rules.
pub const TARGET_ID: &str = "people-joins";
pub const TARGET_NAME: &str = "Workspace people joins";
const SOURCE_LABEL: &str = "Open Compliance people joins";
const INHERITED_PERMISSIONS: &[&str] = &["inherited:hr-roster"];

/// Allowed values for `match_key` on `people-joins-background-check-before-start`.
/// Personal email is intentionally excluded per Open Compliance's zero-personal-PII policy.
pub const MATCH_KEY_OPTIONS: &[&str] = &["work_email", "candidate_id", "person_id"];

/// Rule 1: `people-joins-background-check-before-start@1`.
pub const BACKGROUND_CHECK_BEFORE_START: RuleIdentity = RuleIdentity {
    id: "people-joins-background-check-before-start",
    version: "people-joins-background-check-before-start@1",
    provider: PROVIDER,
    permissions: INHERITED_PERMISSIONS,
    check_prefix: "people-joins-bg-check",
    record_addressed: true,
    title: "Every joiner completed a pre-employment background check before starting",
    statement: "Every in-scope joiner on the workspace's HR people roster must have a completed pre-employment screening with an accepted outcome dated on or before their start date (within the operator's tolerance).",
};

/// Rule 2: `people-joins-training-completed-on-hire@1`.
pub const TRAINING_COMPLETED_ON_HIRE: RuleIdentity = RuleIdentity {
    id: "people-joins-training-completed-on-hire",
    version: "people-joins-training-completed-on-hire@1",
    provider: PROVIDER,
    permissions: INHERITED_PERMISSIONS,
    check_prefix: "people-joins-train-hire",
    record_addressed: true,
    title: "Every joiner completed security awareness training within the onboarding window",
    statement: "Every in-scope joiner on the workspace's HR people roster must complete required security awareness training within the operator's configured days of starting.",
};

/// Rule 3: `people-joins-training-completed-annually@1`.
pub const TRAINING_COMPLETED_ANNUALLY: RuleIdentity = RuleIdentity {
    id: "people-joins-training-completed-annually",
    version: "people-joins-training-completed-annually@1",
    provider: PROVIDER,
    permissions: INHERITED_PERMISSIONS,
    check_prefix: "people-joins-train-annual",
    record_addressed: true,
    title: "Every tenured active person completed recurring security awareness training",
    statement: "Every active person on the workspace's HR people roster employed for at least the recurrence period must have completed required security awareness training within that period.",
};

/// All three `people-joins` rules.
pub const RULES: [RuleIdentity; 3] = [
    BACKGROUND_CHECK_BEFORE_START,
    TRAINING_COMPLETED_ON_HIRE,
    TRAINING_COMPLETED_ANNUALLY,
];

/// Catalog entries for all three `people-joins` rules.
pub const CATALOG: [CatalogRule; 3] = [
    CatalogRule {
        rule: BACKGROUND_CHECK_BEFORE_START,
        resource_scope: "Joiners on the workspace's HR people roster joined against structured pre-employment screening imports or HRIS screening fields.",
        how_to_fix: "Complete pre-employment screening with an accepted outcome for each listed joiner, resolve any conflicting HR records, and upload an updated structured screening CSV or HRIS fields export. When evidence is insufficient, connect an HR connector with a complete people roster, upload a complete screening import, configure this test's settings, and run the check again.",
        versions: &[RuleVersion {
            version: BACKGROUND_CHECK_BEFORE_START.version,
            checks: "Checks that every recent joiner completed pre-employment screening with an accepted outcome before starting. Joins joiners from the workspace's complete HR people roster within the lookback window against sanitized pre-employment screening records (CSV export or HRIS screening fields) by the configured match key and checks status, outcome category, completion date versus start date plus tolerance, and unmatched coverage.",
            passes_when: "Both the HR people roster and screening records are complete, required settings are configured, unmatched joiners are within the configured limit, and every non-exempt joiner has a completed screening with an accepted outcome dated on or before their start date plus tolerance.",
            fails_when: "Both listings are complete, unmatched joiners are within the configured limit, settings allow deciding, and at least one non-exempt joiner has a rejected outcome, a screening completed after start date plus tolerance, a pending screening past tolerance, or no matching screening record.",
            insufficient_when: "No HR connector has recorded a complete people roster, the screening import is missing, incomplete, or unparseable, required operator settings are unset, unmatched joiners exceed the operator's limit, a pending screening is still within tolerance, a joiner lacks a match key, outcome, or completion date, or HR records conflict across connected HR systems.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: TRAINING_COMPLETED_ON_HIRE,
        resource_scope: "Joiners on the workspace's HR people roster matched by work email against manual KnowBe4 or HR training completion exports.",
        how_to_fix: "Enrol each listed joiner in the required onboarding security awareness training and verify completion within the configured onboarding window, then upload an updated training completion export. When evidence is insufficient, connect an HR connector with a complete people roster, upload a complete training CSV or HRIS export, configure this test's settings, and run the check again.",
        versions: &[RuleVersion {
            version: TRAINING_COMPLETED_ON_HIRE.version,
            checks: "Checks that every recent joiner completed onboarding security awareness training on time. Joins joiners from the workspace's complete HR people roster within the lookback window by normalized work email against the latest uploaded training completion export (KnowBe4 CSV export, HR training CSV, or HRIS fields), filtering by selected training content and ignoring cancelled enrolments.",
            passes_when: "Both the HR people roster and training export are complete, required settings are configured, unmatched past-due joiners are within the configured limit, and every non-exempt joiner either completed required training within the configured days of starting or is still within the due window.",
            fails_when: "Both listings are complete, unmatched past-due joiners are within the configured limit, settings allow deciding, and at least one non-exempt joiner completed training late, has an overdue/past-due enrolment, or was never enrolled past the onboarding due window.",
            insufficient_when: "No HR connector has recorded a complete people roster, the training export is missing, incomplete, empty, or unparseable, required operator settings are unset, unmatched past-due joiners exceed the operator's limit, a joiner lacks a work email or has an undated/unknown training record, or HR records conflict across connected HR systems.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: TRAINING_COMPLETED_ANNUALLY,
        resource_scope: "Active tenured people on the workspace's HR people roster matched by work email against manual training exports and/or KnowBe4 Reporting API snapshots.",
        how_to_fix: "Enrol each listed active person in recurring security awareness training and ensure completion within the recurrence period, then refresh KnowBe4 or upload an updated training completion export. When evidence is insufficient, ensure the HR people roster and every active training source are complete, configure this test's settings, and run the check again.",
        versions: &[RuleVersion {
            version: TRAINING_COMPLETED_ANNUALLY.version,
            checks: "Checks that every tenured active person completed recurring security awareness training in period. Joins active people on the workspace's complete HR people roster employed for at least the recurrence period by normalized work email against the workspace's uploaded training exports and/or KnowBe4 Reporting API completion snapshots, filtering by selected training content and ignoring cancelled enrolments.",
            passes_when: "The HR people roster and every active training source are complete, required settings are configured, unmatched active people are within the configured limit, and every non-exempt tenured active person completed required training within the recurrence period with no overdue enrolment.",
            fails_when: "All active listings are complete, unmatched active people are within the configured limit, settings allow deciding, and at least one non-exempt tenured active person was never enrolled, has an overdue or incomplete enrolment, or has an expired completion older than the recurrence period.",
            insufficient_when: "No HR connector has recorded a complete people roster, no training source exists or any active training source (upload or KnowBe4 API snapshot) is incomplete, empty, or unparseable, required operator settings are unset, unmatched active people exceed the operator's limit, an active person lacks a start date or work email or has an undated/unknown record, or HR records conflict across connected HR systems.",
            ..RuleVersion::BASE
        }],
    },
];

/// Validates `match_key` label values (`work_email`, `candidate_id`, `person_id`).
pub fn valid_match_key(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    MATCH_KEY_OPTIONS.contains(&lower.as_str())
}

/// Validates short identifier-like tokens such as outcome categories (`<= limits::ID_MAX`).
pub fn valid_outcome_token(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed.chars().count() <= limits::ID_MAX
        && !trimmed.chars().any(char::is_control)
}

/// Validates operator list items such as exempt roles/countries or training content names
/// (`<= limits::TITLE_MAX`).
pub fn valid_list_token(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed.chars().count() <= limits::TITLE_MAX
        && !trimmed.chars().any(char::is_control)
}

pub const LOOKBACK_DAYS: Parameter = Parameter {
    key: "lookback_days",
    label: "Joiner lookback days",
    description: "Calendar days back from the run date used to select joiners by HR start date.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

pub const START_DATE_TOLERANCE_DAYS: Parameter = Parameter {
    key: "start_date_tolerance_days",
    label: "Start-date tolerance days",
    description: "Whole days after a joiner's HR start date allowed before a pending or late screening fails (0 = strictly on or before start).",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const ACCEPTED_OUTCOMES: Parameter = Parameter {
    key: "accepted_outcomes",
    label: "Accepted screening outcomes",
    description: "Normalized screening outcome categories accepted as passing (for example clear, approved).",
    kind: Kind::Names,
    default: None,
    valid_name: valid_outcome_token,
    name_hint: "outcome category (for example clear)",
    ignore_case: true,
};

pub const EXEMPT_ROLES_OR_COUNTRIES: Parameter = Parameter {
    key: "exempt_roles_or_countries",
    label: "Exempt roles or countries",
    description: "Roles, departments, or countries exempt from this check (role:<value>, country:<value>, or plain token); confirm None when nobody is exempt.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_list_token,
    name_hint: "role:<title>, country:<code/name>, or plain role/country token",
    ignore_case: true,
};

pub const MATCH_KEY: Parameter = Parameter {
    key: "match_key",
    label: "Screening match key",
    description: "Work email, candidate ID, or HR person ID used to match joiners to screening records (personal email is never read).",
    kind: Kind::Label,
    default: None,
    valid_name: valid_match_key,
    name_hint: "work_email, candidate_id, or person_id",
    ignore_case: true,
};

pub const MAX_UNMATCHED_RECORDS: Parameter = Parameter {
    key: "max_unmatched_records",
    label: "Maximum unmatched records",
    description: "Maximum number of in-scope people matching no record before the check fails closed as insufficient evidence.",
    kind: Kind::Count,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const TRAINING_DUE_DAYS: Parameter = Parameter {
    key: "training_due_days",
    label: "Onboarding training due days",
    description: "Whole days after a joiner's HR start date within which security awareness training must be completed.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};

pub const SELECTED_TRAINING_CONTENT: Parameter = Parameter {
    key: "selected_training_content",
    label: "Selected training content",
    description: "Training campaign, course, or module names that satisfy this check; confirm None to accept any non-cancelled completion.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_list_token,
    name_hint: "campaign, course, or module name",
    ignore_case: true,
};

pub const RECURRENCE_DAYS: Parameter = Parameter {
    key: "recurrence_days",
    label: "Training recurrence days",
    description: "Whole days between recurring security awareness training completions, also setting minimum tenure.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_positive_days,
    name_hint: "",
    ignore_case: false,
};

pub const BACKGROUND_CHECK_PARAMS: &[Parameter] = &[
    LOOKBACK_DAYS,
    START_DATE_TOLERANCE_DAYS,
    ACCEPTED_OUTCOMES,
    EXEMPT_ROLES_OR_COUNTRIES,
    MATCH_KEY,
    MAX_UNMATCHED_RECORDS,
];

pub const TRAINING_ON_HIRE_PARAMS: &[Parameter] = &[
    LOOKBACK_DAYS,
    TRAINING_DUE_DAYS,
    SELECTED_TRAINING_CONTENT,
    EXEMPT_ROLES_OR_COUNTRIES,
    MAX_UNMATCHED_RECORDS,
];

pub const TRAINING_ANNUAL_PARAMS: &[Parameter] = &[
    RECURRENCE_DAYS,
    SELECTED_TRAINING_CONTENT,
    EXEMPT_ROLES_OR_COUNTRIES,
    MAX_UNMATCHED_RECORDS,
];

pub const BACKGROUND_CHECK_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: BACKGROUND_CHECK_BEFORE_START.id,
    parameters: BACKGROUND_CHECK_PARAMS,
};

pub const TRAINING_ON_HIRE_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: TRAINING_COMPLETED_ON_HIRE.id,
    parameters: TRAINING_ON_HIRE_PARAMS,
};

pub const TRAINING_ANNUAL_PARAMETERS: RuleParameters = RuleParameters {
    rule_id: TRAINING_COMPLETED_ANNUALLY.id,
    parameters: TRAINING_ANNUAL_PARAMS,
};

/// Parameter sets for all three `people-joins` rules.
pub const PARAMETERS: [RuleParameters; 3] = [
    BACKGROUND_CHECK_PARAMETERS,
    TRAINING_ON_HIRE_PARAMETERS,
    TRAINING_ANNUAL_PARAMETERS,
];

const POSITIVE_DAYS_INPUT: ParameterInput = ParameterInput {
    control: Control::Days,
    bounds: Some(Bounds {
        min: 1,
        max: Some(MAX_DAYS as u32),
    }),
    options: &[],
};

/// Explicit parameter input metadata extending [`ParameterInput::default_for`].
pub const PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: BACKGROUND_CHECK_BEFORE_START.id,
        key: LOOKBACK_DAYS.key,
        input: POSITIVE_DAYS_INPUT,
    },
    RuleParameterInput {
        rule_id: BACKGROUND_CHECK_BEFORE_START.id,
        key: MATCH_KEY.key,
        input: ParameterInput {
            control: Control::Choice,
            bounds: None,
            options: MATCH_KEY_OPTIONS,
        },
    },
    RuleParameterInput {
        rule_id: TRAINING_COMPLETED_ON_HIRE.id,
        key: LOOKBACK_DAYS.key,
        input: POSITIVE_DAYS_INPUT,
    },
    RuleParameterInput {
        rule_id: TRAINING_COMPLETED_ANNUALLY.id,
        key: RECURRENCE_DAYS.key,
        input: POSITIVE_DAYS_INPUT,
    },
];

/// Offline replay judges for all three `people-joins` rules.
pub const JUDGES: [Judge; 3] = [
    Judge {
        rule_id: BACKGROUND_CHECK_BEFORE_START.id,
        rule_version: BACKGROUND_CHECK_BEFORE_START.version,
        judge: judge_background_check,
    },
    Judge {
        rule_id: TRAINING_COMPLETED_ON_HIRE.id,
        rule_version: TRAINING_COMPLETED_ON_HIRE.version,
        judge: judge_training_on_hire,
    },
    Judge {
        rule_id: TRAINING_COMPLETED_ANNUALLY.id,
        rule_version: TRAINING_COMPLETED_ANNUALLY.version,
        judge: judge_training_annual,
    },
];

/// Match key selected for `people-joins-background-check-before-start`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PeopleJoinsMatchKey)]
pub enum ScreeningMatchKey {
    WorkEmail,
    CandidateId,
    PersonId,
}

impl ScreeningMatchKey {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "work_email" => Some(Self::WorkEmail),
            "candidate_id" => Some(Self::CandidateId),
            "person_id" => Some(Self::PersonId),
            _ => None,
        }
    }
}

/// Availability state of a structured CSV / HRIS fields import fed into pure rule evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ImportState<T> {
    Missing,
    Incomplete {
        source_name: String,
        imported_at: DateTime<Utc>,
    },
    Unparseable {
        source_name: String,
    },
    Complete {
        source_name: String,
        imported_at: DateTime<Utc>,
        records: Vec<T>,
    },
}

impl<T> ImportState<T> {
    /// When the import this state was read from was recorded, if one was read.
    pub fn imported_at(&self) -> Option<DateTime<Utc>> {
        match self {
            Self::Incomplete { imported_at, .. } | Self::Complete { imported_at, .. } => {
                Some(*imported_at)
            }
            Self::Missing | Self::Unparseable { .. } => None,
        }
    }
}

/// Snapshot of the latest recorded HR roster stored in a people-joins receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PeopleJoinsRecordedRoster)]
pub struct RecordedRoster {
    pub provider: Provider,
    pub roster: Roster,
}

fn scrub_hris_screening(slot: &mut Option<PersonScreening>) {
    if let Some(raw) = slot.as_ref()
        && sanitize_hris_screening(raw).is_none()
    {
        *slot = Some(PersonScreening {
            record_id: None,
            status: INVALID_HRIS_SCREENING_SENTINEL.to_owned(),
            outcome_category: None,
            completed_on: None,
        });
    }
}

impl From<Recorded> for RecordedRoster {
    fn from(mut recorded: Recorded) -> Self {
        for person in &mut recorded.roster.people {
            scrub_hris_screening(&mut person.screening);
            for source in &mut person.sources {
                scrub_hris_screening(&mut source.screening);
            }
        }
        for conflict in &mut recorded.roster.conflicts {
            for record in &mut conflict.records {
                scrub_hris_screening(&mut record.screening);
            }
        }
        Self {
            provider: recorded.provider,
            roster: recorded.roster,
        }
    }
}

impl RecordedRoster {
    fn as_recorded(&self) -> Recorded {
        Recorded {
            provider: self.provider,
            roster: self.roster.clone(),
        }
    }
}

/// One API training connector snapshot stored in a people-joins receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PeopleJoinsApiTrainingSnapshot)]
pub struct ApiTrainingSnapshot {
    pub provider: Provider,
    pub snapshot: TrainingSnapshot,
}

/// Complete sanitized input bundle evaluated by one people-joins run and persisted for offline
/// receipt replay (zero raw CSV bytes, zero screening report contents, zero personal PII).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunInputs {
    pub roster: Option<RecordedRoster>,
    pub screening_import: ImportState<ScreeningRecord>,
    pub training_import: ImportState<TrainingImportRecord>,
    pub api_training_snapshots: Vec<ApiTrainingSnapshot>,
}

/// Recorded contract outcomes for the three rules in one people-joins run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = PeopleJoinsRunOutcomes)]
pub struct RunOutcomes {
    #[schema(value_type = String)]
    pub background_check: Outcome,
    #[schema(value_type = String)]
    pub training_on_hire: Outcome,
    #[schema(value_type = String)]
    pub training_annual: Outcome,
}

/// Full sanitized receipt stored in `people_joins_runs.receipt` and replayed offline by
/// [`Receipt::replay`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub workspace_id: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub inputs: RunInputs,
    pub background_check_settings: Vec<Setting>,
    pub training_on_hire_settings: Vec<Setting>,
    pub training_annual_settings: Vec<Setting>,
    pub outcomes: RunOutcomes,
}

/// Resolved operator settings for all three `people-joins` rules in one run.
#[derive(Clone, Copy, Debug)]
pub struct RunSettings<'a> {
    pub background_check: &'a Settings,
    pub training_on_hire: &'a Settings,
    pub training_annual: &'a Settings,
}

/// Output of evaluating or replaying all three people-joins checks.
#[derive(Clone, Debug)]
pub struct EvaluatedRun {
    pub background_check: CheckResult,
    pub training_on_hire: CheckResult,
    pub training_annual: CheckResult,
    pub outcomes: RunOutcomes,
    pub complete: bool,
}

impl Receipt {
    /// Builds a receipt from a freshly evaluated run.
    pub fn from_evaluated(
        workspace_id: &str,
        started_at: DateTime<Utc>,
        finished_at: DateTime<Utc>,
        inputs: RunInputs,
        settings: RunSettings<'_>,
        evaluated: &EvaluatedRun,
    ) -> Self {
        Self {
            workspace_id: workspace_id.to_owned(),
            started_at,
            finished_at,
            inputs,
            background_check_settings: settings.background_check.all().to_vec(),
            training_on_hire_settings: settings.training_on_hire.all().to_vec(),
            training_annual_settings: settings.training_annual.all().to_vec(),
            outcomes: evaluated.outcomes,
        }
    }

    /// Replays all three people-joins rules offline purely from the sanitized stored inputs and
    /// recorded settings, reproducing the exact [`CheckResult`]s and outcomes.
    pub fn replay(&self) -> EvaluatedRun {
        let background_check = Settings::new(self.background_check_settings.clone());
        let training_on_hire = Settings::new(self.training_on_hire_settings.clone());
        let training_annual = Settings::new(self.training_annual_settings.clone());
        evaluate_run(
            &self.workspace_id,
            &self.inputs,
            RunSettings {
                background_check: &background_check,
                training_on_hire: &training_on_hire,
                training_annual: &training_annual,
            },
            self.started_at,
            self.finished_at,
        )
    }
}

/// Evaluates all three `people-joins` rules against `inputs` and their resolved `Settings`.
pub fn evaluate_run(
    workspace_id: &str,
    inputs: &RunInputs,
    settings: RunSettings<'_>,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> EvaluatedRun {
    let background_check = evaluate_background_check(
        workspace_id,
        inputs.roster.as_ref(),
        &inputs.screening_import,
        settings.background_check,
        started_at,
        finished_at,
    );
    let training_on_hire = evaluate_training_on_hire(
        workspace_id,
        inputs.roster.as_ref(),
        &inputs.training_import,
        settings.training_on_hire,
        started_at,
        finished_at,
    );
    let training_annual = evaluate_training_annual(
        workspace_id,
        inputs.roster.as_ref(),
        &inputs.training_import,
        &inputs.api_training_snapshots,
        settings.training_annual,
        started_at,
        finished_at,
    );
    let outcomes = RunOutcomes {
        background_check: background_check.outcome(),
        training_on_hire: training_on_hire.outcome(),
        training_annual: training_annual.outcome(),
    };
    let complete = background_check
        .collection()
        .coverage
        .complete_for_connection()
        && training_on_hire
            .collection()
            .coverage
            .complete_for_connection()
        && training_annual
            .collection()
            .coverage
            .complete_for_connection();
    EvaluatedRun {
        background_check,
        training_on_hire,
        training_annual,
        outcomes,
        complete,
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn target() -> Target {
    Target {
        id: TARGET_ID.to_owned(),
        name: TARGET_NAME.to_owned(),
    }
}

fn collection(
    rule: RuleIdentity,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    as_of: DateTime<Utc>,
) -> Collection {
    Collection {
        rule,
        target: target(),
        run: CollectionRun {
            requested_scope: vec![TARGET_ID.to_owned()],
            window_from: None,
            as_of,
            collector_version: COLLECTOR_VERSION,
            started_at,
            finished_at,
        },
        coverage,
    }
}

fn normalized_lower(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_ascii_lowercase)
}

fn person_is_exempt(person: &Person, exempt_tokens: &[String]) -> bool {
    if exempt_tokens.is_empty() {
        return false;
    }
    let title = normalized_lower(person.title.as_deref());
    let department = normalized_lower(person.department.as_deref());
    let country = normalized_lower(person.country.as_deref());
    for raw in exempt_tokens {
        let token = raw.trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        if let Some(role) = token.strip_prefix("role:").map(str::trim) {
            if !role.is_empty()
                && (title.as_deref() == Some(role) || department.as_deref() == Some(role))
            {
                return true;
            }
        } else if let Some(c) = token.strip_prefix("country:").map(str::trim) {
            if !c.is_empty() && country.as_deref() == Some(c) {
                return true;
            }
        } else if title.as_deref() == Some(token.as_str())
            || department.as_deref() == Some(token.as_str())
            || country.as_deref() == Some(token.as_str())
        {
            return true;
        }
    }
    false
}

/// Whether the background check test exempts `person`, or `None` when their HR sources disagree on
/// a field the exemption reads, which leaves the test undecided too.
pub fn exempt_from_screening(person: &Person, exempt_tokens: &[String]) -> Option<bool> {
    person_exemption_field_conflict(person, exempt_tokens)
        .is_none()
        .then(|| person_is_exempt(person, exempt_tokens))
}

fn exemption_read_fields(exempt_tokens: &[String]) -> Vec<FieldConflictKind> {
    let mut reads_title = false;
    let mut reads_department = false;
    let mut reads_country = false;
    for raw in exempt_tokens {
        let token = raw.trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        if let Some(role) = token.strip_prefix("role:").map(str::trim) {
            if !role.is_empty() {
                reads_title = true;
                reads_department = true;
            }
        } else if let Some(country) = token.strip_prefix("country:").map(str::trim) {
            if !country.is_empty() {
                reads_country = true;
            }
        } else {
            reads_title = true;
            reads_department = true;
            reads_country = true;
        }
    }
    let mut fields = Vec::new();
    if reads_title {
        fields.push(FieldConflictKind::Title);
    }
    if reads_department {
        fields.push(FieldConflictKind::Department);
    }
    if reads_country {
        fields.push(FieldConflictKind::Country);
    }
    fields
}

fn person_exemption_field_conflict(
    person: &Person,
    exempt_tokens: &[String],
) -> Option<PersonFieldConflict> {
    exemption_read_fields(exempt_tokens)
        .into_iter()
        .find_map(|kind| person.field_conflict(kind))
}

fn field_conflict_observation(
    key: String,
    subject: &str,
    person: &Person,
    person_source: &str,
    start: NaiveDate,
    conflict: &PersonFieldConflict,
    observed_at: DateTime<Utc>,
) -> Observation {
    let providers = hr_roster::format_provider_names(&conflict.providers);
    let field = conflict.field.label();
    Observation {
        key,
        label: format!("{subject} HR field conflict ({field})"),
        detail: format!(
            "{subject} {} from {} (start {start}) has conflicting HR '{field}' values across {providers} and cannot be judged.",
            person.id, person_source
        ),
        source: SOURCE_LABEL.to_owned(),
        observed_at,
    }
}

fn checked_inc(slot: &mut u32) -> Option<()> {
    *slot = slot.checked_add(1)?;
    Some(())
}

fn update_max(slot: &mut Option<u32>, value: u32) {
    *slot = Some(slot.map_or(value, |existing| existing.max(value)));
}

fn update_min(slot: &mut Option<u32>, value: u32) {
    *slot = Some(slot.map_or(value, |existing| existing.min(value)));
}

fn accepted_outcomes_digest(accepted: &BTreeSet<String>) -> String {
    let canonical: Vec<&str> = accepted.iter().map(String::as_str).collect();
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    sha256_hex(&bytes)
}

fn has_non_empty_exempt_tokens(settings: &Settings) -> bool {
    settings
        .names(EXEMPT_ROLES_OR_COUNTRIES.key)
        .is_some_and(|names| names.iter().any(|token| !token.trim().is_empty()))
}

struct PersonMatchKeys {
    primary: Vec<String>,
    raw_aliases: Vec<String>,
}

impl PersonMatchKeys {
    fn is_empty(&self) -> bool {
        self.primary.is_empty() && self.raw_aliases.is_empty()
    }

    fn all_keys(&self) -> impl Iterator<Item = &str> {
        self.primary
            .iter()
            .chain(self.raw_aliases.iter())
            .map(String::as_str)
    }

    fn display_key(&self) -> &str {
        self.primary
            .first()
            .or_else(|| self.raw_aliases.first())
            .map_or("", String::as_str)
    }
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.iter().any(|existing| existing == &value) {
        list.push(value);
    }
}

fn person_match_keys(person: &Person, key: ScreeningMatchKey) -> PersonMatchKeys {
    match key {
        ScreeningMatchKey::WorkEmail => PersonMatchKeys {
            primary: normalized_lower(person.work_email.as_deref())
                .into_iter()
                .collect(),
            raw_aliases: Vec::new(),
        },
        ScreeningMatchKey::CandidateId => PersonMatchKeys {
            primary: person
                .candidate_id
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .into_iter()
                .collect(),
            raw_aliases: Vec::new(),
        },
        ScreeningMatchKey::PersonId => {
            let mut primary = Vec::new();
            let id = person.id.trim();
            if !id.is_empty() {
                primary.push(id.to_owned());
            }
            for source in &person.sources {
                let raw = source.person_id.trim();
                if !raw.is_empty() {
                    let namespaced = format!("{}:{raw}", source.provider.as_str());
                    push_unique(&mut primary, namespaced);
                }
            }
            let mut raw_aliases = Vec::new();
            for source in &person.sources {
                let raw = source.person_id.trim();
                if !raw.is_empty() && !primary.iter().any(|existing| existing == raw) {
                    push_unique(&mut raw_aliases, raw.to_owned());
                }
            }
            PersonMatchKeys {
                primary,
                raw_aliases,
            }
        }
    }
}

fn screening_record_key(record: &ScreeningRecord, key: ScreeningMatchKey) -> Option<String> {
    match key {
        ScreeningMatchKey::WorkEmail => normalized_lower(record.work_email.as_deref()),
        ScreeningMatchKey::CandidateId => record
            .candidate_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        ScreeningMatchKey::PersonId => record
            .person_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
    }
}

fn roster_unavailable_detail(roster: Option<&RecordedRoster>) -> Option<String> {
    match roster {
        None => Some(
            "No HR connector has recorded a people roster for this workspace yet. Connect an HR system, run it, and run this check again."
                .to_owned(),
        ),
        Some(recorded) if !recorded.roster.complete => {
            Some(hr_roster::incomplete_roster_detail(&recorded.as_recorded()))
        }
        Some(recorded)
            if recorded.roster.people.is_empty() && recorded.roster.conflicts.is_empty() =>
        {
            Some(format!(
                "The latest people roster from {} lists nobody, so this check cannot judge coverage.",
                recorded.roster.source_label(recorded.provider),
            ))
        }
        Some(_) => None,
    }
}

fn missing_setting_observation(parameter: &Parameter, observed_at: DateTime<Utc>) -> Observation {
    Observation {
        key: format!("evidence-gap-setting-{}", parameter.key),
        label: "Evidence gap".to_owned(),
        detail: test_settings::missing_setting_detail(parameter),
        source: "Open Compliance test settings".to_owned(),
        observed_at,
    }
}

fn unlisted_items_fact(
    key: &str,
    unlisted: usize,
    noun: &str,
    observed_at: DateTime<Utc>,
) -> Observation {
    Observation {
        key: key.to_owned(),
        label: "Not listed".to_owned(),
        detail: format!(
            "{unlisted} more {noun} counted in the summary and not listed here, so that the record fits in one export."
        ),
        source: SOURCE_LABEL.to_owned(),
        observed_at,
    }
}

// ---------------------------------------------------------------------------
// Rule 1: people-joins-background-check-before-start
// ---------------------------------------------------------------------------

/// Compact zero-PII O(1) judged inputs recorded on `people-joins-background-check-before-start@1`
/// so [`portable::Bundle::replay_judged`] deterministically recomputes the outcome offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackgroundCheckJudgedInputs {
    pub evaluated: bool,
    pub in_scope: u32,
    pub exempt: u32,
    pub completed_accepted_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_completed_accepted_days_late: Option<u32>,
    /// SHA-256 hex digest of the canonical sorted lowercase `accepted_outcomes` list when
    /// `completed_accepted_count > 0 || completed_rejected_count > 0`, binding the partition to
    /// `settings.accepted_outcomes` so mutating `accepted_outcomes` in a bundle is rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_outcomes_sha256: Option<String>,
    pub completed_rejected_count: u32,
    pub completed_unclassified_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_completed_unclassified_days_late: Option<u32>,
    pub pending_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_pending_days_past_start: Option<u32>,
    pub unmatched_joiners: u32,
    pub undecided_joiners: u32,
    pub conflicts: u32,
}

impl BackgroundCheckJudgedInputs {
    fn unevaluated() -> Self {
        Self::default()
    }

    fn consistent(&self) -> bool {
        if !self.evaluated {
            return self.in_scope == 0
                && self.exempt == 0
                && self.completed_accepted_count == 0
                && self.max_completed_accepted_days_late.is_none()
                && self.accepted_outcomes_sha256.is_none()
                && self.completed_rejected_count == 0
                && self.completed_unclassified_count == 0
                && self.max_completed_unclassified_days_late.is_none()
                && self.pending_count == 0
                && self.max_pending_days_past_start.is_none()
                && self.unmatched_joiners == 0
                && self.undecided_joiners == 0
                && self.conflicts == 0;
        }
        if (self.completed_accepted_count > 0) != self.max_completed_accepted_days_late.is_some()
            || (self.completed_unclassified_count > 0)
                != self.max_completed_unclassified_days_late.is_some()
            || (self.pending_count > 0) != self.max_pending_days_past_start.is_some()
        {
            return false;
        }
        let has_classified = self.completed_accepted_count > 0 || self.completed_rejected_count > 0;
        if self.accepted_outcomes_sha256.is_some() != has_classified {
            return false;
        }
        if self.completed_unclassified_count > 0 && has_classified {
            return false;
        }
        let total = self
            .exempt
            .checked_add(self.completed_accepted_count)
            .and_then(|v| v.checked_add(self.completed_rejected_count))
            .and_then(|v| v.checked_add(self.completed_unclassified_count))
            .and_then(|v| v.checked_add(self.pending_count))
            .and_then(|v| v.checked_add(self.unmatched_joiners))
            .and_then(|v| v.checked_add(self.undecided_joiners));
        total == Some(self.in_scope)
    }

    fn decide(&self, settings: &Settings) -> Option<(Outcome, Vec<&'static str>)> {
        if !self.consistent() {
            return None;
        }
        if !self.evaluated {
            return Some((Outcome::InsufficientEvidence, Vec::new()));
        }
        let lookback = settings.days(LOOKBACK_DAYS.key).filter(|&d| d >= 1)?;
        let _match_key = settings
            .label(MATCH_KEY.key)
            .as_deref()
            .and_then(ScreeningMatchKey::parse)?;
        if self.exempt > 0 && !has_non_empty_exempt_tokens(settings) {
            return None;
        }
        let max_days = u32::from(lookback);
        if self
            .max_completed_accepted_days_late
            .is_some_and(|days| days > max_days)
            || self
                .max_completed_unclassified_days_late
                .is_some_and(|days| days > max_days)
            || self
                .max_pending_days_past_start
                .is_some_and(|days| days > max_days)
        {
            return None;
        }

        let accepted_outcomes: Option<BTreeSet<String>> =
            settings.names(ACCEPTED_OUTCOMES.key).map(|names| {
                names
                    .into_iter()
                    .map(|name| name.trim().to_ascii_lowercase())
                    .filter(|name| !name.is_empty())
                    .collect()
            });
        match &accepted_outcomes {
            Some(accepted) => {
                if self.completed_unclassified_count > 0 {
                    return None;
                }
                if self.completed_accepted_count > 0 && accepted.is_empty() {
                    return None;
                }
                if self.completed_accepted_count > 0 || self.completed_rejected_count > 0 {
                    let expected = accepted_outcomes_digest(accepted);
                    if self.accepted_outcomes_sha256.as_deref() != Some(expected.as_str()) {
                        return None;
                    }
                }
            }
            None => {
                if self.completed_accepted_count > 0
                    || self.completed_rejected_count > 0
                    || self.accepted_outcomes_sha256.is_some()
                {
                    return None;
                }
            }
        }

        let non_exempt = self.in_scope.checked_sub(self.exempt)?;
        if non_exempt == 0 {
            return if self.conflicts > 0 {
                Some((Outcome::InsufficientEvidence, Vec::new()))
            } else {
                Some((Outcome::NotApplicable, Vec::new()))
            };
        }

        let max_unmatched = settings.count(MAX_UNMATCHED_RECORDS.key);
        if max_unmatched.is_some_and(|limit| self.unmatched_joiners > limit) {
            return Some((Outcome::InsufficientEvidence, Vec::new()));
        }
        let unmatched_blocks = self.unmatched_joiners > 0 && max_unmatched.is_none();

        let tolerance = settings.days(START_DATE_TOLERANCE_DAYS.key);
        let exempt_set = settings.names(EXEMPT_ROLES_OR_COUNTRIES.key);

        let needs_accepted = accepted_outcomes.is_none() && self.completed_unclassified_count > 0;
        let needs_tolerance = tolerance.is_none()
            && (self
                .max_completed_accepted_days_late
                .is_some_and(|days| days > 0)
                || self
                    .max_completed_unclassified_days_late
                    .is_some_and(|days| days > 0)
                || self
                    .max_pending_days_past_start
                    .is_some_and(|days| days > 0));
        let has_failure = (self.unmatched_joiners > 0
            && max_unmatched.is_some_and(|limit| self.unmatched_joiners <= limit))
            || self.completed_rejected_count > 0
            || tolerance.is_some_and(|tol| {
                self.max_completed_accepted_days_late
                    .is_some_and(|days| days > u32::from(tol))
                    || self
                        .max_completed_unclassified_days_late
                        .is_some_and(|days| days > u32::from(tol))
                    || self
                        .max_pending_days_past_start
                        .is_some_and(|days| days > u32::from(tol))
            });
        let has_undecided = self.undecided_joiners > 0
            || self.conflicts > 0
            || (self.pending_count > 0
                && (tolerance.is_some_and(|tol| {
                    self.max_pending_days_past_start
                        .is_some_and(|days| days <= u32::from(tol))
                }) || (tolerance.is_none() && self.max_pending_days_past_start == Some(0))));

        if exempt_set.is_some() && !unmatched_blocks && has_failure {
            return Some((Outcome::Failed, Vec::new()));
        }

        let mut blocking = Vec::new();
        if needs_tolerance {
            blocking.push(START_DATE_TOLERANCE_DAYS.key);
        }
        if needs_accepted {
            blocking.push(ACCEPTED_OUTCOMES.key);
        }
        if exempt_set.is_none() && has_failure {
            blocking.push(EXEMPT_ROLES_OR_COUNTRIES.key);
        }
        if unmatched_blocks {
            blocking.push(MAX_UNMATCHED_RECORDS.key);
        }

        if !blocking.is_empty() {
            Some((Outcome::InsufficientEvidence, blocking))
        } else if has_undecided {
            Some((Outcome::InsufficientEvidence, Vec::new()))
        } else {
            Some((Outcome::Passed, Vec::new()))
        }
    }
}

fn judge_background_check(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(BACKGROUND_CHECK_PARAMS) {
        return None;
    }
    let inputs: BackgroundCheckJudgedInputs = serde_json::from_value(judged.judged.clone()).ok()?;
    let (outcome, blocking) = inputs.decide(&judged.settings)?;
    if (!inputs.evaluated || !blocking.is_empty())
        && judged.coverage_state() == Some(CoverageState::Complete)
    {
        return None;
    }
    Some(outcome)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ScreeningPriority {
    Failed = 0,
    Undecided = 1,
    UnmatchedImport = 2,
    Passed = 3,
    Exempt = 4,
}

/// Evaluates `people-joins-background-check-before-start@1`.
pub fn evaluate_background_check(
    workspace_id: &str,
    roster: Option<&RecordedRoster>,
    screening_import: &ImportState<ScreeningRecord>,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let as_of = roster
        .map(|recorded| recorded.roster.as_of)
        .unwrap_or(finished_at);
    let build_unevaluated = |coverage: Coverage,
                             blocking: Vec<&'static str>,
                             observations: Vec<Observation>,
                             description: String| {
        let result = CheckResult::new(
            collection(
                BACKGROUND_CHECK_BEFORE_START,
                coverage,
                started_at,
                finished_at,
                as_of,
            ),
            Outcome::InsufficientEvidence,
            observations,
            description,
        )
        .with_settings(settings.clone())
        .with_judged(
            serde_json::to_value(BackgroundCheckJudgedInputs::unevaluated()).unwrap_or_default(),
        );
        if blocking.is_empty() {
            result
        } else {
            result.with_blocking_settings(blocking)
        }
    };

    // 1. Check HR people roster availability (with all-conflicting roster guard).
    if let Some(detail) = roster_unavailable_detail(roster) {
        let obs = vec![Observation {
            key: "evidence-gap-roster".to_owned(),
            label: "Evidence gap".to_owned(),
            detail,
            source: SOURCE_LABEL.to_owned(),
            observed_at: finished_at,
        }];
        return build_unevaluated(
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            Vec::new(),
            obs,
            "Pre-employment screening could not be judged because no complete HR people roster is available."
                .to_owned(),
        );
    }
    let recorded = roster.expect("checked above");
    let hr_source_label = recorded.roster.source_label(recorded.provider);
    let has_hris_screening = recorded.roster.people.iter().any(|person| {
        person.screening.is_some()
            || person
                .sources
                .iter()
                .any(|source| source.screening.is_some())
    });

    // 2. Check screening source availability.
    let (screening_records, screening_source_label): (&[ScreeningRecord], String) =
        match screening_import {
            ImportState::Complete {
                source_name,
                records,
                ..
            } => {
                if records.is_empty() && !has_hris_screening {
                    let obs = vec![Observation {
                        key: "evidence-gap-screening".to_owned(),
                        label: "Evidence gap".to_owned(),
                        detail: format!(
                            "The screening import '{source_name}' contains no screening records and no HRIS screening fields are present."
                        ),
                        source: SOURCE_LABEL.to_owned(),
                        observed_at: finished_at,
                    }];
                    return build_unevaluated(
                        Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                        Vec::new(),
                        obs,
                        "Pre-employment screening could not be judged because the screening import is empty."
                            .to_owned(),
                    );
                }
                (records.as_slice(), source_name.clone())
            }
            ImportState::Incomplete { source_name, .. } => {
                let obs = vec![Observation {
                    key: "evidence-gap-screening".to_owned(),
                    label: "Evidence gap".to_owned(),
                    detail: format!(
                        "The latest screening import '{source_name}' was marked incomplete, so joiner screening coverage cannot pass."
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                }];
                return build_unevaluated(
                    Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                    Vec::new(),
                    obs,
                    "Pre-employment screening could not be judged because the screening import is incomplete."
                        .to_owned(),
                );
            }
            ImportState::Unparseable { source_name } => {
                let obs = vec![Observation {
                    key: "evidence-gap-screening".to_owned(),
                    label: "Evidence gap".to_owned(),
                    detail: format!(
                        "The screening import '{source_name}' could not be parsed cleanly, so joiner screening coverage cannot be judged."
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                }];
                return build_unevaluated(
                    Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                    Vec::new(),
                    obs,
                    "Pre-employment screening could not be judged because the screening file could not be parsed."
                        .to_owned(),
                );
            }
            ImportState::Missing => {
                if has_hris_screening {
                    (&[], format!("{hr_source_label} HRIS screening fields"))
                } else {
                    let obs = vec![Observation {
                        key: "evidence-gap-screening".to_owned(),
                        label: "Evidence gap".to_owned(),
                        detail: "No pre-employment screening import or HRIS screening fields are recorded for this workspace. Upload a structured screening CSV export or HRIS fields and run this check again."
                            .to_owned(),
                        source: SOURCE_LABEL.to_owned(),
                        observed_at: finished_at,
                    }];
                    return build_unevaluated(
                        Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                        Vec::new(),
                        obs,
                        "Pre-employment screening could not be judged because no screening source is recorded."
                            .to_owned(),
                    );
                }
            }
        };

    // 3. Check upfront required settings (lookback_days, match_key).
    let lookback_days = settings.days(LOOKBACK_DAYS.key).filter(|&d| d >= 1);
    let match_key = settings
        .label(MATCH_KEY.key)
        .as_deref()
        .and_then(ScreeningMatchKey::parse);
    let mut missing_upfront = Vec::new();
    let mut missing_obs = Vec::new();
    if lookback_days.is_none() {
        missing_upfront.push(LOOKBACK_DAYS.key);
        missing_obs.push(missing_setting_observation(&LOOKBACK_DAYS, finished_at));
    }
    if match_key.is_none() {
        missing_upfront.push(MATCH_KEY.key);
        missing_obs.push(missing_setting_observation(&MATCH_KEY, finished_at));
    }
    if !missing_upfront.is_empty() {
        return build_unevaluated(
            Coverage::complete().and(true, CoverageReason::SettingNotSet),
            missing_upfront,
            missing_obs,
            "Pre-employment screening requires joiner lookback days and screening match key to be set."
                .to_owned(),
        );
    }
    let lookback_days = lookback_days.expect("checked above");
    let match_key = match_key.expect("checked above");

    let today = finished_at.date_naive();
    let Some(cutoff) = today.checked_sub_days(Days::new(u64::from(lookback_days))) else {
        let obs = vec![Observation {
            key: "evidence-gap-window".to_owned(),
            label: "Evidence gap".to_owned(),
            detail:
                "The configured joiner lookback window precedes the representable calendar range."
                    .to_owned(),
            source: SOURCE_LABEL.to_owned(),
            observed_at: finished_at,
        }];
        return build_unevaluated(
            Coverage::interrupted(true, CoverageReason::SourceUnavailable),
            Vec::new(),
            obs,
            "Pre-employment screening could not compute the joiner lookback window.".to_owned(),
        );
    };

    let accepted_outcomes: Option<BTreeSet<String>> =
        settings.names(ACCEPTED_OUTCOMES.key).map(|names| {
            names
                .into_iter()
                .map(|name| name.trim().to_ascii_lowercase())
                .filter(|name| !name.is_empty())
                .collect()
        });
    let tolerance = settings.days(START_DATE_TOLERANCE_DAYS.key);
    let exempt_tokens = settings.names(EXEMPT_ROLES_OR_COUNTRIES.key);
    let max_unmatched = settings.count(MAX_UNMATCHED_RECORDS.key);

    // Index all HR people's match keys (namespaced primary keys + raw aliases) so we detect true
    // HR key collisions and unmatched screening records across the whole roster.
    let mut hr_key_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut hr_known_keys: BTreeSet<String> = BTreeSet::new();
    for person in &recorded.roster.people {
        if match_key == ScreeningMatchKey::CandidateId {
            // Keep `person_match_keys` on `person.candidate_id` so Active joiners never match a
            // stale Leaver source, while indexing every contributing source's `candidate_id` once
            // per person for known-key tracking and cross-person collision detection.
            let mut person_candidate_ids: BTreeSet<String> = BTreeSet::new();
            let keys = person_match_keys(person, match_key);
            person_candidate_ids.extend(keys.all_keys().map(str::to_owned));
            for source in &person.sources {
                if let Some(raw) = source.candidate_id.as_deref() {
                    let cand = raw.trim();
                    if !cand.is_empty() {
                        person_candidate_ids.insert(cand.to_owned());
                    }
                }
            }
            for cand in person_candidate_ids {
                *hr_key_counts.entry(cand.clone()).or_default() += 1;
                hr_known_keys.insert(cand);
            }
        } else {
            let keys = person_match_keys(person, match_key);
            for value in keys.all_keys() {
                *hr_key_counts.entry(value.to_owned()).or_default() += 1;
                hr_known_keys.insert(value.to_owned());
            }
        }
    }
    for conflict in &recorded.roster.conflicts {
        match match_key {
            ScreeningMatchKey::WorkEmail => {
                if let Some(email) = normalized_lower(Some(conflict.work_email.as_str())) {
                    hr_known_keys.insert(email);
                }
            }
            ScreeningMatchKey::PersonId => {
                for rec in &conflict.records {
                    let raw = rec.person_id.trim();
                    if !raw.is_empty() {
                        hr_known_keys.insert(raw.to_owned());
                        hr_known_keys.insert(format!("{}:{raw}", rec.provider.as_str()));
                    }
                }
            }
            ScreeningMatchKey::CandidateId => {
                let mut conflict_candidate_ids: BTreeSet<String> = BTreeSet::new();
                for rec in &conflict.records {
                    if let Some(raw) = rec.candidate_id.as_deref() {
                        let cand = raw.trim();
                        if !cand.is_empty() {
                            conflict_candidate_ids.insert(cand.to_owned());
                        }
                    }
                }
                for cand in conflict_candidate_ids {
                    *hr_key_counts.entry(cand.clone()).or_default() += 1;
                    hr_known_keys.insert(cand);
                }
            }
        }
    }

    // Index screening import records by match key.
    let mut screening_by_key: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, record) in screening_records.iter().enumerate() {
        if let Some(key_value) = screening_record_key(record, match_key) {
            screening_by_key.entry(key_value).or_default().push(idx);
        }
    }

    // Select joiners: start_date in [cutoff, today], plus people missing start_date unless they
    // are NotStarted or a Leaver proven to have left strictly before cutoff.
    let mut joiners: Vec<&Person> = recorded
        .roster
        .people
        .iter()
        .filter(|person| match person.start_date {
            Some(start) => cutoff <= start && start <= today,
            None => match person.status {
                Status::Active | Status::Other => true,
                Status::Leaver => person.end_date.is_none_or(|end| end >= cutoff),
                Status::NotStarted => false,
            },
        })
        .collect();
    joiners.sort_by(|a, b| (a.start_date, &a.id).cmp(&(b.start_date, &b.id)));

    let mut judged = BackgroundCheckJudgedInputs {
        evaluated: true,
        conflicts: u32::try_from(recorded.roster.conflicts.len()).unwrap_or(u32::MAX),
        ..BackgroundCheckJudgedInputs::default()
    };
    let mut passed_count = 0u32;
    let mut failed_count = 0u32;
    let mut summary_undecided_count = 0u32;
    let mut detail_items: Vec<(ScreeningPriority, Observation)> = Vec::new();
    let mut matched_screening_indices: BTreeSet<usize> = BTreeSet::new();

    for (idx, person) in joiners.iter().enumerate() {
        let _ = checked_inc(&mut judged.in_scope);
        let person_source = person.source_label(recorded.provider);

        if person.status == Status::Other {
            let _ = checked_inc(&mut judged.undecided_joiners);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: "Joiner undecided (unmapped HR status)".to_owned(),
                    detail: format!(
                        "Person {} from {} has unmapped HR status '{}' and cannot be judged.",
                        person.id, person_source, person.source_status
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        }

        let Some(start) = person.start_date else {
            let _ = checked_inc(&mut judged.undecided_joiners);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: "Joiner missing start date".to_owned(),
                    detail: format!(
                        "Person {} from {} has no HR start date, so joiner eligibility within the {lookback_days}-day lookback window cannot be verified.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        };

        if let Some(tokens) = exempt_tokens.as_deref() {
            if let Some(conflict) = person_exemption_field_conflict(person, tokens) {
                let _ = checked_inc(&mut judged.undecided_joiners);
                summary_undecided_count = summary_undecided_count.saturating_add(1);
                detail_items.push((
                    ScreeningPriority::Undecided,
                    field_conflict_observation(
                        format!("joiner-{idx}"),
                        "Joiner",
                        person,
                        &person_source,
                        start,
                        &conflict,
                        finished_at,
                    ),
                ));
                continue;
            }
            if person_is_exempt(person, tokens) {
                let _ = checked_inc(&mut judged.exempt);
                detail_items.push((
                    ScreeningPriority::Exempt,
                    Observation {
                        key: format!("joiner-{idx}"),
                        label: "Joiner exempt".to_owned(),
                        detail: format!(
                            "Person {} from {} (start {start}) is exempt under exempt_roles_or_countries.",
                            person.id, person_source
                        ),
                        source: SOURCE_LABEL.to_owned(),
                        observed_at: finished_at,
                    },
                ));
                continue;
            }
        }

        if match_key == ScreeningMatchKey::CandidateId
            && let Some(conflict) = person.field_conflict(FieldConflictKind::CandidateId)
        {
            let _ = checked_inc(&mut judged.undecided_joiners);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                field_conflict_observation(
                    format!("joiner-{idx}"),
                    "Joiner",
                    person,
                    &person_source,
                    start,
                    &conflict,
                    finished_at,
                ),
            ));
            continue;
        }

        let keys = person_match_keys(person, match_key);
        if keys.is_empty() {
            let _ = checked_inc(&mut judged.undecided_joiners);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: "Joiner missing match key".to_owned(),
                    detail: format!(
                        "Person {} from {} (start {start}) has no value for the configured match key.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        }

        let colliding_key = keys
            .primary
            .iter()
            .find(|key_value| hr_key_counts.get(key_value.as_str()).copied().unwrap_or(0) > 1)
            .or_else(|| {
                keys.raw_aliases.iter().find(|key_value| {
                    hr_key_counts.get(key_value.as_str()).copied().unwrap_or(0) > 1
                        && screening_by_key.contains_key(key_value.as_str())
                })
            });
        if let Some(colliding_key) = colliding_key {
            let _ = checked_inc(&mut judged.undecided_joiners);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: "Joiner match ambiguous".to_owned(),
                    detail: format!(
                        "Person {} from {} (start {start}) shares match key '{colliding_key}' with another HR record.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        }

        let display_key = keys.display_key();

        if let Some(conflict) = person.field_conflict(FieldConflictKind::Screening) {
            let _ = checked_inc(&mut judged.undecided_joiners);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                field_conflict_observation(
                    format!("joiner-{idx}"),
                    "Joiner",
                    person,
                    &person_source,
                    start,
                    &conflict,
                    finished_at,
                ),
            ));
            continue;
        }

        // Gather unique matching screening import rows across candidate keys.
        let mut matched_rows: Vec<&ScreeningRecord> = Vec::new();
        for key_value in keys.all_keys() {
            if let Some(indices) = screening_by_key.get(key_value) {
                for &rec_idx in indices {
                    matched_screening_indices.insert(rec_idx);
                    let rec = &screening_records[rec_idx];
                    if !matched_rows.iter().any(|existing| {
                        existing.record_id == rec.record_id
                            && existing.status == rec.status
                            && existing.outcome_category == rec.outcome_category
                            && existing.completed_on == rec.completed_on
                    }) {
                        matched_rows.push(rec);
                    }
                }
            }
        }

        let sanitized_hris_screening = match person.screening.as_ref() {
            Some(raw) => match sanitize_hris_screening(raw) {
                Some(sanitized) => Some(sanitized),
                None => {
                    let _ = checked_inc(&mut judged.undecided_joiners);
                    summary_undecided_count = summary_undecided_count.saturating_add(1);
                    detail_items.push((
                        ScreeningPriority::Undecided,
                        Observation {
                            key: format!("joiner-{idx}"),
                            label: "Joiner HRIS screening field invalid".to_owned(),
                            detail: format!(
                                "Person {} from {} (start {start}) has an invalid or disallowed HRIS screening field value and cannot be judged.",
                                person.id, person_source
                            ),
                            source: SOURCE_LABEL.to_owned(),
                            observed_at: finished_at,
                        },
                    ));
                    continue;
                }
            },
            None => {
                if person.sources.iter().any(|source| {
                    source
                        .screening
                        .as_ref()
                        .is_some_and(|raw| sanitize_hris_screening(raw).is_none())
                }) {
                    let _ = checked_inc(&mut judged.undecided_joiners);
                    summary_undecided_count = summary_undecided_count.saturating_add(1);
                    detail_items.push((
                        ScreeningPriority::Undecided,
                        Observation {
                            key: format!("joiner-{idx}"),
                            label: "Joiner HRIS screening field invalid".to_owned(),
                            detail: format!(
                                "Person {} from {} (start {start}) has an invalid or disallowed HRIS screening field value and cannot be judged.",
                                person.id, person_source
                            ),
                            source: SOURCE_LABEL.to_owned(),
                            observed_at: finished_at,
                        },
                    ));
                    continue;
                }
                None
            }
        };

        let hris_fallback = if matched_rows.is_empty() {
            sanitized_hris_screening
                .as_ref()
                .map(|hris| ScreeningRecord {
                    work_email: normalized_lower(person.work_email.as_deref()),
                    candidate_id: person.candidate_id.clone(),
                    person_id: Some(person.id.clone()),
                    record_id: hris.record_id.clone(),
                    status: hris.status,
                    outcome_category: hris.outcome_category.clone(),
                    completed_on: hris.completed_on,
                })
        } else {
            None
        };

        let resolved: Option<&ScreeningRecord> = if matched_rows.len() > 1 {
            let _ = checked_inc(&mut judged.undecided_joiners);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: "Joiner screening ambiguous".to_owned(),
                    detail: format!(
                        "Person {} from {} (start {start}, key {display_key}) matched {} distinct screening records.",
                        person.id,
                        person_source,
                        matched_rows.len()
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        } else if let Some(only) = matched_rows.first().copied() {
            if let Some(hris) = sanitized_hris_screening.as_ref() {
                let import_key = (
                    only.status,
                    normalized_lower(only.outcome_category.as_deref()),
                    only.completed_on,
                );
                let hris_key = (
                    hris.status,
                    hris.outcome_category.clone(),
                    hris.completed_on,
                );
                if import_key != hris_key {
                    let _ = checked_inc(&mut judged.undecided_joiners);
                    summary_undecided_count = summary_undecided_count.saturating_add(1);
                    detail_items.push((
                        ScreeningPriority::Undecided,
                        Observation {
                            key: format!("joiner-{idx}"),
                            label: "Joiner screening conflict between HRIS and import".to_owned(),
                            detail: format!(
                                "Person {} from {} (start {start}, key {display_key}) has conflicting screening records between HRIS fields and {screening_source_label}.",
                                person.id, person_source
                            ),
                            source: SOURCE_LABEL.to_owned(),
                            observed_at: finished_at,
                        },
                    ));
                    continue;
                }
            }
            Some(only)
        } else {
            hris_fallback.as_ref()
        };

        let Some(rec) = resolved else {
            let _ = checked_inc(&mut judged.unmatched_joiners);
            detail_items.push((
                ScreeningPriority::Failed,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: "Joiner missing screening".to_owned(),
                    detail: format!(
                        "Person {} from {} (start {start}, key {display_key}) matched no pre-employment screening record.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        };

        let check_ref = rec.record_id.as_deref().unwrap_or("unnumbered");
        match rec.status {
            ScreeningStatus::Pending => {
                let days_past =
                    u32::try_from(today.signed_duration_since(start).num_days()).unwrap_or(0);
                let _ = checked_inc(&mut judged.pending_count);
                update_max(&mut judged.max_pending_days_past_start, days_past);
                let (priority, label, detail) = match tolerance {
                    Some(tol) if days_past > u32::from(tol) => {
                        failed_count = failed_count.saturating_add(1);
                        (
                            ScreeningPriority::Failed,
                            "Joiner screening pending past tolerance",
                            format!(
                                "Person {} from {} (start {start}, screening {check_ref}) is still pending {days_past} days after start (tolerance {tol} days).",
                                person.id, person_source
                            ),
                        )
                    }
                    Some(tol) => {
                        summary_undecided_count = summary_undecided_count.saturating_add(1);
                        (
                            ScreeningPriority::Undecided,
                            "Joiner screening pending within tolerance",
                            format!(
                                "Person {} from {} (start {start}, screening {check_ref}) is pending ({days_past} days after start; tolerance {tol} days).",
                                person.id, person_source
                            ),
                        )
                    }
                    None => {
                        summary_undecided_count = summary_undecided_count.saturating_add(1);
                        (
                            ScreeningPriority::Undecided,
                            "Joiner screening pending",
                            format!(
                                "Person {} from {} (start {start}, screening {check_ref}) is pending ({days_past} days after start; start-date tolerance is not set).",
                                person.id, person_source
                            ),
                        )
                    }
                };
                detail_items.push((
                    priority,
                    Observation {
                        key: format!("joiner-{idx}"),
                        label: label.to_owned(),
                        detail,
                        source: SOURCE_LABEL.to_owned(),
                        observed_at: finished_at,
                    },
                ));
            }
            ScreeningStatus::Completed => {
                let (Some(completed_on), Some(outcome)) = (
                    rec.completed_on,
                    normalized_lower(rec.outcome_category.as_deref()),
                ) else {
                    let _ = checked_inc(&mut judged.undecided_joiners);
                    summary_undecided_count = summary_undecided_count.saturating_add(1);
                    detail_items.push((
                        ScreeningPriority::Undecided,
                        Observation {
                            key: format!("joiner-{idx}"),
                            label: "Joiner screening incomplete fields".to_owned(),
                            detail: format!(
                                "Person {} from {} (start {start}, screening {check_ref}) has a completed screening missing completion date or outcome category.",
                                person.id, person_source
                            ),
                            source: SOURCE_LABEL.to_owned(),
                            observed_at: finished_at,
                        },
                    ));
                    continue;
                };
                if completed_on > today {
                    let _ = checked_inc(&mut judged.undecided_joiners);
                    summary_undecided_count = summary_undecided_count.saturating_add(1);
                    detail_items.push((
                        ScreeningPriority::Undecided,
                        Observation {
                            key: format!("joiner-{idx}"),
                            label: "Joiner screening has future completion date".to_owned(),
                            detail: format!(
                                "Person {} from {} (start {start}, screening {check_ref}) has a screening completion date ({completed_on}) after the run date ({today}) and cannot be judged.",
                                person.id, person_source
                            ),
                            source: SOURCE_LABEL.to_owned(),
                            observed_at: finished_at,
                        },
                    ));
                    continue;
                }
                let days_between = completed_on.signed_duration_since(start).num_days();
                let days_late = if days_between <= 0 {
                    0
                } else {
                    u32::try_from(days_between).unwrap_or(u32::MAX)
                };

                let (priority, label, detail) = match &accepted_outcomes {
                    None => {
                        let _ = checked_inc(&mut judged.completed_unclassified_count);
                        update_max(&mut judged.max_completed_unclassified_days_late, days_late);
                        match tolerance {
                            Some(tol) if days_late > u32::from(tol) => {
                                failed_count = failed_count.saturating_add(1);
                                (
                                    ScreeningPriority::Failed,
                                    "Joiner screening completed late",
                                    format!(
                                        "Person {} from {} (start {start}, screening {check_ref}) completed on {completed_on} ({days_late} days after start, exceeding {tol}-day tolerance) with outcome '{outcome}'; accepted outcomes are not set.",
                                        person.id, person_source
                                    ),
                                )
                            }
                            _ => {
                                summary_undecided_count = summary_undecided_count.saturating_add(1);
                                (
                                    ScreeningPriority::Undecided,
                                    "Joiner screening waiting on accepted outcomes",
                                    format!(
                                        "Person {} from {} (start {start}, screening {check_ref}) completed on {completed_on} with outcome '{outcome}' ({days_between} days vs start); accepted outcomes are not set.",
                                        person.id, person_source
                                    ),
                                )
                            }
                        }
                    }
                    Some(accepted) if !accepted.contains(&outcome) => {
                        let _ = checked_inc(&mut judged.completed_rejected_count);
                        failed_count = failed_count.saturating_add(1);
                        (
                            ScreeningPriority::Failed,
                            "Joiner screening outcome rejected",
                            format!(
                                "Person {} from {} (start {start}, screening {check_ref}) completed on {completed_on} with unaccepted outcome '{outcome}' ({days_between} days vs start).",
                                person.id, person_source
                            ),
                        )
                    }
                    Some(_) => {
                        let _ = checked_inc(&mut judged.completed_accepted_count);
                        update_max(&mut judged.max_completed_accepted_days_late, days_late);
                        if days_late == 0 {
                            passed_count = passed_count.saturating_add(1);
                            (
                                ScreeningPriority::Passed,
                                "Joiner screening completed on time",
                                format!(
                                    "Person {} from {} (start {start}, screening {check_ref}) completed on {completed_on} with accepted outcome '{outcome}' ({days_between} days vs start).",
                                    person.id, person_source
                                ),
                            )
                        } else {
                            match tolerance {
                                None => {
                                    summary_undecided_count =
                                        summary_undecided_count.saturating_add(1);
                                    (
                                        ScreeningPriority::Undecided,
                                        "Joiner screening waiting on tolerance",
                                        format!(
                                            "Person {} from {} (start {start}, screening {check_ref}) completed on {completed_on} ({days_late} days after start) with accepted outcome '{outcome}'; start-date tolerance is not set.",
                                            person.id, person_source
                                        ),
                                    )
                                }
                                Some(tol) if days_late <= u32::from(tol) => {
                                    passed_count = passed_count.saturating_add(1);
                                    (
                                        ScreeningPriority::Passed,
                                        "Joiner screening completed within tolerance",
                                        format!(
                                            "Person {} from {} (start {start}, screening {check_ref}) completed on {completed_on} ({days_late} days after start, within {tol}-day tolerance) with accepted outcome '{outcome}'.",
                                            person.id, person_source
                                        ),
                                    )
                                }
                                Some(tol) => {
                                    failed_count = failed_count.saturating_add(1);
                                    (
                                        ScreeningPriority::Failed,
                                        "Joiner screening completed late",
                                        format!(
                                            "Person {} from {} (start {start}, screening {check_ref}) completed on {completed_on} ({days_late} days after start, exceeding {tol}-day tolerance) with outcome '{outcome}'.",
                                            person.id, person_source
                                        ),
                                    )
                                }
                            }
                        }
                    }
                };
                detail_items.push((
                    priority,
                    Observation {
                        key: format!("joiner-{idx}"),
                        label: label.to_owned(),
                        detail,
                        source: SOURCE_LABEL.to_owned(),
                        observed_at: finished_at,
                    },
                ));
            }
            ScreeningStatus::Unknown => {
                let _ = checked_inc(&mut judged.undecided_joiners);
                summary_undecided_count = summary_undecided_count.saturating_add(1);
                detail_items.push((
                    ScreeningPriority::Undecided,
                    Observation {
                        key: format!("joiner-{idx}"),
                        label: "Joiner screening unknown status".to_owned(),
                        detail: format!(
                            "Person {} from {} (start {start}, screening {check_ref}) has an unrecognized screening status.",
                            person.id, person_source
                        ),
                        source: SOURCE_LABEL.to_owned(),
                        observed_at: finished_at,
                    },
                ));
            }
        }
    }

    if let Some(accepted) = &accepted_outcomes
        && (judged.completed_accepted_count > 0 || judged.completed_rejected_count > 0)
    {
        judged.accepted_outcomes_sha256 = Some(accepted_outcomes_digest(accepted));
    }

    // Also identify unmatched screening rows (rows matching no HR person on the roster).
    let mut unmatched_import_count = 0usize;
    for (rec_idx, record) in screening_records.iter().enumerate() {
        let matched_any_hr = screening_record_key(record, match_key)
            .is_some_and(|key_value| hr_known_keys.contains(&key_value))
            || matched_screening_indices.contains(&rec_idx);
        if !matched_any_hr {
            let key_display = screening_record_key(record, match_key)
                .unwrap_or_else(|| "no match key".to_owned());
            let ref_display = record.record_id.as_deref().unwrap_or("unnumbered");
            detail_items.push((
                ScreeningPriority::UnmatchedImport,
                Observation {
                    key: format!("unmatched-screening-{unmatched_import_count}"),
                    label: "Unmatched screening record".to_owned(),
                    detail: format!(
                        "Screening record {ref_display} (key {key_display}) matched no person on the {hr_source_label} roster."
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            unmatched_import_count += 1;
        }
    }

    // Add HR conflict observations at high priority.
    let conflict_obs = hr_roster::conflict_observations(&recorded.roster.conflicts, finished_at);
    for obs in conflict_obs {
        detail_items.push((ScreeningPriority::Undecided, obs));
    }

    detail_items.sort_by(|a, b| (a.0, &a.1.key).cmp(&(b.0, &b.1.key)));

    let (outcome, blocking) = judged
        .decide(settings)
        .unwrap_or((Outcome::InsufficientEvidence, Vec::new()));
    let coverage = if blocking.is_empty() {
        Coverage::complete()
    } else {
        Coverage::complete().and(true, CoverageReason::SettingNotSet)
    };

    let mut base_facts = vec![Observation {
        key: "summary".to_owned(),
        label: "Pre-employment screening summary".to_owned(),
        detail: format!(
            "Checked {} joiner(s) from {hr_source_label} against {screening_source_label} (lookback {lookback_days} days): {passed_count} passed, {failed_count} failed, {} unmatched joiner(s), {summary_undecided_count} undecided, {} exempt, {} HR conflict(s), {unmatched_import_count} unmatched screening record(s).",
            judged.in_scope, judged.unmatched_joiners, judged.exempt, judged.conflicts,
        ),
        source: SOURCE_LABEL.to_owned(),
        observed_at: finished_at,
    }];
    if let Some(limit) = max_unmatched
        && judged.unmatched_joiners > limit
    {
        base_facts.push(Observation {
            key: "evidence-gap-unmatched".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: format!(
                "{} joiner(s) matched no screening record, exceeding the configured maximum unmatched limit of {limit}.",
                judged.unmatched_joiners,
            ),
            source: SOURCE_LABEL.to_owned(),
            observed_at: finished_at,
        });
    }
    for &key in &blocking {
        if let Some(param) = BACKGROUND_CHECK_PARAMS.iter().find(|p| p.key == key) {
            base_facts.push(missing_setting_observation(param, finished_at));
        }
    }

    let judged_json = serde_json::to_value(&judged).unwrap_or_default();
    let description = format!(
        "Pre-employment screening join for {} in-scope joiner(s) from {hr_source_label}.",
        judged.in_scope
    );

    fit_within_export(workspace_id, detail_items.len(), |kept| {
        let mut observations = base_facts.clone();
        observations.extend(detail_items[..kept].iter().map(|(_, obs)| obs.clone()));
        if kept < detail_items.len() {
            observations.push(unlisted_items_fact(
                "unlisted-screening-items",
                detail_items.len() - kept,
                "joiner or screening items are",
                finished_at,
            ));
        }
        let result = CheckResult::new(
            collection(
                BACKGROUND_CHECK_BEFORE_START,
                coverage.clone(),
                started_at,
                finished_at,
                as_of,
            ),
            outcome,
            observations,
            description.clone(),
        )
        .with_settings(settings.clone())
        .with_judged(judged_json.clone());
        if blocking.is_empty() {
            result
        } else {
            result.with_blocking_settings(blocking.clone())
        }
    })
}

// ---------------------------------------------------------------------------
// Rule 2: people-joins-training-completed-on-hire
// ---------------------------------------------------------------------------

/// Compact zero-PII O(1) judged inputs recorded on `people-joins-training-completed-on-hire@1`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrainingOnHireJudgedInputs {
    pub evaluated: bool,
    pub in_scope: u32,
    pub exempt: u32,
    pub completed_only_dated_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_completed_only_dated_days_after: Option<u32>,
    /// Dated + undated completions preserved for replay under mutated `training_due_days`.
    pub completed_also_undated_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_completed_also_undated_days_after: Option<u32>,
    pub incomplete_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_incomplete_days_since_start: Option<u32>,
    pub explicit_past_due: u32,
    /// Joiners with no record whose `days_since_start <= due_days` (or all no-record joiners when
    /// `due_days` is unset).
    pub no_record_not_due_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_no_record_not_due_days: Option<u32>,
    /// Joiners with no record whose `days_since_start > due_days` (0 when `due_days` is unset).
    pub no_record_past_due_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_no_record_past_due_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_no_record_past_due_days: Option<u32>,
    pub undecided_joiners: u32,
    pub conflicts: u32,
}

impl TrainingOnHireJudgedInputs {
    fn unevaluated() -> Self {
        Self::default()
    }

    fn consistent(&self) -> bool {
        if !self.evaluated {
            return self.in_scope == 0
                && self.exempt == 0
                && self.completed_only_dated_count == 0
                && self.max_completed_only_dated_days_after.is_none()
                && self.completed_also_undated_count == 0
                && self.max_completed_also_undated_days_after.is_none()
                && self.incomplete_count == 0
                && self.max_incomplete_days_since_start.is_none()
                && self.explicit_past_due == 0
                && self.no_record_not_due_count == 0
                && self.max_no_record_not_due_days.is_none()
                && self.no_record_past_due_count == 0
                && self.min_no_record_past_due_days.is_none()
                && self.max_no_record_past_due_days.is_none()
                && self.undecided_joiners == 0
                && self.conflicts == 0;
        }
        if (self.completed_only_dated_count > 0)
            != self.max_completed_only_dated_days_after.is_some()
            || (self.completed_also_undated_count > 0)
                != self.max_completed_also_undated_days_after.is_some()
            || (self.incomplete_count > 0) != self.max_incomplete_days_since_start.is_some()
            || (self.no_record_not_due_count > 0) != self.max_no_record_not_due_days.is_some()
            || (self.no_record_past_due_count > 0) != self.min_no_record_past_due_days.is_some()
            || (self.no_record_past_due_count > 0) != self.max_no_record_past_due_days.is_some()
        {
            return false;
        }
        if let (Some(min_days), Some(max_days)) = (
            self.min_no_record_past_due_days,
            self.max_no_record_past_due_days,
        ) {
            if min_days > max_days {
                return false;
            }
            if self.no_record_past_due_count == 1 && min_days != max_days {
                return false;
            }
        }
        let total = self
            .exempt
            .checked_add(self.completed_only_dated_count)
            .and_then(|v| v.checked_add(self.completed_also_undated_count))
            .and_then(|v| v.checked_add(self.incomplete_count))
            .and_then(|v| v.checked_add(self.explicit_past_due))
            .and_then(|v| v.checked_add(self.no_record_not_due_count))
            .and_then(|v| v.checked_add(self.no_record_past_due_count))
            .and_then(|v| v.checked_add(self.undecided_joiners));
        total == Some(self.in_scope)
    }

    fn decide(&self, settings: &Settings) -> Option<(Outcome, Vec<&'static str>)> {
        if !self.consistent() {
            return None;
        }
        if !self.evaluated {
            return Some((Outcome::InsufficientEvidence, Vec::new()));
        }
        let lookback = settings.days(LOOKBACK_DAYS.key).filter(|&d| d >= 1)?;
        let _selected_content = settings.names(SELECTED_TRAINING_CONTENT.key)?;
        if self.exempt > 0 && !has_non_empty_exempt_tokens(settings) {
            return None;
        }
        let max_days = u32::from(lookback);
        if self
            .max_completed_only_dated_days_after
            .is_some_and(|days| days > max_days)
            || self
                .max_completed_also_undated_days_after
                .is_some_and(|days| days > max_days)
            || self
                .max_incomplete_days_since_start
                .is_some_and(|days| days > max_days)
            || self
                .max_no_record_not_due_days
                .is_some_and(|days| days > max_days)
            || self
                .max_no_record_past_due_days
                .is_some_and(|days| days > max_days)
        {
            return None;
        }

        let due_days = settings.days(TRAINING_DUE_DAYS.key);
        match due_days {
            None => {
                if self.no_record_past_due_count > 0 {
                    return None;
                }
            }
            Some(due) => {
                let due_u32 = u32::from(due);
                if self
                    .max_no_record_not_due_days
                    .is_some_and(|days| days > due_u32)
                    || self
                        .min_no_record_past_due_days
                        .is_some_and(|days| days <= due_u32)
                {
                    return None;
                }
            }
        }

        let non_exempt = self.in_scope.checked_sub(self.exempt)?;
        if non_exempt == 0 {
            return if self.conflicts > 0 {
                Some((Outcome::InsufficientEvidence, Vec::new()))
            } else {
                Some((Outcome::NotApplicable, Vec::new()))
            };
        }

        let exempt_set = settings.names(EXEMPT_ROLES_OR_COUNTRIES.key);
        let max_unmatched = settings.count(MAX_UNMATCHED_RECORDS.key);

        let unmatched_joiners = self.no_record_past_due_count;
        if max_unmatched.is_some_and(|limit| unmatched_joiners > limit) {
            return Some((Outcome::InsufficientEvidence, Vec::new()));
        }
        let unmatched_blocks = unmatched_joiners > 0 && max_unmatched.is_none();
        let no_record_could_exceed_unmatched = due_days.is_none()
            && self.no_record_not_due_count > 0
            && max_unmatched.is_none_or(|limit| self.no_record_not_due_count > limit);

        let needs_due_days = due_days.is_none()
            && (self
                .max_completed_only_dated_days_after
                .is_some_and(|days| days > 0)
                || self
                    .max_completed_also_undated_days_after
                    .is_some_and(|days| days > 0)
                || self.incomplete_count > 0
                || self.no_record_not_due_count > 0);
        let has_failure = self.explicit_past_due > 0
            || due_days.is_some_and(|due| {
                self.max_completed_only_dated_days_after
                    .is_some_and(|days| days > u32::from(due))
                    || self
                        .max_incomplete_days_since_start
                        .is_some_and(|days| days > u32::from(due))
            })
            || (unmatched_joiners > 0
                && max_unmatched.is_some_and(|limit| unmatched_joiners <= limit));
        let has_undecided = self.undecided_joiners > 0
            || self.conflicts > 0
            || due_days.is_some_and(|due| {
                self.max_completed_also_undated_days_after
                    .is_some_and(|days| days > u32::from(due))
            });

        if exempt_set.is_some()
            && !unmatched_blocks
            && !no_record_could_exceed_unmatched
            && has_failure
        {
            return Some((Outcome::Failed, Vec::new()));
        }

        let mut blocking = Vec::new();
        if needs_due_days {
            blocking.push(TRAINING_DUE_DAYS.key);
        }
        if exempt_set.is_none() && has_failure {
            blocking.push(EXEMPT_ROLES_OR_COUNTRIES.key);
        }
        if unmatched_blocks {
            blocking.push(MAX_UNMATCHED_RECORDS.key);
        }

        if !blocking.is_empty() {
            Some((Outcome::InsufficientEvidence, blocking))
        } else if has_undecided {
            Some((Outcome::InsufficientEvidence, Vec::new()))
        } else {
            Some((Outcome::Passed, Vec::new()))
        }
    }
}

fn judge_training_on_hire(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(TRAINING_ON_HIRE_PARAMS) {
        return None;
    }
    let inputs: TrainingOnHireJudgedInputs = serde_json::from_value(judged.judged.clone()).ok()?;
    let (outcome, blocking) = inputs.decide(&judged.settings)?;
    if (!inputs.evaluated || !blocking.is_empty())
        && judged.coverage_state() == Some(CoverageState::Complete)
    {
        return None;
    }
    Some(outcome)
}

#[derive(Clone, Debug)]
struct NormalizedTrainingRow {
    work_email: String,
    record_id: Option<String>,
    content_name: Option<String>,
    status: TrainingStatus,
    completed_on: Option<NaiveDate>,
}

impl From<&TrainingImportRecord> for NormalizedTrainingRow {
    fn from(record: &TrainingImportRecord) -> Self {
        Self {
            work_email: record.work_email.trim().to_ascii_lowercase(),
            record_id: record.record_id.clone(),
            content_name: record.content_name.clone(),
            status: record.status,
            completed_on: record.completed_on,
        }
    }
}

impl From<&TrainingRecord> for NormalizedTrainingRow {
    fn from(record: &TrainingRecord) -> Self {
        Self {
            work_email: record.work_email.trim().to_ascii_lowercase(),
            record_id: Some(record.record_id.clone()),
            content_name: record.content_name.clone(),
            status: record.status,
            completed_on: record.completed_on,
        }
    }
}

fn matches_selected_content(record: &NormalizedTrainingRow, selected: &BTreeSet<String>) -> bool {
    if selected.is_empty() {
        return true;
    }
    normalized_lower(record.content_name.as_deref()).is_some_and(|name| selected.contains(&name))
}

/// Evaluates `people-joins-training-completed-on-hire@1`.
pub fn evaluate_training_on_hire(
    workspace_id: &str,
    roster: Option<&RecordedRoster>,
    training_import: &ImportState<TrainingImportRecord>,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let as_of = roster
        .map(|recorded| recorded.roster.as_of)
        .unwrap_or(finished_at);
    let build_unevaluated = |coverage: Coverage,
                             blocking: Vec<&'static str>,
                             observations: Vec<Observation>,
                             description: String| {
        let result = CheckResult::new(
            collection(
                TRAINING_COMPLETED_ON_HIRE,
                coverage,
                started_at,
                finished_at,
                as_of,
            ),
            Outcome::InsufficientEvidence,
            observations,
            description,
        )
        .with_settings(settings.clone())
        .with_judged(
            serde_json::to_value(TrainingOnHireJudgedInputs::unevaluated()).unwrap_or_default(),
        );
        if blocking.is_empty() {
            result
        } else {
            result.with_blocking_settings(blocking)
        }
    };

    // 1. Check HR roster and training import availability.
    if let Some(detail) = roster_unavailable_detail(roster) {
        let obs = vec![Observation {
            key: "evidence-gap-roster".to_owned(),
            label: "Evidence gap".to_owned(),
            detail,
            source: SOURCE_LABEL.to_owned(),
            observed_at: finished_at,
        }];
        return build_unevaluated(
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            Vec::new(),
            obs,
            "Onboarding training could not be judged because no complete HR people roster is available."
                .to_owned(),
        );
    }
    let recorded = roster.expect("checked above");
    let hr_source_label = recorded.roster.source_label(recorded.provider);

    let (training_records, training_source_label): (Vec<NormalizedTrainingRow>, String) =
        match training_import {
            ImportState::Complete {
                source_name,
                records,
                ..
            } if !records.is_empty() => (
                records.iter().map(NormalizedTrainingRow::from).collect(),
                source_name.clone(),
            ),
            ImportState::Complete { source_name, .. } => {
                let obs = vec![Observation {
                    key: "evidence-gap-training".to_owned(),
                    label: "Evidence gap".to_owned(),
                    detail: format!(
                        "The training import '{source_name}' contains no training completion records."
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                }];
                return build_unevaluated(
                    Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                    Vec::new(),
                    obs,
                    "Onboarding training could not be judged because the training export is empty."
                        .to_owned(),
                );
            }
            ImportState::Incomplete { source_name, .. } => {
                let obs = vec![Observation {
                    key: "evidence-gap-training".to_owned(),
                    label: "Evidence gap".to_owned(),
                    detail: format!(
                        "The latest training import '{source_name}' was marked incomplete, so onboarding training cannot pass."
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                }];
                return build_unevaluated(
                    Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                    Vec::new(),
                    obs,
                    "Onboarding training could not be judged because the training import is incomplete."
                        .to_owned(),
                );
            }
            ImportState::Unparseable { source_name } => {
                let obs = vec![Observation {
                    key: "evidence-gap-training".to_owned(),
                    label: "Evidence gap".to_owned(),
                    detail: format!(
                        "The training import '{source_name}' could not be parsed cleanly, so onboarding training cannot be judged."
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                }];
                return build_unevaluated(
                    Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                    Vec::new(),
                    obs,
                    "Onboarding training could not be judged because the training file could not be parsed."
                        .to_owned(),
                );
            }
            ImportState::Missing => {
                let obs = vec![Observation {
                    key: "evidence-gap-training".to_owned(),
                    label: "Evidence gap".to_owned(),
                    detail: "No training completion export is recorded for this workspace. Upload a KnowBe4 CSV export or HR training export and run this check again."
                        .to_owned(),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                }];
                return build_unevaluated(
                    Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                    Vec::new(),
                    obs,
                    "Onboarding training could not be judged because no training export is recorded."
                        .to_owned(),
                );
            }
        };

    // 2. Check upfront required settings (lookback_days, selected_training_content).
    let lookback_days = settings.days(LOOKBACK_DAYS.key).filter(|&d| d >= 1);
    let selected_content = settings.names(SELECTED_TRAINING_CONTENT.key);
    let mut missing_upfront = Vec::new();
    let mut missing_obs = Vec::new();
    if lookback_days.is_none() {
        missing_upfront.push(LOOKBACK_DAYS.key);
        missing_obs.push(missing_setting_observation(&LOOKBACK_DAYS, finished_at));
    }
    if selected_content.is_none() {
        missing_upfront.push(SELECTED_TRAINING_CONTENT.key);
        missing_obs.push(missing_setting_observation(
            &SELECTED_TRAINING_CONTENT,
            finished_at,
        ));
    }
    if !missing_upfront.is_empty() {
        return build_unevaluated(
            Coverage::complete().and(true, CoverageReason::SettingNotSet),
            missing_upfront,
            missing_obs,
            "Onboarding training requires joiner lookback days and selected training content to be set."
                .to_owned(),
        );
    }
    let lookback_days = lookback_days.expect("checked above");
    let selected_content: BTreeSet<String> = selected_content
        .expect("checked above")
        .into_iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect();

    let today = finished_at.date_naive();
    let Some(cutoff) = today.checked_sub_days(Days::new(u64::from(lookback_days))) else {
        let obs = vec![Observation {
            key: "evidence-gap-window".to_owned(),
            label: "Evidence gap".to_owned(),
            detail:
                "The configured joiner lookback window precedes the representable calendar range."
                    .to_owned(),
            source: SOURCE_LABEL.to_owned(),
            observed_at: finished_at,
        }];
        return build_unevaluated(
            Coverage::interrupted(true, CoverageReason::SourceUnavailable),
            Vec::new(),
            obs,
            "Onboarding training could not compute the joiner lookback window.".to_owned(),
        );
    };

    let due_days = settings.days(TRAINING_DUE_DAYS.key);
    let exempt_tokens = settings.names(EXEMPT_ROLES_OR_COUNTRIES.key);
    let max_unmatched = settings.count(MAX_UNMATCHED_RECORDS.key);

    let mut hr_email_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut hr_all_emails: BTreeSet<String> = BTreeSet::new();
    for person in &recorded.roster.people {
        if let Some(email) = normalized_lower(person.work_email.as_deref()) {
            *hr_email_counts.entry(email.clone()).or_default() += 1;
            hr_all_emails.insert(email);
        }
    }
    for conflict in &recorded.roster.conflicts {
        if let Some(email) = normalized_lower(Some(conflict.work_email.as_str())) {
            hr_all_emails.insert(email);
        }
    }

    let mut training_by_email: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, row) in training_records.iter().enumerate() {
        training_by_email
            .entry(row.work_email.clone())
            .or_default()
            .push(idx);
    }

    let mut joiners: Vec<&Person> = recorded
        .roster
        .people
        .iter()
        .filter(|person| match person.start_date {
            Some(start) => cutoff <= start && start <= today,
            None => match person.status {
                Status::Active | Status::Other => true,
                Status::Leaver => person.end_date.is_none_or(|end| end >= cutoff),
                Status::NotStarted => false,
            },
        })
        .collect();
    joiners.sort_by(|a, b| (a.start_date, &a.id).cmp(&(b.start_date, &b.id)));

    let mut judged = TrainingOnHireJudgedInputs {
        evaluated: true,
        conflicts: u32::try_from(recorded.roster.conflicts.len()).unwrap_or(u32::MAX),
        ..TrainingOnHireJudgedInputs::default()
    };
    let mut passed_count = 0u32;
    let mut not_due_count = 0u32;
    let mut failed_count = 0u32;
    let mut summary_undecided_count = 0u32;
    let mut detail_items: Vec<(ScreeningPriority, Observation)> = Vec::new();

    for (idx, person) in joiners.iter().enumerate() {
        let _ = checked_inc(&mut judged.in_scope);
        let person_source = person.source_label(recorded.provider);

        if person.status == Status::Other {
            let _ = checked_inc(&mut judged.undecided_joiners);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: "Joiner undecided (unmapped HR status)".to_owned(),
                    detail: format!(
                        "Person {} from {} has unmapped HR status '{}' and cannot be judged.",
                        person.id, person_source, person.source_status
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        }

        let Some(start) = person.start_date else {
            let _ = checked_inc(&mut judged.undecided_joiners);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: "Joiner missing start date".to_owned(),
                    detail: format!(
                        "Person {} from {} has no HR start date, so joiner eligibility within the {lookback_days}-day lookback window cannot be verified.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        };

        if let Some(tokens) = exempt_tokens.as_deref() {
            if let Some(conflict) = person_exemption_field_conflict(person, tokens) {
                let _ = checked_inc(&mut judged.undecided_joiners);
                summary_undecided_count = summary_undecided_count.saturating_add(1);
                detail_items.push((
                    ScreeningPriority::Undecided,
                    field_conflict_observation(
                        format!("joiner-{idx}"),
                        "Joiner",
                        person,
                        &person_source,
                        start,
                        &conflict,
                        finished_at,
                    ),
                ));
                continue;
            }
            if person_is_exempt(person, tokens) {
                let _ = checked_inc(&mut judged.exempt);
                detail_items.push((
                    ScreeningPriority::Exempt,
                    Observation {
                        key: format!("joiner-{idx}"),
                        label: "Joiner exempt".to_owned(),
                        detail: format!(
                            "Person {} from {} (start {start}) is exempt under exempt_roles_or_countries.",
                            person.id, person_source
                        ),
                        source: SOURCE_LABEL.to_owned(),
                        observed_at: finished_at,
                    },
                ));
                continue;
            }
        }

        let Some(email) = normalized_lower(person.work_email.as_deref()) else {
            let _ = checked_inc(&mut judged.undecided_joiners);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: "Joiner missing work email".to_owned(),
                    detail: format!(
                        "Person {} from {} (start {start}) has no work email address.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        };

        if hr_email_counts.get(&email).copied().unwrap_or(0) > 1 {
            let _ = checked_inc(&mut judged.undecided_joiners);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: "Joiner email ambiguous".to_owned(),
                    detail: format!(
                        "Person {} from {} (start {start}, {email}) shares a work email with another HR record.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        }

        let qualifying: Vec<&NormalizedTrainingRow> = training_by_email
            .get(&email)
            .into_iter()
            .flatten()
            .map(|&row_idx| &training_records[row_idx])
            .filter(|row| {
                row.status != TrainingStatus::Cancelled
                    && matches_selected_content(row, &selected_content)
            })
            .collect();

        let days_since_start =
            u32::try_from(today.signed_duration_since(start).num_days()).unwrap_or(0);

        if qualifying
            .iter()
            .any(|row| row.status == TrainingStatus::PastDue)
        {
            let _ = checked_inc(&mut judged.explicit_past_due);
            failed_count = failed_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Failed,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: "Joiner training past due".to_owned(),
                    detail: format!(
                        "Person {} from {} (start {start}, {email}) has an explicit past-due training enrolment.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        }

        if qualifying
            .iter()
            .any(|row| row.status == TrainingStatus::Unknown)
        {
            let _ = checked_inc(&mut judged.undecided_joiners);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: "Joiner training status unknown".to_owned(),
                    detail: format!(
                        "Person {} from {} (start {start}, {email}) has a training record with an unrecognized status.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        }

        if qualifying.iter().any(|row| {
            row.status == TrainingStatus::Completed && row.completed_on.is_some_and(|d| d > today)
        }) {
            let _ = checked_inc(&mut judged.undecided_joiners);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: "Joiner training has future completion date".to_owned(),
                    detail: format!(
                        "Person {} from {} (start {start}, {email}) has a training completion date after the run date ({today}) and cannot be judged.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        }

        let has_incomplete = qualifying
            .iter()
            .any(|row| row.status == TrainingStatus::Incomplete);
        let completed_rows: Vec<&NormalizedTrainingRow> = qualifying
            .iter()
            .copied()
            .filter(|row| {
                row.status == TrainingStatus::Completed
                    && row.completed_on.is_none_or(|d| d >= start)
            })
            .collect();

        if has_incomplete {
            let _ = checked_inc(&mut judged.incomplete_count);
            update_max(
                &mut judged.max_incomplete_days_since_start,
                days_since_start,
            );
            let (priority, label, detail) = match due_days {
                None => {
                    summary_undecided_count = summary_undecided_count.saturating_add(1);
                    (
                        ScreeningPriority::Undecided,
                        "Joiner waiting on training due days",
                        format!(
                            "Person {} from {} (start {start}, {email}) has an incomplete training enrolment ({days_since_start} days since start); onboarding training due days is not set.",
                            person.id, person_source
                        ),
                    )
                }
                Some(due) if days_since_start <= u32::from(due) => {
                    not_due_count = not_due_count.saturating_add(1);
                    (
                        ScreeningPriority::Passed,
                        "Joiner training not due yet",
                        format!(
                            "Person {} from {} (start {start}, {email}) has an in-progress enrolment ({days_since_start} days since start, within {due}-day due window).",
                            person.id, person_source
                        ),
                    )
                }
                Some(due) => {
                    failed_count = failed_count.saturating_add(1);
                    (
                        ScreeningPriority::Failed,
                        "Joiner training incomplete past due",
                        format!(
                            "Person {} from {} (start {start}, {email}) still has incomplete training {days_since_start} days after start (due within {due} days).",
                            person.id, person_source
                        ),
                    )
                }
            };
            detail_items.push((
                priority,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: label.to_owned(),
                    detail,
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
        } else if completed_rows.is_empty() {
            let (priority, label, detail) = match due_days {
                None => {
                    let _ = checked_inc(&mut judged.no_record_not_due_count);
                    update_max(&mut judged.max_no_record_not_due_days, days_since_start);
                    summary_undecided_count = summary_undecided_count.saturating_add(1);
                    (
                        ScreeningPriority::Undecided,
                        "Joiner waiting on training due days",
                        format!(
                            "Person {} from {} (start {start}, {email}) has no qualifying training record; onboarding training due days is not set.",
                            person.id, person_source
                        ),
                    )
                }
                Some(due) if days_since_start <= u32::from(due) => {
                    let _ = checked_inc(&mut judged.no_record_not_due_count);
                    update_max(&mut judged.max_no_record_not_due_days, days_since_start);
                    not_due_count = not_due_count.saturating_add(1);
                    (
                        ScreeningPriority::Passed,
                        "Joiner training not due yet",
                        format!(
                            "Person {} from {} (start {start}, {email}) has no completion yet ({days_since_start} days since start, within {due}-day due window).",
                            person.id, person_source
                        ),
                    )
                }
                Some(due) => {
                    let _ = checked_inc(&mut judged.no_record_past_due_count);
                    update_min(&mut judged.min_no_record_past_due_days, days_since_start);
                    update_max(&mut judged.max_no_record_past_due_days, days_since_start);
                    failed_count = failed_count.saturating_add(1);
                    (
                        ScreeningPriority::Failed,
                        "Joiner never enrolled in training",
                        format!(
                            "Person {} from {} (start {start}, {email}) has no qualifying training record {days_since_start} days after start (due within {due} days).",
                            person.id, person_source
                        ),
                    )
                }
            };
            detail_items.push((
                priority,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: label.to_owned(),
                    detail,
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
        } else {
            let earliest_dated = completed_rows
                .iter()
                .filter_map(|row| row.completed_on)
                .min();
            let has_undated = completed_rows.iter().any(|row| row.completed_on.is_none());
            let Some(completed_on) = earliest_dated else {
                let _ = checked_inc(&mut judged.undecided_joiners);
                summary_undecided_count = summary_undecided_count.saturating_add(1);
                detail_items.push((
                    ScreeningPriority::Undecided,
                    Observation {
                        key: format!("joiner-{idx}"),
                        label: "Joiner completion date missing".to_owned(),
                        detail: format!(
                            "Person {} from {} (start {start}, {email}) has a completed training record with no completion date.",
                            person.id, person_source
                        ),
                        source: SOURCE_LABEL.to_owned(),
                        observed_at: finished_at,
                    },
                ));
                continue;
            };
            let days_after =
                u32::try_from(completed_on.signed_duration_since(start).num_days()).unwrap_or(0);
            if has_undated {
                let _ = checked_inc(&mut judged.completed_also_undated_count);
                update_max(
                    &mut judged.max_completed_also_undated_days_after,
                    days_after,
                );
            } else {
                let _ = checked_inc(&mut judged.completed_only_dated_count);
                update_max(&mut judged.max_completed_only_dated_days_after, days_after);
            }
            let (priority, label, detail) = if days_after == 0 {
                passed_count = passed_count.saturating_add(1);
                (
                    ScreeningPriority::Passed,
                    "Joiner training completed on time",
                    format!(
                        "Person {} from {} (start {start}, {email}) completed training on {completed_on}.",
                        person.id, person_source
                    ),
                )
            } else {
                match due_days {
                    None => {
                        summary_undecided_count = summary_undecided_count.saturating_add(1);
                        (
                            ScreeningPriority::Undecided,
                            "Joiner waiting on training due days",
                            format!(
                                "Person {} from {} (start {start}, {email}) completed training on {completed_on} ({days_after} days after start); onboarding training due days is not set.",
                                person.id, person_source
                            ),
                        )
                    }
                    Some(due) if days_after <= u32::from(due) => {
                        passed_count = passed_count.saturating_add(1);
                        (
                            ScreeningPriority::Passed,
                            "Joiner training completed on time",
                            format!(
                                "Person {} from {} (start {start}, {email}) completed training on {completed_on} ({days_after} days after start, within {due}-day window).",
                                person.id, person_source
                            ),
                        )
                    }
                    Some(_) if has_undated => {
                        summary_undecided_count = summary_undecided_count.saturating_add(1);
                        (
                            ScreeningPriority::Undecided,
                            "Joiner has undated completion",
                            format!(
                                "Person {} from {} (start {start}, {email}) has a late dated completion on {completed_on} alongside an undated completion.",
                                person.id, person_source
                            ),
                        )
                    }
                    Some(due) => {
                        failed_count = failed_count.saturating_add(1);
                        (
                            ScreeningPriority::Failed,
                            "Joiner training completed late",
                            format!(
                                "Person {} from {} (start {start}, {email}) completed training on {completed_on} ({days_after} days after start, exceeding {due}-day window).",
                                person.id, person_source
                            ),
                        )
                    }
                }
            };
            detail_items.push((
                priority,
                Observation {
                    key: format!("joiner-{idx}"),
                    label: label.to_owned(),
                    detail,
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
        }
    }

    // Unmatched training CSV rows matching no HR person.
    let mut unmatched_import_count = 0usize;
    for row in &training_records {
        if !hr_all_emails.contains(&row.work_email) {
            let ref_display = row.record_id.as_deref().unwrap_or("unnumbered");
            detail_items.push((
                ScreeningPriority::UnmatchedImport,
                Observation {
                    key: format!("unmatched-training-{unmatched_import_count}"),
                    label: "Unmatched training record".to_owned(),
                    detail: format!(
                        "Training record {ref_display} ({}) matched no person on the {hr_source_label} roster.",
                        row.work_email
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            unmatched_import_count += 1;
        }
    }

    for obs in hr_roster::conflict_observations(&recorded.roster.conflicts, finished_at) {
        detail_items.push((ScreeningPriority::Undecided, obs));
    }

    detail_items.sort_by(|a, b| (a.0, &a.1.key).cmp(&(b.0, &b.1.key)));

    let (outcome, blocking) = judged
        .decide(settings)
        .unwrap_or((Outcome::InsufficientEvidence, Vec::new()));
    let coverage = if blocking.is_empty() {
        Coverage::complete()
    } else {
        Coverage::complete().and(true, CoverageReason::SettingNotSet)
    };
    let unmatched_past_due = judged.no_record_past_due_count;

    let mut base_facts = vec![Observation {
        key: "summary".to_owned(),
        label: "Onboarding training summary".to_owned(),
        detail: format!(
            "Checked {} joiner(s) from {hr_source_label} against {training_source_label} (lookback {lookback_days} days): {passed_count} completed on time, {not_due_count} not due yet, {failed_count} failed ({unmatched_past_due} past-due never enrolled), {summary_undecided_count} undecided, {} exempt, {} HR conflict(s), {unmatched_import_count} unmatched training record(s).",
            judged.in_scope, judged.exempt, judged.conflicts,
        ),
        source: SOURCE_LABEL.to_owned(),
        observed_at: finished_at,
    }];
    if let Some(limit) = max_unmatched
        && unmatched_past_due > limit
    {
        base_facts.push(Observation {
            key: "evidence-gap-unmatched".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: format!(
                "{unmatched_past_due} past-due joiner(s) matched no training record, exceeding the configured maximum unmatched limit of {limit}.",
            ),
            source: SOURCE_LABEL.to_owned(),
            observed_at: finished_at,
        });
    }
    for &key in &blocking {
        if let Some(param) = TRAINING_ON_HIRE_PARAMS.iter().find(|p| p.key == key) {
            base_facts.push(missing_setting_observation(param, finished_at));
        }
    }

    let judged_json = serde_json::to_value(&judged).unwrap_or_default();
    let description = format!(
        "Onboarding security awareness training join for {} in-scope joiner(s) from {hr_source_label}.",
        judged.in_scope
    );

    fit_within_export(workspace_id, detail_items.len(), |kept| {
        let mut observations = base_facts.clone();
        observations.extend(detail_items[..kept].iter().map(|(_, obs)| obs.clone()));
        if kept < detail_items.len() {
            observations.push(unlisted_items_fact(
                "unlisted-training-hire-items",
                detail_items.len() - kept,
                "joiner or training items are",
                finished_at,
            ));
        }
        let result = CheckResult::new(
            collection(
                TRAINING_COMPLETED_ON_HIRE,
                coverage.clone(),
                started_at,
                finished_at,
                as_of,
            ),
            outcome,
            observations,
            description.clone(),
        )
        .with_settings(settings.clone())
        .with_judged(judged_json.clone());
        if blocking.is_empty() {
            result
        } else {
            result.with_blocking_settings(blocking.clone())
        }
    })
}

// ---------------------------------------------------------------------------
// Rule 3: people-joins-training-completed-annually
// ---------------------------------------------------------------------------

/// Compact zero-PII O(1) judged inputs recorded on `people-joins-training-completed-annually@1`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrainingAnnualJudgedInputs {
    pub evaluated: bool,
    pub in_scope: u32,
    pub exempt: u32,
    pub completed_only_dated_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_completed_only_dated_age_days: Option<u32>,
    /// Dated + undated completions preserved for replay under mutated `recurrence_days`.
    pub completed_also_undated_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_completed_also_undated_age_days: Option<u32>,
    pub incomplete_or_past_due: u32,
    pub unmatched_people: u32,
    pub undecided_people: u32,
    pub conflicts: u32,
}

impl TrainingAnnualJudgedInputs {
    fn unevaluated() -> Self {
        Self::default()
    }

    fn consistent(&self) -> bool {
        if !self.evaluated {
            return self.in_scope == 0
                && self.exempt == 0
                && self.completed_only_dated_count == 0
                && self.max_completed_only_dated_age_days.is_none()
                && self.completed_also_undated_count == 0
                && self.max_completed_also_undated_age_days.is_none()
                && self.incomplete_or_past_due == 0
                && self.unmatched_people == 0
                && self.undecided_people == 0
                && self.conflicts == 0;
        }
        if (self.completed_only_dated_count > 0) != self.max_completed_only_dated_age_days.is_some()
            || (self.completed_also_undated_count > 0)
                != self.max_completed_also_undated_age_days.is_some()
        {
            return false;
        }
        let total = self
            .exempt
            .checked_add(self.completed_only_dated_count)
            .and_then(|v| v.checked_add(self.completed_also_undated_count))
            .and_then(|v| v.checked_add(self.incomplete_or_past_due))
            .and_then(|v| v.checked_add(self.unmatched_people))
            .and_then(|v| v.checked_add(self.undecided_people));
        total == Some(self.in_scope)
    }

    fn decide(&self, settings: &Settings) -> Option<(Outcome, Vec<&'static str>)> {
        if !self.consistent() {
            return None;
        }
        if !self.evaluated {
            return Some((Outcome::InsufficientEvidence, Vec::new()));
        }
        let recurrence = settings.days(RECURRENCE_DAYS.key).filter(|&d| d >= 1)?;
        let _selected_content = settings.names(SELECTED_TRAINING_CONTENT.key)?;
        if self.exempt > 0 && !has_non_empty_exempt_tokens(settings) {
            return None;
        }

        let non_exempt = self.in_scope.checked_sub(self.exempt)?;
        if non_exempt == 0 {
            return if self.conflicts > 0 {
                Some((Outcome::InsufficientEvidence, Vec::new()))
            } else {
                Some((Outcome::NotApplicable, Vec::new()))
            };
        }

        let exempt_set = settings.names(EXEMPT_ROLES_OR_COUNTRIES.key);
        let max_unmatched = settings.count(MAX_UNMATCHED_RECORDS.key);
        if max_unmatched.is_some_and(|limit| self.unmatched_people > limit) {
            return Some((Outcome::InsufficientEvidence, Vec::new()));
        }
        let unmatched_blocks = self.unmatched_people > 0 && max_unmatched.is_none();

        let has_expired = self
            .max_completed_only_dated_age_days
            .is_some_and(|age| age > u32::from(recurrence));
        let also_undated_expired = self
            .max_completed_also_undated_age_days
            .is_some_and(|age| age > u32::from(recurrence));
        let has_failure = has_expired
            || self.incomplete_or_past_due > 0
            || (self.unmatched_people > 0
                && max_unmatched.is_some_and(|limit| self.unmatched_people <= limit));
        let has_undecided = self.undecided_people > 0 || self.conflicts > 0 || also_undated_expired;

        if exempt_set.is_some() && !unmatched_blocks && has_failure {
            return Some((Outcome::Failed, Vec::new()));
        }

        let mut blocking = Vec::new();
        if exempt_set.is_none() && has_failure {
            blocking.push(EXEMPT_ROLES_OR_COUNTRIES.key);
        }
        if unmatched_blocks {
            blocking.push(MAX_UNMATCHED_RECORDS.key);
        }

        if !blocking.is_empty() {
            Some((Outcome::InsufficientEvidence, blocking))
        } else if has_undecided {
            Some((Outcome::InsufficientEvidence, Vec::new()))
        } else {
            Some((Outcome::Passed, Vec::new()))
        }
    }
}

fn judge_training_annual(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(TRAINING_ANNUAL_PARAMS) {
        return None;
    }
    let inputs: TrainingAnnualJudgedInputs = serde_json::from_value(judged.judged.clone()).ok()?;
    let (outcome, blocking) = inputs.decide(&judged.settings)?;
    if (!inputs.evaluated || !blocking.is_empty())
        && judged.coverage_state() == Some(CoverageState::Complete)
    {
        return None;
    }
    Some(outcome)
}

/// Evaluates `people-joins-training-completed-annually@1`.
pub fn evaluate_training_annual(
    workspace_id: &str,
    roster: Option<&RecordedRoster>,
    training_import: &ImportState<TrainingImportRecord>,
    api_snapshots: &[ApiTrainingSnapshot],
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let as_of = roster
        .map(|recorded| recorded.roster.as_of)
        .unwrap_or(finished_at);
    let build_unevaluated = |coverage: Coverage,
                             blocking: Vec<&'static str>,
                             observations: Vec<Observation>,
                             description: String| {
        let result = CheckResult::new(
            collection(
                TRAINING_COMPLETED_ANNUALLY,
                coverage,
                started_at,
                finished_at,
                as_of,
            ),
            Outcome::InsufficientEvidence,
            observations,
            description,
        )
        .with_settings(settings.clone())
        .with_judged(
            serde_json::to_value(TrainingAnnualJudgedInputs::unevaluated()).unwrap_or_default(),
        );
        if blocking.is_empty() {
            result
        } else {
            result.with_blocking_settings(blocking)
        }
    };

    // 1. Check HR roster availability.
    if let Some(detail) = roster_unavailable_detail(roster) {
        let obs = vec![Observation {
            key: "evidence-gap-roster".to_owned(),
            label: "Evidence gap".to_owned(),
            detail,
            source: SOURCE_LABEL.to_owned(),
            observed_at: finished_at,
        }];
        return build_unevaluated(
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
            Vec::new(),
            obs,
            "Annual security awareness training could not be judged because no complete HR people roster is available."
                .to_owned(),
        );
    }
    let recorded = roster.expect("checked above");
    let hr_source_label = recorded.roster.source_label(recorded.provider);

    // 2. Check all active training sources (manual import and/or API snapshots).
    let mut combined_records: Vec<NormalizedTrainingRow> = Vec::new();
    let mut source_names: Vec<String> = Vec::new();
    let mut active_source_count = 0usize;

    match training_import {
        ImportState::Missing => {}
        ImportState::Incomplete { source_name, .. } => {
            let obs = vec![Observation {
                key: "evidence-gap-training".to_owned(),
                label: "Evidence gap".to_owned(),
                detail: format!(
                    "The latest training import '{source_name}' was marked incomplete, so recurring training cannot pass."
                ),
                source: SOURCE_LABEL.to_owned(),
                observed_at: finished_at,
            }];
            return build_unevaluated(
                Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                Vec::new(),
                obs,
                "Annual security awareness training could not be judged because the training import is incomplete."
                    .to_owned(),
            );
        }
        ImportState::Unparseable { source_name } => {
            let obs = vec![Observation {
                key: "evidence-gap-training".to_owned(),
                label: "Evidence gap".to_owned(),
                detail: format!(
                    "The training import '{source_name}' could not be parsed cleanly, so recurring training cannot be judged."
                ),
                source: SOURCE_LABEL.to_owned(),
                observed_at: finished_at,
            }];
            return build_unevaluated(
                Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                Vec::new(),
                obs,
                "Annual security awareness training could not be judged because the training file could not be parsed."
                    .to_owned(),
            );
        }
        ImportState::Complete {
            source_name,
            records,
            ..
        } => {
            active_source_count += 1;
            source_names.push(source_name.clone());
            combined_records.extend(records.iter().map(NormalizedTrainingRow::from));
        }
    }

    for api_snapshot in api_snapshots {
        active_source_count += 1;
        let label = match api_snapshot.provider {
            Provider::Knowbe4 => "KnowBe4 Reporting API".to_owned(),
            other => other.as_str().to_owned(),
        };
        if !api_snapshot.snapshot.complete {
            let obs = vec![Observation {
                key: "evidence-gap-training".to_owned(),
                label: "Evidence gap".to_owned(),
                detail: format!(
                    "The latest training completion snapshot from {label} is incomplete or anonymized, so recurring training cannot pass."
                ),
                source: SOURCE_LABEL.to_owned(),
                observed_at: finished_at,
            }];
            return build_unevaluated(
                Coverage::interrupted(true, CoverageReason::SourceUnavailable),
                Vec::new(),
                obs,
                "Annual security awareness training could not be judged because an active training API snapshot is incomplete."
                    .to_owned(),
            );
        }
        source_names.push(label);
        combined_records.extend(
            api_snapshot
                .snapshot
                .records
                .iter()
                .map(NormalizedTrainingRow::from),
        );
    }

    if active_source_count == 0 || combined_records.is_empty() {
        let obs = vec![Observation {
            key: "evidence-gap-training".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: "No training completion records are available from manual exports or connected training connectors. Upload a training export or run KnowBe4 and run this check again."
                .to_owned(),
            source: SOURCE_LABEL.to_owned(),
            observed_at: finished_at,
        }];
        return build_unevaluated(
            Coverage::interrupted(true, CoverageReason::SourceUnavailable),
            Vec::new(),
            obs,
            "Annual security awareness training could not be judged because no training records are available."
                .to_owned(),
        );
    }
    let training_sources_label = source_names.join(" and ");

    // 3. Check upfront required settings (recurrence_days, selected_training_content).
    let recurrence_days = settings.days(RECURRENCE_DAYS.key).filter(|&d| d >= 1);
    let selected_content = settings.names(SELECTED_TRAINING_CONTENT.key);
    let mut missing_upfront = Vec::new();
    let mut missing_obs = Vec::new();
    if recurrence_days.is_none() {
        missing_upfront.push(RECURRENCE_DAYS.key);
        missing_obs.push(missing_setting_observation(&RECURRENCE_DAYS, finished_at));
    }
    if selected_content.is_none() {
        missing_upfront.push(SELECTED_TRAINING_CONTENT.key);
        missing_obs.push(missing_setting_observation(
            &SELECTED_TRAINING_CONTENT,
            finished_at,
        ));
    }
    if !missing_upfront.is_empty() {
        return build_unevaluated(
            Coverage::complete().and(true, CoverageReason::SettingNotSet),
            missing_upfront,
            missing_obs,
            "Annual security awareness training requires recurrence days and selected training content to be set."
                .to_owned(),
        );
    }
    let recurrence_days = recurrence_days.expect("checked above");
    let selected_content: BTreeSet<String> = selected_content
        .expect("checked above")
        .into_iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect();

    let today = finished_at.date_naive();
    let exempt_tokens = settings.names(EXEMPT_ROLES_OR_COUNTRIES.key);
    let max_unmatched = settings.count(MAX_UNMATCHED_RECORDS.key);

    let mut hr_all_emails: BTreeSet<String> = BTreeSet::new();
    let mut hr_email_counts: BTreeMap<String, usize> = BTreeMap::new();
    for person in &recorded.roster.people {
        if let Some(email) = normalized_lower(person.work_email.as_deref()) {
            hr_all_emails.insert(email.clone());
            *hr_email_counts.entry(email).or_default() += 1;
        }
    }
    for conflict in &recorded.roster.conflicts {
        if let Some(email) = normalized_lower(Some(conflict.work_email.as_str())) {
            hr_all_emails.insert(email);
        }
    }

    let mut training_by_email: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, row) in combined_records.iter().enumerate() {
        training_by_email
            .entry(row.work_email.clone())
            .or_default()
            .push(idx);
    }

    let mut judged = TrainingAnnualJudgedInputs {
        evaluated: true,
        conflicts: u32::try_from(recorded.roster.conflicts.len()).unwrap_or(u32::MAX),
        ..TrainingAnnualJudgedInputs::default()
    };
    let mut under_tenure_count = 0u32;
    let mut passed_count = 0u32;
    let mut failed_count = 0u32;
    let mut summary_undecided_count = 0u32;
    let mut detail_items: Vec<(ScreeningPriority, Observation)> = Vec::new();

    let mut candidates: Vec<&Person> = recorded
        .roster
        .people
        .iter()
        .filter(|person| matches!(person.status, Status::Active | Status::Other))
        .collect();
    candidates.sort_by(|a, b| (&a.id, a.start_date).cmp(&(&b.id, b.start_date)));

    for (idx, person) in candidates.iter().enumerate() {
        let person_source = person.source_label(recorded.provider);

        if person.status == Status::Other {
            let _ = checked_inc(&mut judged.in_scope);
            let _ = checked_inc(&mut judged.undecided_people);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("person-{idx}"),
                    label: "Person undecided (unmapped HR status)".to_owned(),
                    detail: format!(
                        "Person {} from {} has unmapped HR status '{}' and cannot be judged.",
                        person.id, person_source, person.source_status
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        }

        let Some(start) = person.start_date else {
            let _ = checked_inc(&mut judged.in_scope);
            let _ = checked_inc(&mut judged.undecided_people);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("person-{idx}"),
                    label: "Active person missing start date".to_owned(),
                    detail: format!(
                        "Active person {} from {} has no HR start date, so tenure against the {recurrence_days}-day recurrence period cannot be verified.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        };

        let eligible_on = start.checked_add_days(Days::new(u64::from(recurrence_days)));
        if eligible_on.is_none_or(|day| day > today) {
            under_tenure_count = under_tenure_count.saturating_add(1);
            continue;
        }

        let _ = checked_inc(&mut judged.in_scope);
        if let Some(tokens) = exempt_tokens.as_deref() {
            if let Some(conflict) = person_exemption_field_conflict(person, tokens) {
                let _ = checked_inc(&mut judged.undecided_people);
                summary_undecided_count = summary_undecided_count.saturating_add(1);
                detail_items.push((
                    ScreeningPriority::Undecided,
                    field_conflict_observation(
                        format!("person-{idx}"),
                        "Active person",
                        person,
                        &person_source,
                        start,
                        &conflict,
                        finished_at,
                    ),
                ));
                continue;
            }
            if person_is_exempt(person, tokens) {
                let _ = checked_inc(&mut judged.exempt);
                detail_items.push((
                    ScreeningPriority::Exempt,
                    Observation {
                        key: format!("person-{idx}"),
                        label: "Person exempt".to_owned(),
                        detail: format!(
                            "Active person {} from {} (start {start}) is exempt under exempt_roles_or_countries.",
                            person.id, person_source
                        ),
                        source: SOURCE_LABEL.to_owned(),
                        observed_at: finished_at,
                    },
                ));
                continue;
            }
        }

        let Some(email) = normalized_lower(person.work_email.as_deref()) else {
            let _ = checked_inc(&mut judged.undecided_people);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("person-{idx}"),
                    label: "Active person missing work email".to_owned(),
                    detail: format!(
                        "Active person {} from {} (start {start}) has no work email address.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        };

        if hr_email_counts.get(&email).copied().unwrap_or(0) > 1 {
            let _ = checked_inc(&mut judged.undecided_people);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("person-{idx}"),
                    label: "Active person email ambiguous".to_owned(),
                    detail: format!(
                        "Active person {} from {} (start {start}, {email}) shares a work email with another HR record.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        }

        let qualifying: Vec<&NormalizedTrainingRow> = training_by_email
            .get(&email)
            .into_iter()
            .flatten()
            .map(|&row_idx| &combined_records[row_idx])
            .filter(|row| {
                row.status != TrainingStatus::Cancelled
                    && matches_selected_content(row, &selected_content)
            })
            .collect();

        if qualifying.is_empty() {
            let _ = checked_inc(&mut judged.unmatched_people);
            failed_count = failed_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Failed,
                Observation {
                    key: format!("person-{idx}"),
                    label: "Active person never enrolled".to_owned(),
                    detail: format!(
                        "Active person {} from {} (start {start}, {email}) matched no qualifying training record.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        }

        if qualifying
            .iter()
            .any(|row| row.status == TrainingStatus::PastDue)
        {
            let _ = checked_inc(&mut judged.incomplete_or_past_due);
            failed_count = failed_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Failed,
                Observation {
                    key: format!("person-{idx}"),
                    label: "Active person training past due".to_owned(),
                    detail: format!(
                        "Active person {} from {} (start {start}, {email}) has an overdue training enrolment.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        }

        if qualifying
            .iter()
            .any(|row| row.status == TrainingStatus::Unknown)
        {
            let _ = checked_inc(&mut judged.undecided_people);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("person-{idx}"),
                    label: "Active person training status unknown".to_owned(),
                    detail: format!(
                        "Active person {} from {} (start {start}, {email}) has a training record with an unrecognized status.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        }

        if qualifying.iter().any(|row| {
            row.status == TrainingStatus::Completed && row.completed_on.is_some_and(|d| d > today)
        }) {
            let _ = checked_inc(&mut judged.undecided_people);
            summary_undecided_count = summary_undecided_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Undecided,
                Observation {
                    key: format!("person-{idx}"),
                    label: "Active person training has future completion date".to_owned(),
                    detail: format!(
                        "Active person {} from {} (start {start}, {email}) has a training completion date after the run date ({today}) and cannot be judged.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            continue;
        }

        let completed_rows: Vec<&NormalizedTrainingRow> = qualifying
            .iter()
            .copied()
            .filter(|row| row.status == TrainingStatus::Completed)
            .collect();

        if !completed_rows.is_empty() {
            let latest_dated = completed_rows
                .iter()
                .filter_map(|row| row.completed_on)
                .max();
            let has_undated = completed_rows.iter().any(|row| row.completed_on.is_none());
            let Some(completed_on) = latest_dated else {
                let _ = checked_inc(&mut judged.undecided_people);
                summary_undecided_count = summary_undecided_count.saturating_add(1);
                detail_items.push((
                    ScreeningPriority::Undecided,
                    Observation {
                        key: format!("person-{idx}"),
                        label: "Active person completion date missing".to_owned(),
                        detail: format!(
                            "Active person {} from {} (start {start}, {email}) has a completed training record with no completion date.",
                            person.id, person_source
                        ),
                        source: SOURCE_LABEL.to_owned(),
                        observed_at: finished_at,
                    },
                ));
                continue;
            };
            let age_days =
                u32::try_from(today.signed_duration_since(completed_on).num_days()).unwrap_or(0);
            if has_undated {
                let _ = checked_inc(&mut judged.completed_also_undated_count);
                update_max(&mut judged.max_completed_also_undated_age_days, age_days);
            } else {
                let _ = checked_inc(&mut judged.completed_only_dated_count);
                update_max(&mut judged.max_completed_only_dated_age_days, age_days);
            }
            let (priority, label, detail) = if age_days <= u32::from(recurrence_days) {
                passed_count = passed_count.saturating_add(1);
                (
                    ScreeningPriority::Passed,
                    "Active person training current",
                    format!(
                        "Active person {} from {} (start {start}, {email}) completed training on {completed_on} ({age_days} days ago, within {recurrence_days}-day recurrence).",
                        person.id, person_source
                    ),
                )
            } else if has_undated {
                summary_undecided_count = summary_undecided_count.saturating_add(1);
                (
                    ScreeningPriority::Undecided,
                    "Active person has undated completion",
                    format!(
                        "Active person {} from {} (start {start}, {email}) has a dated completion on {completed_on} older than {recurrence_days} days alongside an undated completion.",
                        person.id, person_source
                    ),
                )
            } else {
                failed_count = failed_count.saturating_add(1);
                (
                    ScreeningPriority::Failed,
                    "Active person training expired",
                    format!(
                        "Active person {} from {} (start {start}, {email}) last completed training on {completed_on} ({age_days} days ago, exceeding {recurrence_days}-day recurrence).",
                        person.id, person_source
                    ),
                )
            };
            detail_items.push((
                priority,
                Observation {
                    key: format!("person-{idx}"),
                    label: label.to_owned(),
                    detail,
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
        } else {
            // Only active Incomplete records remain.
            let _ = checked_inc(&mut judged.incomplete_or_past_due);
            failed_count = failed_count.saturating_add(1);
            detail_items.push((
                ScreeningPriority::Failed,
                Observation {
                    key: format!("person-{idx}"),
                    label: "Active person training incomplete".to_owned(),
                    detail: format!(
                        "Active person {} from {} (start {start}, {email}) has only incomplete training enrolments with no completion within {recurrence_days} days.",
                        person.id, person_source
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
        }
    }

    // Unmatched training records matching no HR person.
    let mut unmatched_training_count = 0usize;
    for row in &combined_records {
        if !hr_all_emails.contains(&row.work_email) {
            let ref_display = row.record_id.as_deref().unwrap_or("unnumbered");
            detail_items.push((
                ScreeningPriority::UnmatchedImport,
                Observation {
                    key: format!("unmatched-training-{unmatched_training_count}"),
                    label: "Unmatched training record".to_owned(),
                    detail: format!(
                        "Training record {ref_display} ({}) matched no person on the {hr_source_label} roster.",
                        row.work_email
                    ),
                    source: SOURCE_LABEL.to_owned(),
                    observed_at: finished_at,
                },
            ));
            unmatched_training_count += 1;
        }
    }

    for obs in hr_roster::conflict_observations(&recorded.roster.conflicts, finished_at) {
        detail_items.push((ScreeningPriority::Undecided, obs));
    }

    detail_items.sort_by(|a, b| (a.0, &a.1.key).cmp(&(b.0, &b.1.key)));

    let (outcome, blocking) = judged
        .decide(settings)
        .unwrap_or((Outcome::InsufficientEvidence, Vec::new()));
    let coverage = if blocking.is_empty() {
        Coverage::complete()
    } else {
        Coverage::complete().and(true, CoverageReason::SettingNotSet)
    };

    let mut base_facts = vec![Observation {
        key: "summary".to_owned(),
        label: "Annual training summary".to_owned(),
        detail: format!(
            "Checked {} tenured active person(s) from {hr_source_label} against {training_sources_label} (recurrence {recurrence_days} days; {under_tenure_count} active under tenure excluded): {passed_count} current, {failed_count} failed ({} never enrolled), {summary_undecided_count} undecided, {} exempt, {} HR conflict(s), {unmatched_training_count} unmatched training record(s).",
            judged.in_scope, judged.unmatched_people, judged.exempt, judged.conflicts,
        ),
        source: SOURCE_LABEL.to_owned(),
        observed_at: finished_at,
    }];
    if let Some(limit) = max_unmatched
        && judged.unmatched_people > limit
    {
        base_facts.push(Observation {
            key: "evidence-gap-unmatched".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: format!(
                "{} tenured active person(s) matched no training record, exceeding the configured maximum unmatched limit of {limit}.",
                judged.unmatched_people,
            ),
            source: SOURCE_LABEL.to_owned(),
            observed_at: finished_at,
        });
    }
    for &key in &blocking {
        if let Some(param) = TRAINING_ANNUAL_PARAMS.iter().find(|p| p.key == key) {
            base_facts.push(missing_setting_observation(param, finished_at));
        }
    }

    let judged_json = serde_json::to_value(&judged).unwrap_or_default();
    let description = format!(
        "Recurring security awareness training join for {} tenured active person(s) from {hr_source_label}.",
        judged.in_scope
    );

    fit_within_export(workspace_id, detail_items.len(), |kept| {
        let mut observations = base_facts.clone();
        observations.extend(detail_items[..kept].iter().map(|(_, obs)| obs.clone()));
        if kept < detail_items.len() {
            observations.push(unlisted_items_fact(
                "unlisted-training-annual-items",
                detail_items.len() - kept,
                "person or training items are",
                finished_at,
            ));
        }
        let result = CheckResult::new(
            collection(
                TRAINING_COMPLETED_ANNUALLY,
                coverage.clone(),
                started_at,
                finished_at,
                as_of,
            ),
            outcome,
            observations,
            description.clone(),
        )
        .with_settings(settings.clone())
        .with_judged(judged_json.clone());
        if blocking.is_empty() {
            result
        } else {
            result.with_blocking_settings(blocking.clone())
        }
    })
}
