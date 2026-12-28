use super::{Config, client::Data};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FailingResource, Observation, Outcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        leavers,
        portable::{self, Judge, Judged},
    },
    hr_roster::Recorded,
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
    token_account::TokenAccount,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Why the OpenAI listing did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OpenaiSourceError)]
pub enum SourceError {
    /// The local admin key file on the server could not be read, is not a regular file, exceeds
    /// the bounded size limit, or holds no usable token. OpenAI was not contacted.
    SecretUnreadable,
    /// OpenAI rejected the admin key (HTTP 401). Distinct from a missing scope.
    Authentication,
    /// OpenAI returned HTTP 403 because the token lacks a required read permission.
    PermissionDenied,
    /// OpenAI returned HTTP 404: no organization has the configured ID, or the token cannot
    /// see it.
    NotFound,
    /// OpenAI returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// A later page failed or pagination stalled without new members.
    PaginationGap,
    /// OpenAI was unreachable, timed out, returned HTTP 5xx, or attempted a redirect.
    Unavailable,
    /// OpenAI returned malformed JSON, an unexpected field type, or a member without `id`.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::PermissionDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication => CoverageReason::CredentialRefused,
        SourceError::SecretUnreadable
        | SourceError::NotFound
        | SourceError::Unavailable
        | SourceError::InvalidResponse
        | SourceError::ResponseTooLarge => CoverageReason::SourceUnavailable,
    }
}

pub(super) const READ_PERMISSION: &str = "Organization Administration: Read";

const fn rule(
    id: &'static str,
    version: &'static str,
    check_prefix: &'static str,
    title: &'static str,
    statement: &'static str,
) -> RuleIdentity {
    RuleIdentity {
        id,
        version,
        provider: Provider::Openai,
        permissions: &[READ_PERMISSION],
        check_prefix,
        record_addressed: true,
        title,
        statement,
    }
}
pub const RULES: [RuleIdentity; 3] = [
    rule(
        "openai.leaver-access",
        "openai.leaver-access@1",
        "openai-leaver-access",
        "OpenAI access after departure",
        "People who left must have neither membership nor a pending invitation after the grace period.",
    ),
    rule(
        "openai.project-keys",
        "openai.project-keys@1",
        "openai-project-keys",
        "OpenAI project API key age and ownership",
        "Each active key returned by OpenAI must have a user or service account owner and stay within the age limit.",
    ),
    rule(
        "openai.owner-count",
        "openai.owner-count@1",
        "openai-owner-count",
        "OpenAI organization owner count",
        "The number of organization owners must stay within the operator’s limit.",
    ),
];

pub const CATALOG: [CatalogRule; 3] = [
    CatalogRule {
        rule: RULES[0],
        resource_scope: "Organization users and pending invitations matched to the workspace HR roster by work email.",
        how_to_fix: "Remove former members and cancel outstanding invitations. Refresh the HR roster and set Leaver grace days.",
        versions: &[RuleVersion {
            version: RULES[0].version,
            checks: "Matches email without regard to case and compares the UTC run date with the end date plus grace days.",
            passes_when: "Complete lists and a complete roster show no overdue access and at least one leaver without access. With nobody due or matched for a decision the result is not applicable.",
            fails_when: "A former employee still has membership or a pending invitation after the grace period.",
            insufficient_when: "A list or roster is unavailable or incomplete, grace days are unset, or ambiguous identities or missing dates prevent a decision.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[1],
        resource_scope: "Active keys returned for non-archived projects, including owners who lost project access. OpenAI can omit keys whose owner or redacted value is no longer retained.",
        how_to_fix: "Replace old or ownerless keys under an accountable user or service account, switch consumers and revoke the old keys. Set Maximum key age.",
        versions: &[RuleVersion {
            version: RULES[1].version,
            checks: "Reads key IDs, creation and last use times and owner IDs. Compares creation time to the collection time in UTC.",
            passes_when: "Every returned key has an owner and falls within the age limit, with at least one key and all project and key pages read.",
            fails_when: "An active key has an explicitly null owner or is older than the configured age.",
            insufficient_when: "The inventory is incomplete, key metadata is malformed or the age limit is unset without a known failure. No keys is not applicable.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: RULES[2],
        resource_scope: "Current organization users, excluding invitations.",
        how_to_fix: "Review the listed owners, reduce unnecessary privileges and set Maximum owners to the approved limit.",
        versions: &[RuleVersion {
            version: RULES[2].version,
            checks: "Counts organization users whose role is owner.",
            passes_when: "The complete list has at least one owner and the count does not exceed Maximum owners.",
            fails_when: "The owner count exceeds the configured maximum.",
            insufficient_when: "The maximum is unset, a role is unknown, no owner is visible or the user list is incomplete.",
            ..RuleVersion::BASE
        }],
    },
];

const AGE: Parameter = Parameter {
    key: "max_key_age_days",
    label: "Maximum key age",
    description: "Maximum age of an active project API key in days.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::any_name,
    name_hint: "",
    ignore_case: false,
};
const OWNERS: Parameter = Parameter {
    key: "max_owners",
    label: "Maximum owners",
    description: "Maximum number of OpenAI organization owners.",
    kind: Kind::Count,
    ..AGE
};
pub const PARAMETERS: [RuleParameters; 3] = [
    RuleParameters {
        rule_id: RULES[0].id,
        parameters: &[leavers::grace_days_parameter(
            "Days after a person’s end date before OpenAI access must be removed.",
        )],
    },
    RuleParameters {
        rule_id: RULES[1].id,
        parameters: &[AGE],
    },
    RuleParameters {
        rule_id: RULES[2].id,
        parameters: &[OWNERS],
    },
];
pub(super) async fn resolve(
    db: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<Vec<Settings>, sqlx::Error> {
    let mut result = Vec::new();
    for p in PARAMETERS {
        result.push(test_settings::resolve(db, workspace, &p).await?);
    }
    Ok(result)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    oldest: Option<i64>,
    ownerless: bool,
}
impl Keys {
    fn outcome(&self, settings: &Settings, at: DateTime<Utc>) -> Outcome {
        if self.ownerless {
            return Outcome::Failed;
        }
        let Some(days) = settings.days(AGE.key) else {
            return Outcome::InsufficientEvidence;
        };
        match self.oldest {
            None => Outcome::NotApplicable,
            Some(t) if t < at.timestamp() - i64::from(days) * 86400 => Outcome::Failed,
            Some(_) => Outcome::Passed,
        }
    }
}
fn owner_outcome(count: u32, s: &Settings) -> Outcome {
    match s.count(OWNERS.key) {
        None => Outcome::InsufficientEvidence,
        Some(_) if count == 0 => Outcome::InsufficientEvidence,
        Some(max) if count > max => Outcome::Failed,
        Some(_) => Outcome::Passed,
    }
}
pub const JUDGES: [Judge; 3] = [
    Judge {
        rule_id: RULES[0].id,
        rule_version: RULES[0].version,
        judge: |j| leavers::judge_leavers(j, PARAMETERS[0].parameters),
    },
    Judge {
        rule_id: RULES[1].id,
        rule_version: RULES[1].version,
        judge: judge_keys,
    },
    Judge {
        rule_id: RULES[2].id,
        rule_version: RULES[2].version,
        judge: |j| {
            if !j.settings.conforms(&[OWNERS]) {
                return None;
            }
            Some(owner_outcome(
                serde_json::from_value(j.judged.clone()).ok()?,
                &j.settings,
            ))
        },
    },
];
fn judge_keys(j: &Judged<'_>) -> Option<Outcome> {
    if !j.settings.conforms(&[AGE]) {
        return None;
    }
    let keys: Keys = serde_json::from_value(j.judged.clone()).ok()?;
    if keys
        .oldest
        .is_some_and(|t| t <= 0 || t > j.finished_at.timestamp())
        || (keys.ownerless && keys.oldest.is_none())
    {
        return None;
    }
    Some(keys.outcome(&j.settings, j.finished_at))
}

struct Account<'a> {
    id: &'a str,
    email: &'a str,
}
impl leavers::Account for Account<'_> {
    type Inactive = ();
    fn id(&self) -> &str {
        self.id
    }
    fn emails(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.email)
    }
    fn inactive(&self) -> Option<()> {
        None
    }
}

#[derive(Default)]
struct Evidence {
    gaps: Vec<CoverageReason>,
    facts: Vec<(String, String)>,
    failures: Vec<FailingResource>,
}
impl Evidence {
    fn read<'a, T>(&mut self, result: &'a Result<Vec<T>, SourceError>) -> &'a [T] {
        match result {
            Ok(rows) => rows,
            Err(e) => {
                self.record_gap(*e);
                &[]
            }
        }
    }
    fn record_gap(&mut self, error: SourceError) {
        self.gaps.push(coverage_reason(error));
    }
    fn leavers(
        &mut self,
        data: &Data,
        roster: Option<&Recorded>,
        s: &Settings,
        at: DateTime<Utc>,
    ) -> (Outcome, serde_json::Value) {
        let mut accounts = Vec::new();
        let users = self.read(&data.users);
        if users.is_empty() {
            self.record_gap(SourceError::InvalidResponse);
        }
        for u in users.iter().filter(|u| !u.is_service_account) {
            if let Some(email) = u.email.as_deref().filter(|e| valid_email(e)) {
                accounts.push(Account { id: &u.id, email });
            } else {
                self.record_gap(SourceError::InvalidResponse);
            }
        }
        for i in self.read(&data.invites) {
            match i.status.as_str() {
                "expired" | "accepted" => {}
                // OpenAI can still call an invitation pending just after it expired.
                "pending" if i.expires_at.is_some_and(|t| t <= at.timestamp()) => {}
                "pending" if valid_email(&i.email) && i.expires_at.is_some() => {
                    accounts.push(Account {
                        id: &i.id,
                        email: &i.email,
                    })
                }
                _ => self.record_gap(SourceError::InvalidResponse),
            }
        }
        let Some(recorded) = roster.filter(|r| r.roster.complete && r.roster.as_of <= at) else {
            self.gaps.push(if roster.is_none() {
                CoverageReason::NoPeopleRoster
            } else {
                CoverageReason::UnconfirmedRoster
            });
            self.facts.push((
                "People roster".into(),
                "A complete HR roster is required.".into(),
            ));
            return (
                Outcome::InsufficientEvidence,
                serde_json::json!(leavers::LeaverInputs::default()),
            );
        };
        let r = &recorded.roster;
        let evaluation = leavers::evaluate_with_conflicts(
            &accounts,
            &r.people,
            &r.conflicts,
            leavers::grace_days(s),
            at.date_naive(),
        );
        self.facts.push((
            "People roster".into(),
            format!(
                "{} at {}. {} people who left, {} organization users and {} invitations read.",
                recorded.source_label(),
                r.as_of,
                evaluation.leavers.len(),
                users.len(),
                data.invites.as_ref().map_or(0, Vec::len)
            ),
        ));
        for person in &evaluation.leavers {
            if let Some(a) = person.account
                && person.standing == leavers::Standing::ActiveAfterGrace
            {
                self.failures.push(FailingResource::new(a.id, a.email));
                self.facts.push((
                    a.id.to_owned(),
                    format!("{} still has access or a pending invitation.", a.email),
                ));
            }
        }
        let inputs = leavers::LeaverInputs::of_with_conflicts(&evaluation, r.conflicts.len());
        if !r.conflicts.is_empty() {
            self.gaps.push(CoverageReason::UnconfirmedRoster);
        }
        (evaluation.outcome, serde_json::json!(inputs))
    }

    fn keys(
        &mut self,
        data: &Data,
        s: &Settings,
        at: DateTime<Utc>,
    ) -> (Outcome, serde_json::Value) {
        let mut summary = Keys {
            oldest: None,
            ownerless: false,
        };
        let keys = self.read(&data.keys);
        self.facts.push((
            "Active project API keys".into(),
            format!("{} keys returned.", keys.len()),
        ));
        for key in keys {
            if key.created <= 0
                || key.created > at.timestamp()
                || key
                    .last_used
                    .is_some_and(|t| t != 0 && (t < key.created || t > at.timestamp()))
            {
                self.record_gap(SourceError::InvalidResponse);
                continue;
            }
            let one = Keys {
                oldest: Some(key.created),
                ownerless: key.owner.is_none(),
            };
            summary.oldest = Some(summary.oldest.map_or(key.created, |t| t.min(key.created)));
            summary.ownerless |= one.ownerless;
            let name = format!("{}/{}", key.project, key.id);
            if one.outcome(s, at) == Outcome::Failed {
                self.failures.push(FailingResource::new(&name, &name));
            }
            self.facts.push((
                name,
                format!(
                    "Created at {} UTC, owner {}, last used {} (Unix seconds).",
                    key.created,
                    key.owner.as_deref().unwrap_or("missing"),
                    key.last_used
                        .map_or_else(|| "not reported".into(), |t| t.to_string())
                ),
            ));
        }
        (summary.outcome(s, at), serde_json::json!(summary))
    }

    fn owners(&mut self, data: &Data, s: &Settings) -> (Outcome, serde_json::Value) {
        let mut owners = Vec::new();
        for user in self.read(&data.users) {
            match user.role.as_deref() {
                Some("owner") => owners.push(FailingResource::new(
                    &user.id,
                    user.email
                        .as_deref()
                        .filter(|e| valid_email(e))
                        .unwrap_or(&user.id),
                )),
                Some("reader") => {}
                _ => self.record_gap(SourceError::InvalidResponse),
            }
        }
        let count = owners.len() as u32;
        if count == 0 {
            self.record_gap(SourceError::InvalidResponse);
        }
        self.facts
            .push(("Organization owners".into(), format!("{count} owners.")));
        self.facts
            .extend(owners.iter().map(|o| (o.id.clone(), o.name.clone())));
        let outcome = owner_outcome(count, s);
        if outcome == Outcome::Failed {
            self.failures = owners;
        }
        (outcome, serde_json::json!(count))
    }
}
fn valid_email(e: &str) -> bool {
    e.len() <= open_compliance_core::limits::EMAIL_MAX
        && !e.contains(char::is_whitespace)
        && !e.contains(char::is_control)
        && e.split_once('@')
            .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('@'))
}

pub(super) fn checks(
    config: &Config,
    data: &Data,
    settings: &[Settings],
    roster: Option<&Recorded>,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    RULES
        .into_iter()
        .enumerate()
        .map(|(i, rule)| {
            let mut evidence = Evidence::default();
            let s = &settings[i];
            let (outcome, judged) = match i {
                0 => evidence.leavers(data, roster, s, finished_at),
                1 => evidence.keys(data, s, finished_at),
                _ => evidence.owners(data, s),
            };
            let mut coverage = Coverage::complete();
            for reason in evidence.gaps {
                coverage = coverage.and(false, reason);
            }
            let missing: Vec<_> = s
                .all()
                .iter()
                .filter(|v| v.state.value().is_none())
                .map(|v| v.key.clone())
                .collect();
            if !missing.is_empty() && outcome != Outcome::Failed {
                coverage = coverage.and(true, CoverageReason::SettingNotSet);
            }
            let collection = Collection {
                rule,
                target: Target::named(
                    config.target.clone(),
                    data.organization_name.as_deref(),
                    format!("OpenAI {}", config.target),
                ),
                run: CollectionRun {
                    requested_scope: vec![
                        [
                            "users and invitations",
                            "projects and active API keys",
                            "organization roles",
                        ][i]
                            .into(),
                    ],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: "openai-collector@1",
                    started_at,
                    finished_at,
                },
                coverage,
            };
            let facts = evidence.facts;
            let result = portable::fit_check(config.workspace(), facts.len(), |n| {
                let mut observations: Vec<_> = facts[..n]
                    .iter()
                    .enumerate()
                    .map(|(idx, (label, detail))| Observation {
                        key: format!("resource-{idx:06}"),
                        label: label.clone(),
                        detail: detail.clone(),
                        source: if label == "People roster" {
                            "Workspace HR roster and OpenAI Admin API"
                        } else {
                            "OpenAI Admin API"
                        }
                        .into(),
                        observed_at: finished_at,
                    })
                    .collect();
                if n < facts.len() {
                    observations.push(Observation {
                        key: "omitted".into(),
                        label: "Not listed".into(),
                        detail: format!(
                            "{} additional observations omitted from the export.",
                            facts.len() - n
                        ),
                        source: "OpenAI Admin API".into(),
                        observed_at: finished_at,
                    });
                }
                CheckResult::new(
                    collection.clone(),
                    outcome,
                    observations,
                    rule.statement.to_owned(),
                )
                .with_judged(judged.clone())
                .with_settings(s.clone())
                .with_blocking_settings(missing.clone())
                .with_failing_resources(Some(evidence.failures.clone()))
            });
            portable::without_unfit_resources(config.workspace(), result)
        })
        .collect()
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = OpenaiAssessment)]
pub struct Assessment {
    pub rule_id: String,
    pub check_id: String,
    #[schema(value_type = OpenaiOutcome)]
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    pub missing_parameters: Vec<String>,
}
#[derive(Serialize, Deserialize)]
pub(super) struct Receipt {
    pub assessments: Vec<Assessment>,
    pub records: Vec<portable::Bundle>,
    pub error: Option<SourceError>,
}

#[allow(dead_code)]
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum OpenaiOutcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}
