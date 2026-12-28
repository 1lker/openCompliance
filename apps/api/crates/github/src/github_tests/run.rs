//! One run of every settings rule: each selected repository, then the installation's
//! organization, each recorded as a check through the connector contract. A source that
//! cannot be read records insufficient evidence; nothing stops the next run.

use std::{num::NonZeroU64, time::Duration};

use chrono::{DateTime, Utc};
use sqlx::{Connection as _, PgConnection};

use crate::test_settings::{self, Settings};

use super::{
    alerts::{self, AlertSettings},
    code_security, collect,
    dependabot_feed::{self, DependabotFeed, OpenFinding},
    evaluate::{self, AccountKind, Evaluation, Gap, RepositoryFacts, Source},
    linked_people, merged_checks, owners,
    rules::{
        COLLABORATORS_TWO_FACTOR, MEMBERS_TWO_FACTOR, ORGANIZATION_RULES, ORGANIZATION_TWO_FACTOR,
        REPOSITORY_RULES,
    },
    security_issues, visibility,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, FailingResource,
        Observation, RuleIdentity, Target, portable,
        store::{self, StoreError},
    },
    github_repositories::{SelectedRepository, note_read},
    github_routes::Connection,
    github_schedule::PREPARE_TIMEOUT,
    github_transport::{Installation, SourceError},
    hr_roster,
};

const COLLECTOR_VERSION: &str = "github-settings-collector@1";
const SOURCE: &str = "GitHub REST API";
/// The target of a result on the organization `account` of the GitHub at `host`. A GitHub Enterprise
/// counts organizations and repositories from 1 separately, so a repository there has the same number,
/// and the kind stands before it. `github.com` keeps the number alone: tasks, confirmations and
/// notices already name its organizations by it.
pub fn organization_target(host: &str, account: u64) -> String {
    if host == crate::github_inventory::GITHUB_COM {
        account.to_string()
    } else {
        format!("organization/{account}")
    }
}

/// Observation keys that name a permission the installation has not accepted.
pub const MISSING_PERMISSION_KEY: &str = "missing-permission-";

/// Records one evaluation as a check of `rule` on `target` for `workspace`. A result that names
/// accounts keeps as many of them as its export for the workspace allows, and counts the rest in
/// one observation, so it exports and verifies offline within the size `portable::verify` reads.
pub fn result(
    workspace: &str,
    rule: RuleIdentity,
    target: Target,
    evaluation: Evaluation,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let coverage = evaluation
        .gaps
        .iter()
        .fold(Coverage::complete(), |coverage, gap| {
            coverage.and(false, gap.reason)
        });
    let observation = |(key, label, detail): (String, String, String)| Observation {
        key,
        label,
        detail,
        source: format!("{SOURCE}, {}", target.name),
        observed_at: finished_at,
    };
    let missing: Vec<Observation> = evaluation
        .gaps
        .iter()
        .filter_map(|gap| {
            gap.permission.map(|permission| {
                observation((
                    format!("{MISSING_PERMISSION_KEY}{permission}"),
                    "Permission to accept".to_owned(),
                    permission.to_owned(),
                ))
            })
        })
        .collect();
    let (kind, named) = match evaluation.named {
        Some((kind, named)) => (Some(kind), named.min(evaluation.facts.len())),
        None => (None, 0),
    };
    let listed = evaluation.facts.len() - named;
    // Every account a failed two-factor rule names, also those the export leaves out.
    let failing: Option<Vec<FailingResource>> = (kind.is_some() && named > 0)
        .then(|| {
            evaluation.facts[listed..]
                .iter()
                .map(evaluate::named_account)
                .collect()
        })
        .flatten();
    // The result with the first `kept` named accounts.
    let keeping = |kept: usize| {
        let mut observations: Vec<Observation> = evaluation.facts[..listed + kept]
            .iter()
            .cloned()
            .map(observation)
            .collect();
        if let Some(kind) = kind.filter(|_| kept < named) {
            observations.push(observation(evaluate::left_out(kind, named - kept)));
        }
        observations.extend(missing.iter().cloned());
        CheckResult::new(
            Collection {
                rule,
                run: CollectionRun {
                    requested_scope: vec![target.id.clone()],
                    window_from: None,
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                target: target.clone(),
                coverage: coverage.clone(),
            },
            evaluation.outcome,
            observations,
            format!("{} on {}.", rule.title, target.name),
        )
        .with_failing_resources(failing.clone())
    };
    portable::without_unfit_resources(workspace, fitting(workspace, named, keeping))
}

/// The result `keeping` builds with the most of `named` named items whose export for `workspace`
/// still fits the size `portable::verify` reads.
pub fn fitting(
    workspace: &str,
    named: usize,
    keeping: impl Fn(usize) -> CheckResult,
) -> CheckResult {
    let whole = keeping(named);
    if named == 0 || portable::fits(workspace, &whole) {
        return whole;
    }
    let (mut fitting, mut over) = (0, named);
    while over - fitting > 1 {
        let middle = fitting + (over - fitting) / 2;
        if portable::fits(workspace, &keeping(middle)) {
            fitting = middle;
        } else {
            over = middle;
        }
    }
    keeping(fitting)
}

/// What one run takes from the workspace before it starts: the values of the rules that judge with
/// the operator's settings, and whose turn it is where a run may not reach every repository.
#[derive(Clone, Debug)]
pub struct RunSettings {
    pub alerts: AlertSettings,
    pub visibility: Settings,
    pub owners: Settings,
    pub linked_people: Settings,
    pub code_security: Settings,
    pub security_issues: Settings,
    pub merge_turns: merged_checks::Turns,
    /// The open Dependabot findings of the vulnerability register, when it takes Dependabot's alerts.
    pub dependabot_feed: Option<Vec<OpenFinding>>,
}

impl RunSettings {
    /// Every parameter unset, as in a workspace that set nothing.
    pub fn defaults() -> Self {
        Self {
            alerts: AlertSettings::defaults(),
            visibility: Settings::defaults(visibility::PARAMETERS.parameters),
            owners: Settings::defaults(owners::PARAMETERS.parameters),
            linked_people: Settings::defaults(linked_people::PARAMETERS.parameters),
            code_security: Settings::defaults(code_security::PARAMETERS.parameters),
            security_issues: Settings::defaults(security_issues::PARAMETERS.parameters),
            merge_turns: merged_checks::Turns::new(),
            dependabot_feed: None,
        }
    }

    /// The values as they stand now in `workspace`. A run reads them once and records them in
    /// each result, so a change applies from the next run only.
    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            alerts: AlertSettings::resolve(&mut *connection, workspace).await?,
            visibility: test_settings::resolve(
                &mut *connection,
                workspace,
                &visibility::PARAMETERS,
            )
            .await?,
            owners: test_settings::resolve(&mut *connection, workspace, &owners::PARAMETERS)
                .await?,
            linked_people: test_settings::resolve(
                &mut *connection,
                workspace,
                &linked_people::PARAMETERS,
            )
            .await?,
            code_security: test_settings::resolve(
                &mut *connection,
                workspace,
                &code_security::PARAMETERS,
            )
            .await?,
            merge_turns: merged_checks::turns(&mut *connection, workspace).await?,
            security_issues: test_settings::resolve(
                &mut *connection,
                workspace,
                &security_issues::PARAMETERS,
            )
            .await?,
            dependabot_feed: dependabot_feed::open_findings(connection, workspace).await?,
        })
    }
}

/// Connection health signals collected directly from GitHub reads during a settings run
/// (installation read, repository reads, organization reads), excluding per-repository plan or
/// feature coverage gaps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RunHealth {
    pub installation_error: Option<SourceError>,
    pub issues: Vec<CoverageReason>,
    pub reached: bool,
}

impl RunHealth {
    fn note_gap(&mut self, gap: Gap) {
        // An answer that left the fact out is no connection fault: GitHub was reached.
        if gap.answer.is_some() || gap.reason == CoverageReason::NotStated {
            self.reached = true;
        } else {
            self.issues.push(gap.reason);
        }
    }

    fn note_source<T>(&mut self, source: &Source<T>) {
        match source {
            Ok(_) => self.reached = true,
            Err(gap) => self.note_gap(*gap),
        }
    }

    fn note_optional<T>(&mut self, source: Option<&Source<T>>) {
        if let Some(source) = source {
            self.note_source(source);
        }
    }

    fn note_repository(&mut self, facts: &Result<RepositoryFacts, Gap>) {
        match facts {
            Err(gap) => self.note_gap(*gap),
            Ok(facts) => {
                self.reached = true;
                self.note_source(&facts.protection);
                self.note_source(&facts.rules);
                self.note_source(&facts.code_owners_file);
                self.note_source(&facts.dependabot_alerts);
                self.note_source(&facts.secret_scanning);
                self.note_source(&facts.code_scanning.default_setup);
                self.note_optional(facts.code_scanning.analyses.as_ref());
                self.note_optional(facts.alerts.dependabot.as_ref());
                self.note_optional(facts.alerts.code_scanning.as_ref());
                self.note_optional(facts.alerts.secret_scanning.as_ref());
                self.note_optional(facts.security_issues.as_ref());
            }
        }
    }

    fn merge(&mut self, other: Self) {
        self.reached |= other.reached;
        self.issues.extend(other.issues);
    }
}

/// Every result of one run, ready to record, along with connection health signals collected
/// directly from GitHub reads (keeping installation-level auth failures separate from missing
/// permissions, and excluding per-repository plan or feature coverage gaps).
pub(crate) async fn collect_with_status<'a>(
    connection: &Connection,
    repositories: &[SelectedRepository],
    settings: &RunSettings,
    roster: impl Into<hr_roster::LatestRef<'a>>,
) -> (RunHealth, Vec<CheckResult>, DependabotFeed) {
    let roster = roster.into();
    let started_at = Utc::now();
    let mut feed = DependabotFeed::new(started_at);
    let transport = connection.transport();
    let described = match connection.credentials() {
        Ok(credentials) => {
            tokio::time::timeout(PREPARE_TIMEOUT, transport.installation(&credentials))
                .await
                .unwrap_or(Err(SourceError::Unavailable))
                .map(|installation| (credentials, installation))
        }
        Err(error) => Err(error),
    };
    let mut health = RunHealth {
        installation_error: described.as_ref().err().copied(),
        issues: Vec::new(),
        reached: false,
    };
    let workspace = connection.workspace();
    let issue_query = security_issues::query_params(&settings.security_issues, started_at);
    let mut merges_of = Vec::with_capacity(repositories.len());
    let mut results = Vec::new();
    let mut current_repositories = Vec::with_capacity(repositories.len());
    for repository in repositories {
        let facts = match &described {
            Ok((credentials, installation)) => {
                let facts = collect::repository_with_issues(
                    transport,
                    credentials,
                    installation,
                    repository.id,
                    issue_query
                        .as_ref()
                        .map(|(label, since)| (label.as_str(), *since)),
                    settings.dependabot_feed.is_some(),
                    PREPARE_TIMEOUT,
                )
                .await;
                health.note_repository(&facts);
                facts
            }
            Err(error) => Err(collect::gap(*error)),
        };
        feed.add(
            transport.server().host(),
            repository.id.get(),
            facts.as_ref().map_err(|gap| *gap),
        );
        // The name GitHub shows now, once the repository was read; a rename or a transfer leaves
        // the name stored at selection behind.
        let current_name = facts.as_ref().map_or_else(
            |_| repository.full_name.clone(),
            |facts| facts.full_name.clone(),
        );
        current_repositories.push(SelectedRepository {
            id: repository.id,
            full_name: current_name.clone(),
        });
        let target = Target {
            id: repository.id.to_string(),
            name: current_name,
        };
        let evaluations = match &facts {
            Ok(facts) => evaluate::repository(facts).to_vec(),
            Err(gap) => vec![evaluate::unreadable(*gap); REPOSITORY_RULES.len()],
        };
        let finished_at = Utc::now();
        for (rule, evaluation) in REPOSITORY_RULES.into_iter().zip(evaluations) {
            results.push(result(
                workspace,
                rule,
                target.clone(),
                evaluation,
                started_at,
                finished_at,
            ));
        }
        let read = facts.as_ref().map_err(|gap| *gap);
        results.extend(alerts::results(
            workspace,
            &target,
            read,
            &settings.alerts,
            started_at,
            finished_at,
        ));
        results.push(visibility::result(
            workspace,
            target.clone(),
            read,
            &settings.visibility,
            started_at,
            finished_at,
        ));
        results.push(security_issues::result(
            workspace,
            target.clone(),
            read,
            &settings.security_issues,
            started_at,
            finished_at,
        ));
        merges_of.push((
            repository.id,
            target,
            facts.map(|facts| (merged_checks::rules_of(&facts), facts.default_branch)),
        ));
    }
    merges_of.sort_by_key(|(_, target, _)| {
        settings
            .merge_turns
            .get(&target.id)
            .map(|turn| turn.read_at)
    });
    let mut merge_reads = merged_checks::Budget::for_run();
    for (id, target, read) in merges_of {
        // Left out of the connection's health: the repository and its pull requests are read
        // above, and a plan or an older GitHub Enterprise may refuse this history alone.
        let merges = match (&described, &read) {
            (Ok((credentials, installation)), Ok((rules, default_branch))) => {
                let repository = merged_checks::Repository {
                    id,
                    full_name: &target.name,
                    default_branch,
                    rules: rules.as_deref(),
                    turn: settings.merge_turns.get(&target.id),
                };
                let read = merged_checks::read(
                    transport,
                    credentials,
                    installation,
                    repository,
                    started_at,
                    &mut merge_reads,
                );
                match read.await {
                    merged_checks::Reading::Judged(merges) => merges,
                    merged_checks::Reading::Kept => continue,
                }
            }
            (Err(error), _) => Err(collect::gap(*error)),
            (_, Err(gap)) => Err(*gap),
        };
        results.push(merged_checks::result(
            workspace,
            target,
            read.as_ref().ok().map(|(_, branch)| branch.as_str()),
            merges.as_ref().map_err(|gap| *gap),
            started_at,
            Utc::now(),
        ));
    }
    if let (Ok((credentials, _)), Some(open)) = (&described, &settings.dependabot_feed) {
        feed.ask_about_missing(transport, credentials, open, PREPARE_TIMEOUT)
            .await;
    }
    if let Ok((credentials, installation)) = &described
        && installation.organization
    {
        let (org_health, org_results) = organization_with_health(
            workspace,
            transport,
            credentials,
            installation,
            &current_repositories,
            settings,
            roster,
            started_at,
            PREPARE_TIMEOUT,
        )
        .await;
        health.merge(org_health);
        results.extend(org_results);
    }
    let server = transport.server();
    if !server.is_github_com() {
        results = results
            .into_iter()
            .map(|result| naming_server(workspace, result, server.host()))
            .collect();
    }
    (health, results, feed)
}

/// `result` with the GitHub Enterprise it was read from, which its target's name does not say. One
/// whose export is full already stays as it is.
fn naming_server(workspace: &str, result: CheckResult, host: &str) -> CheckResult {
    let named = result.clone().with_observations(vec![Observation {
        key: "github-server".to_owned(),
        label: "GitHub Enterprise".to_owned(),
        detail: format!("Read from {host}."),
        source: SOURCE.to_owned(),
        observed_at: result.collection().run.finished_at,
    }]);
    if portable::fits(workspace, &named) {
        named
    } else {
        result
    }
}

/// Every result of one run, ready to record. The rules that judge with the operator's settings
/// use `settings`, which the run read before it started and each of their results records.
pub async fn collect(
    connection: &Connection,
    repositories: &[SelectedRepository],
    settings: &RunSettings,
    roster: Option<&hr_roster::Recorded>,
) -> Vec<CheckResult> {
    collect_with_status(connection, repositories, settings, roster)
        .await
        .1
}

/// Same as [`collect`], accepting the full [`hr_roster::Latest`] state so multi-HR conflicts fail
/// closed.
pub(crate) async fn collect_latest(
    connection: &Connection,
    repositories: &[SelectedRepository],
    settings: &RunSettings,
    roster: &hr_roster::Latest,
) -> (Vec<CheckResult>, DependabotFeed) {
    let (_, results, feed) = collect_with_status(connection, repositories, settings, roster).await;
    (results, feed)
}

/// Every organization rule's result on the installation's organization, in
/// [`ORGANIZATION_RULES`] order. The organization and each kind of account have `limit` to be
/// read: one that runs out of time is recorded as insufficient evidence and leaves the others
/// read.
#[allow(clippy::too_many_arguments)]
pub async fn organization(
    workspace: &str,
    transport: &crate::github_transport::GitHubTransport,
    credentials: &crate::github_transport::AppCredentials,
    installation: &Installation,
    selected_repositories: &[SelectedRepository],
    settings: &RunSettings,
    roster: Option<&hr_roster::Recorded>,
    started_at: DateTime<Utc>,
    limit: Duration,
) -> Vec<CheckResult> {
    organization_with_health(
        workspace,
        transport,
        credentials,
        installation,
        selected_repositories,
        settings,
        hr_roster::LatestRef::from(roster),
        started_at,
        limit,
    )
    .await
    .1
}

#[allow(clippy::too_many_arguments)]
async fn organization_with_health(
    workspace: &str,
    transport: &crate::github_transport::GitHubTransport,
    credentials: &crate::github_transport::AppCredentials,
    installation: &Installation,
    selected_repositories: &[SelectedRepository],
    settings: &RunSettings,
    roster: hr_roster::LatestRef<'_>,
    started_at: DateTime<Utc>,
    limit: Duration,
) -> (RunHealth, Vec<CheckResult>) {
    let mut health = RunHealth::default();
    let two_factor = match tokio::time::timeout(
        limit,
        collect::organization(transport, credentials, installation),
    )
    .await
    {
        Ok(facts) => {
            health.note_source(&facts.rest);
            health.note_optional(facts.graphql.as_ref());
            evaluate::organization_two_factor(&facts)
        }
        Err(_) => {
            health.issues.push(CoverageReason::SourceUnavailable);
            evaluate::organization_unreadable(Gap::because(CoverageReason::SourceUnavailable))
        }
    };
    let account_lists =
        collect::two_factor_accounts(transport, credentials, installation, limit).await;
    for accounts in &account_lists {
        health.note_source(&accounts.all);
        health.note_source(&accounts.disabled);
        health.note_source(&accounts.insecure);
    }
    let org_owners =
        collect::organization_owners(transport, credentials, installation, limit).await;
    health.note_source(&org_owners);
    let invitations =
        collect::organization_invitations(transport, credentials, installation, limit).await;
    health.note_source(&invitations);
    let org_accounts = linked_people::OrganizationAccountsFacts {
        members: account_lists
            .iter()
            .find(|accounts| accounts.kind == AccountKind::Members)
            .map(|accounts| accounts.all.clone())
            .unwrap_or_else(|| Err(Gap::because(CoverageReason::SourceUnavailable))),
        outside_collaborators: account_lists
            .iter()
            .find(|accounts| accounts.kind == AccountKind::OutsideCollaborators)
            .map(|accounts| accounts.all.clone())
            .unwrap_or_else(|| Err(Gap::because(CoverageReason::SourceUnavailable))),
        invitations,
    };
    let code_sec =
        collect::code_security_configurations(transport, credentials, installation, limit).await;
    health.note_source(&code_sec.defaults);
    health.note_source(&code_sec.configurations);
    health.note_source(&code_sec.attachments);
    let accounts = account_lists.iter().map(|accounts| {
        (
            account_rule(accounts.kind),
            evaluate::two_factor_accounts(accounts),
        )
    });
    let target = Target {
        id: organization_target(transport.server().host(), installation.account_id.get()),
        name: installation.account_login.clone(),
    };
    let finished_at = Utc::now();
    let mut results: Vec<CheckResult> = [(ORGANIZATION_TWO_FACTOR, two_factor)]
        .into_iter()
        .chain(accounts)
        .map(|(rule, evaluation)| {
            result(
                workspace,
                rule,
                target.clone(),
                evaluation,
                started_at,
                finished_at,
            )
        })
        .collect();
    results.push(owners::result(
        workspace,
        target.clone(),
        &org_owners,
        &settings.owners,
        started_at,
        finished_at,
    ));
    results.push(linked_people::result(
        workspace,
        target.clone(),
        &org_accounts,
        roster,
        &settings.linked_people,
        started_at,
        finished_at,
    ));
    results.push(code_security::result(
        workspace,
        target,
        &code_sec,
        selected_repositories,
        &settings.code_security,
        started_at,
        finished_at,
    ));
    (health, results)
}

/// The rule that tests one kind of the organization's accounts.
fn account_rule(kind: AccountKind) -> RuleIdentity {
    match kind {
        AccountKind::Members => MEMBERS_TWO_FACTOR,
        AccountKind::OutsideCollaborators => COLLABORATORS_TWO_FACTOR,
    }
}

/// Records every result of a run through `installation` in the caller's transaction, which holds
/// the sign-in policy (and, for a scheduled job, its claim) until it commits. Each check is written
/// under its own savepoint, so one refused write leaves the others recorded.
pub async fn record(
    transaction: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
    results: &[CheckResult],
) -> Result<usize, StoreError> {
    record_with_batch_key(transaction, workspace, installation, results, None).await
}

/// Like [`record`], attaching an explicit `batch_key` to every emitted `check_failed` notification
/// event so a scheduled GitHub run's settings checks batch with its PR captures.
pub(crate) async fn record_with_batch_key(
    transaction: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
    results: &[CheckResult],
    batch_key: Option<&str>,
) -> Result<usize, StoreError> {
    if let Some(started_at) = results.iter().map(|r| r.collection().run.started_at).min() {
        let targets: Vec<String> = results
            .iter()
            .map(|result| result.collection().target.id.clone())
            .collect();
        let mut write = transaction.begin().await?;
        note_read(&mut write, workspace, &targets, started_at).await?;
        write.commit().await?;
    }
    let mut recorded = 0;
    let mut failure = None;
    for result in results {
        match record_one(transaction, workspace, installation, result, batch_key).await {
            Ok(()) => recorded += 1,
            Err(error) => failure = Some(error),
        }
    }
    match failure {
        Some(error) if recorded == 0 => Err(error),
        _ => Ok(recorded),
    }
}

/// Records one result and, for an organization rule, the installation it was read through, so
/// that coverage and the settings report count it only while the connection uses that
/// installation.
async fn record_one(
    transaction: &mut PgConnection,
    workspace: &str,
    installation: NonZeroU64,
    result: &CheckResult,
    batch_key: Option<&str>,
) -> Result<(), StoreError> {
    let mut write = transaction.begin().await?;
    let check_id = store::record_with_batch_key(&mut write, workspace, result, batch_key).await?;
    let rule = result.collection().rule.id;
    if ORGANIZATION_RULES
        .iter()
        .any(|organization| organization.id == rule)
    {
        sqlx::query(
            "INSERT INTO github_organization_reads (workspace_id, check_id, installation_id)
             VALUES ($1, $2, $3::text::numeric)
             ON CONFLICT (workspace_id, check_id) DO NOTHING",
        )
        .bind(workspace)
        .bind(&check_id)
        .bind(installation.to_string())
        .execute(&mut *write)
        .await?;
    }
    write.commit().await?;
    Ok(())
}
