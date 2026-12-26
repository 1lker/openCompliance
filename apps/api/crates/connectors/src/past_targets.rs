//! What the connectors were to read at a past moment, for a report that says what a test's results
//! counted for then: the past reading of `checks::left_by_aws_account`, `aws_account_unread`,
//! `repository_unread` and `target_never_read`. Trends and the evidence archive share it.

use std::collections::{BTreeMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use sqlx::{FromRow, PgConnection};

use crate::{
    checks::{CHOSEN_TARGET_PROVIDERS, PASS_COUNTS_DAYS},
    connector_contract::{Provider, github},
};

/// The latest run of a test on a target, as a report holds it.
pub trait TargetRun {
    fn target_id(&self) -> &str;
    fn checked_at(&self) -> DateTime<Utc>;
}

/// The target without the number of a pull request: that one's target is its repository's ID, a mark
/// and its number.
fn read_target(run: &impl TargetRun) -> &str {
    run.target_id().split('#').next().unwrap_or_default()
}

/// An AWS account connected beside the first one. A test that passes on the others does not speak
/// for it (`checks::aws_account_unread`), and once a member stops reading it, its results no
/// longer say anything about the workspace (`checks::left_by_aws_account`).
#[derive(FromRow)]
struct AwsAccount {
    account_id: String,
    added_at: DateTime<Utc>,
    removed_at: Option<DateTime<Utc>>,
}

impl AwsAccount {
    /// Whether `run` read this account and no longer counted at `end`.
    fn left(&self, run: &impl TargetRun, end: DateTime<Utc>) -> bool {
        run.target_id() == self.account_id
            && (self.removed_at.is_some_and(|at| at < end)
                || (self.added_at < end && run.checked_at() < self.added_at))
    }

    /// Whether it was connected at `end` and none of a test's latest runs had read it by then.
    fn unread(&self, runs: &[&impl TargetRun], end: DateTime<Utc>) -> bool {
        self.added_at < end
            && self.removed_at.is_none_or(|at| at >= end)
            && !runs.iter().any(|run| run.target_id() == self.account_id)
    }
}

/// A repository a member took out of scope and back. A test that passes on the others does not speak
/// for it until a run reads it again (`checks::repository_unread`). One for each time it was out of scope.
#[derive(FromRow)]
pub struct ReturnedRepository {
    provider: String,
    repository_id: String,
    returned_at: DateTime<Utc>,
    dropped_at: Option<DateTime<Utc>>,
}

impl ReturnedRepository {
    /// Whether `run` read it.
    pub fn is_read_by(&self, run: &impl TargetRun) -> bool {
        read_target(run) == self.repository_id
    }

    /// Whether it was back in scope at `end`, in the account the connector read then, and the latest
    /// of a test's `runs` on it was before it came back.
    fn unread(&self, provider: &str, runs: &[&impl TargetRun], end: DateTime<Utc>) -> bool {
        self.provider == provider
            && self.returned_at < end
            && self.dropped_at.is_none_or(|at| at >= end)
            && runs
                .iter()
                .filter(|run| self.is_read_by(**run))
                .map(|run| run.checked_at())
                .max()
                .is_some_and(|read_at| read_at <= self.returned_at)
    }
}

/// A repository the workspace listed, and since when it is selected, or a subscription or project,
/// since when it is to be read and until when it was. A test that passes on the others does not speak
/// for a selected one while no run has read it (`checks::target_never_read`).
#[derive(FromRow)]
struct ChosenTarget {
    provider: String,
    target_id: String,
    since: Option<DateTime<Utc>>,
    removed_at: Option<DateTime<Utc>>,
}

impl ChosenTarget {
    /// Whether the connector was to read it at `end`.
    fn is_chosen(&self, end: DateTime<Utc>) -> bool {
        self.since.is_some_and(|since| since < end) && self.removed_at.is_none_or(|at| at >= end)
    }
}

/// Every account, repository, subscription and project of a workspace whose reading over time decides
/// what a test's result says.
pub struct PastTargets {
    accounts: Vec<AwsAccount>,
    repositories: Vec<ReturnedRepository>,
    chosen: Vec<ChosenTarget>,
}

impl PastTargets {
    pub async fn load(connection: &mut PgConnection, workspace: &str) -> Result<Self, sqlx::Error> {
        let accounts = sqlx::query_as(
            "SELECT account_id, added_at, removed_at FROM aws_accounts WHERE workspace_id = $1",
        )
        .bind(workspace)
        .fetch_all(&mut *connection)
        .await?;
        let repositories = sqlx::query_as(
            "SELECT provider, repository_id, returned_at, dropped_at FROM connector_repositories_left
             WHERE workspace_id = $1 AND returned_at IS NOT NULL
             UNION ALL
             SELECT provider, repository_id, returned_at, dropped_at
             FROM connector_repositories_left_before WHERE workspace_id = $1",
        )
        .bind(workspace)
        .fetch_all(&mut *connection)
        .await?;
        let chosen = sqlx::query_as(
            "SELECT asked.provider, known.target_id, chosen.since, NULL::timestamptz AS removed_at
             FROM unnest($2::text[]) AS asked(provider)
             CROSS JOIN LATERAL connector_known_targets($1, asked.provider) known
             LEFT JOIN LATERAL connector_chosen_targets($1, asked.provider) chosen USING (target_id)
             UNION ALL
             -- A past day keeps what it said of a never read repository, subscription or project taken
             -- off since.
             SELECT provider, repository_id, since, until
             FROM connector_repositories_chosen_before WHERE workspace_id = $1
             UNION ALL
             SELECT provider, target_id, since, removed_at FROM connector_read_targets
             WHERE workspace_id = $1 AND removed_at IS NOT NULL",
        )
        .bind(workspace)
        .bind(CHOSEN_TARGET_PROVIDERS.map(Provider::as_str).to_vec())
        .fetch_all(connection)
        .await?;
        Ok(Self {
            accounts,
            repositories,
            chosen,
        })
    }

    /// Whether the workspace never had one: then every test read all it was to read.
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty() && self.repositories.is_empty() && self.chosen.is_empty()
    }

    /// Whether `run` read an AWS account that was no longer connected at `end`, or connected again
    /// since the run.
    pub fn account_left(&self, provider: &str, run: &impl TargetRun, end: DateTime<Utc>) -> bool {
        self.accounts_of(provider)
            .any(|account| account.left(run, end))
    }

    /// Whether an AWS account was connected at `end` that none of a test's latest `runs` had read.
    pub fn misses_account(
        &self,
        provider: &str,
        runs: &[&impl TargetRun],
        end: DateTime<Utc>,
    ) -> bool {
        self.accounts_of(provider)
            .any(|account| account.unread(runs, end))
    }

    fn accounts_of(&self, provider: &str) -> impl Iterator<Item = &AwsAccount> {
        let is_aws = provider == Provider::Aws.as_str();
        self.accounts.iter().filter(move |_| is_aws)
    }

    /// Whether a repository was back in scope at `end` that a test's latest `runs` had not read again.
    pub fn misses_returned(
        &self,
        provider: &str,
        runs: &[&impl TargetRun],
        end: DateTime<Utc>,
    ) -> bool {
        self.repositories
            .iter()
            .any(|known| known.unread(provider, runs, end))
    }

    /// Whether a target chosen at `end` is in none of a test's latest `runs`, while another one is.
    pub fn misses_target(
        &self,
        provider: &str,
        runs: &[&impl TargetRun],
        end: DateTime<Utc>,
    ) -> bool {
        let read: HashSet<&str> = runs.iter().map(|run| read_target(*run)).collect();
        let is_read = |target: &ChosenTarget| read.contains(target.target_id.as_str());
        let mut own = self
            .chosen
            .iter()
            .filter(|target| target.provider == provider);
        own.clone().any(is_read) && own.any(|target| target.is_chosen(end) && !is_read(target))
    }

    /// The repositories that were back in scope at `end` and that `rule` had not read again, by its
    /// latest `runs`; for the pull requests by the `scheduled` runs, by repository.
    pub fn returned_unread<R: TargetRun>(
        &self,
        provider: &str,
        rule: &str,
        runs: &[&R],
        scheduled: &BTreeMap<&str, &R>,
        end: DateTime<Utc>,
    ) -> Vec<&ReturnedRepository> {
        self.repositories
            .iter()
            .filter(|known| match scheduled.get(known.repository_id.as_str()) {
                Some(run) if rule == github::RULE.id => known.unread(provider, &[*run], end),
                _ => known.unread(provider, runs, end),
            })
            .collect()
    }

    /// Whether a pass of the connector test `rule` did not speak for everything it was to read at
    /// `end`: an account, repository, subscription or project was in none of its latest `runs`. The
    /// schedule reads a repository for the pull requests, not each of them.
    pub fn leaves_unread<R: TargetRun>(
        &self,
        provider: &str,
        rule: &str,
        runs: &[&R],
        scheduled: &BTreeMap<&str, &R>,
        end: DateTime<Utc>,
    ) -> bool {
        let is_missing = if rule == github::RULE.id {
            let reads: Vec<&R> = scheduled.values().copied().collect();
            let from = end - Duration::days(i64::from(PASS_COUNTS_DAYS));
            reads.iter().any(|run| run.checked_at() >= from)
                && self.misses_target(provider, &reads, end)
        } else {
            self.misses_target(provider, runs, end)
        };
        is_missing
            || self.misses_account(provider, runs, end)
            || !self
                .returned_unread(provider, rule, runs, scheduled, end)
                .is_empty()
    }
}
