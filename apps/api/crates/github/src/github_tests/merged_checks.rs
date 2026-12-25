//! Whether every pull request merged into the default branch had passed its required checks when
//! it was merged.
//!
//! Rests on GitHub's own evaluation of the branch's rules at that moment (a "rule suite"), kept
//! for each push to the branch: what the settings require today says nothing about an earlier
//! merge, and the checks of a commit can be run again, or deleted, after it. A merge GitHub no
//! longer states an evaluation for never passes.
//! https://docs.github.com/en/rest/repos/rule-suites

use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    num::NonZeroU64,
};

use chrono::{DateTime, Duration, Utc};
use futures_util::future::join_all;
use serde_json::Value;
use tokio::time::Instant;

use super::{
    collect,
    evaluate::{Gap, RepositoryFacts, unread},
    rules::{ADMINISTRATION, CONTENTS, MERGED_WITH_PASSING_CHECKS, METADATA, PULL_REQUESTS},
    run,
    security_issues::{clean_inline, fact},
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, FailingResource,
        Observation, Outcome, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when, passed_unless_empty,
    },
    github_refusal::SettingAnswer,
    github_transport::{AppCredentials, GitHubTransport, Installation, SourceError},
};

const COLLECTOR_VERSION: &str = "github-settings-collector@1";
const SOURCE: &str = "GitHub REST API";
/// How many days of merges each run judges. Longer than the usual daily schedule, so a run that did
/// not happen leaves no merge unread, and well within what GitHub still states.
pub const WINDOW_DAYS: i64 = 7;
/// Merges newer than this wait for the next run: GitHub may not list their evaluation yet.
const SETTLE_MINUTES: i64 = 10;
/// The listing of evaluations covers GitHub's longest period, so one at the edge of the window is
/// not cut off.
const SUITES_PERIOD: &str = "month";
/// The most evaluations one run reads for all its repositories, one request each: a fifth of the
/// 5,000 requests an installation has at least an hour.
/// https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api
const RUN_READS: usize = 1_000;
/// How long one run may take for them, so its other results are recorded within the run's lease.
const RUN_SECONDS: u64 = 60;
const READS_AT_ONCE: usize = 8;
/// A merge queue puts several pull requests on the branch with one push. The push of a merge is
/// looked for among the nearest ones within these minutes.
const SAME_PUSH_MINUTES: i64 = 5;
const SAME_PUSH_CANDIDATES: usize = 3;
/// GitHub's largest page, for the commits of one push.
const PUSH_COMMITS: &str = "100";
/// The characters of GitHub's own reason a result keeps for one pull request.
const REASON_CHARS: usize = 300;
/// The characters of a commit ID a result shows.
const COMMIT_CHARS: usize = 12;

/// The rules that hold a merge back until checks pass: required status checks, and required
/// workflows of a ruleset.
const CHECK_RULES: [&str; 2] = ["required_status_checks", "workflows"];

const NO_EVALUATION: &str = "how it judged the rules of the branch for the merge";

pub const CATALOG: CatalogRule = CatalogRule {
    rule: MERGED_WITH_PASSING_CHECKS,
    resource_scope: "Every pull request merged into the default branch of each repository selected for the GitHub connection in the last 7 days.",
    how_to_fix: "Find out why each listed pull request was merged before its required checks passed, and run the checks on the merged change. Then take people and apps that do not need it off the bypass list of the ruleset, or turn on “Do not allow bypassing the above settings” in the branch protection rule. When no check was required, require status checks for the default branch.",
    versions: &[RuleVersion {
        version: MERGED_WITH_PASSING_CHECKS.version,
        why_it_matters: Some(
            "Someone who may bypass the rules can merge a change that never passed its checks.",
        ),
        checks: "Every pull request merged into the default branch in the 7 days before the run, and GitHub's own evaluation of the branch's rules when each was merged, read with Pull requests (read) and Administration (read). Required status checks of branch protection and rulesets and the required workflows of a ruleset count; rules in evaluate mode do not. GitHub counts a skipped or neutral check as passed. Pull requests a merge queue put on the branch together are found through the commits of that push, read with Contents (read). A merge in the last 10 minutes waits for the next run.",
        passes_when: "Every merge in the period was read, and GitHub states for each that its required checks had passed.",
        fails_when: "GitHub states for at least one merge that a required check had not passed, for example because someone bypassed the rule.",
        insufficient_when: "No failure was found and the merges or GitHub's evaluations could not be read in full, for example because the GitHub App has not been granted Administration (read), GitHub limited requests, or more merges were made than one run reads (1,000 for all repositories together); GitHub states no evaluation for a merge; the ruleset that required the checks was deleted since; or no check was required when a pull request was merged.",
    }],
};

/// What one run may still spend on evaluations, over all its repositories.
pub struct Budget {
    deadline: Instant,
    reads: usize,
}

impl Budget {
    pub fn for_run() -> Self {
        Self {
            deadline: Instant::now() + std::time::Duration::from_secs(RUN_SECONDS),
            reads: RUN_READS,
        }
    }
}

/// What GitHub states about the required checks of one merge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Standing {
    Passed,
    /// A required check had not passed, with GitHub's reasons.
    NotPassed(Vec<String>),
    /// GitHub judged the branch's rules, and none of them required a check.
    NoneRequired,
    Unread(Gap),
}

impl Standing {
    /// The order a result lists merges in: what needs attention first.
    fn order(&self) -> u8 {
        match self {
            Self::NotPassed(_) => 0,
            Self::Unread(_) => 1,
            Self::NoneRequired => 2,
            Self::Passed => 3,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Merge {
    pub number: u64,
    /// The commit the merge left on the branch.
    pub commit: String,
    pub merged_at: DateTime<Utc>,
    pub standing: Standing,
}

/// The merges of one repository in the window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Merges {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub merges: Vec<Merge>,
    /// Why merges may be missing from the list.
    pub gap: Option<Gap>,
}

/// One evaluation of the branch's rules for a push that reached the branch.
#[derive(Clone, Debug)]
struct Suite {
    id: u64,
    before: Option<String>,
    after: String,
    pushed_at: DateTime<Utc>,
    bypassed: bool,
}

fn time(record: &Value, key: &str) -> Option<DateTime<Utc>> {
    let text = record.get(key)?.as_str()?;
    Some(DateTime::parse_from_rfc3339(text).ok()?.to_utc())
}

fn text(record: &Value, key: &str) -> Option<String> {
    let text = record.get(key)?.as_str()?;
    (!text.is_empty()).then(|| text.to_owned())
}

/// The suite of a push that reached the branch; `None` for one GitHub refused, and for one whose
/// fields it leaves out.
fn suite(record: &Value) -> Option<Suite> {
    let result = record.get("result")?.as_str()?;
    if !matches!(result, "pass" | "bypass") {
        return None;
    }
    Some(Suite {
        id: record.get("id")?.as_u64()?,
        before: text(record, "before_sha"),
        after: text(record, "after_sha")?,
        pushed_at: time(record, "pushed_at")?,
        bypassed: result == "bypass",
    })
}

/// What one suite states about the checks the branch required.
fn standing(suite: &Suite, detail: &Value) -> Standing {
    let evaluations = detail.get("rule_evaluations").and_then(Value::as_array);
    let (Some(evaluations), Some(after)) = (evaluations, text(detail, "after_sha")) else {
        return Standing::Unread(Gap::not_stated(NO_EVALUATION));
    };
    if after != suite.after {
        return Standing::Unread(Gap::because(CoverageReason::Contradictory));
    }
    let mut passed = false;
    let mut unstated = None;
    let mut reasons = Vec::new();
    for evaluation in evaluations {
        let field = |key| evaluation.get(key).and_then(Value::as_str);
        match field("rule_type") {
            Some(kind) if CHECK_RULES.contains(&kind) => {}
            Some(_) => continue,
            None => {
                unstated = Some("which rule of the branch it judged for the merge");
                continue;
            }
        }
        match (field("enforcement"), field("result")) {
            (Some("evaluate"), _) => {}
            (Some("active"), Some("pass")) => passed = true,
            (Some("active"), Some("fail")) => reasons.push(
                clean_inline(field("details").unwrap_or_default())
                    .chars()
                    .take(REASON_CHARS)
                    .collect(),
            ),
            (Some("deleted ruleset"), _) => {
                unstated = Some("whether a ruleset that was deleted since was in force");
            }
            _ => unstated = Some("whether the required checks had passed"),
        }
    }
    match unstated {
        _ if !reasons.is_empty() => Standing::NotPassed(reasons),
        Some(left_out) => Standing::Unread(Gap::not_stated(left_out)),
        None if passed => Standing::Passed,
        None => Standing::NoneRequired,
    }
}

/// Reads one repository with a token of its own.
struct Reader<'a> {
    transport: &'a GitHubTransport,
    token: String,
    owner: &'a str,
    name: &'a str,
    branch: &'a str,
    contents: bool,
    budget: &'a mut Budget,
}

impl Reader<'_> {
    /// Every pull request merged into the branch between `from` and `to`, and why some may be
    /// missing. GitHub lists them by their last update, which is never before the merge.
    async fn merged(
        &self,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> (BTreeMap<u64, Merge>, Option<Gap>) {
        let path = ["repos", self.owner, self.name, "pulls"];
        let query = [
            ("state", "closed"),
            ("base", self.branch),
            ("sort", "updated"),
            ("direction", "desc"),
        ];
        let updated = |row: &Value| time(row, "updated_at");
        let (mut rows, mut error) = self
            .transport
            .read_growing_pages(
                &self.token,
                &path,
                &query,
                |row| updated(row).is_some_and(|at| at < from),
                self.budget.deadline,
            )
            .await;
        // A pull request somebody touched while the pages were read moved to the top, perhaps
        // from a page that was not read yet.
        if let Some(newest) = rows.first().and_then(updated) {
            let (again, failed) = self
                .transport
                .read_growing_pages(
                    &self.token,
                    &path,
                    &query,
                    |row| updated(row).is_some_and(|at| at < newest),
                    self.budget.deadline,
                )
                .await;
            rows.extend(again);
            error = error.or(failed);
        }
        let mut gap = error.map(collect::page_gap);
        let mut merges = BTreeMap::new();
        for row in &rows {
            let merged_at = match row.get("merged_at") {
                Some(Value::Null) => continue,
                _ => time(row, "merged_at"),
            };
            let (Some(number), Some(merged_at), Some(_)) = (
                row.get("number").and_then(Value::as_u64),
                merged_at,
                updated(row),
            ) else {
                gap = gap.or(Some(Gap::not_stated(
                    "the number or dates of a pull request",
                )));
                continue;
            };
            if merged_at < from || merged_at > to {
                continue;
            }
            let commit = text(row, "merge_commit_sha");
            let standing = Standing::Unread(Gap::not_stated(if commit.is_some() {
                NO_EVALUATION
            } else {
                "the commit a pull request was merged as"
            }));
            merges.insert(
                number,
                Merge {
                    number,
                    commit: commit.unwrap_or_default(),
                    merged_at,
                    standing,
                },
            );
        }
        (merges, gap)
    }

    /// Every evaluation GitHub still states for a push that reached the branch.
    async fn suites(&self) -> (Vec<Suite>, Option<Gap>) {
        let branch = format!("refs/heads/{}", self.branch);
        let (rows, error) = self
            .transport
            .read_growing_pages(
                &self.token,
                &["repos", self.owner, self.name, "rulesets", "rule-suites"],
                &[("ref", &branch), ("time_period", SUITES_PERIOD)],
                |_| false,
                self.budget.deadline,
            )
            .await;
        (
            rows.iter().filter_map(suite).collect(),
            error.map(collect::page_gap),
        )
    }

    /// The commits the push of `suite` added, when one page holds them all.
    async fn commits_of(&mut self, suite: &Suite) -> Result<BTreeSet<String>, Gap> {
        if !self.contents {
            return Err(Gap::missing(CONTENTS));
        }
        let Some(before) = &suite.before else {
            return Ok(BTreeSet::new());
        };
        let answer = self
            .get(
                &["repos", self.owner, self.name, "commits"],
                &[("sha", &suite.after), ("per_page", PUSH_COMMITS)],
            )
            .await?;
        let listed: Vec<String> = answer
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|commit| text(commit, "sha"))
            .collect();
        // Listed newest first, so those above the push before are this push's own.
        Ok(match listed.iter().position(|commit| commit == before) {
            Some(end) => listed.into_iter().take(end).collect(),
            None => BTreeSet::new(),
        })
    }

    async fn get(&self, path: &[&str], query: &[(&str, &str)]) -> Result<Value, Gap> {
        let read = self.transport.read_setting(&self.token, path, query);
        match tokio::time::timeout_at(self.budget.deadline, read).await {
            Ok(Ok(SettingAnswer::Body(body))) => Ok(body),
            Ok(Ok(SettingAnswer::Forbidden(reason))) => Err(collect::forbidden_gap(reason)),
            Ok(Ok(SettingAnswer::NotFound)) => Err(Gap::not_stated(NO_EVALUATION)),
            Ok(Ok(SettingAnswer::Empty(_))) => Err(collect::gap(SourceError::InvalidResponse)),
            Ok(Err(error)) => Err(collect::gap(error)),
            Err(_) => Err(collect::gap(SourceError::Unavailable)),
        }
    }

    /// The suite of each merge, by its number: the one of the push that left its commit on the
    /// branch, or of the merge queue's push that holds it.
    async fn pushes(
        &mut self,
        merges: &mut BTreeMap<u64, Merge>,
        suites: &[Suite],
    ) -> BTreeMap<u64, Suite> {
        let away = |merge: &Merge, suite: &Suite| (suite.pushed_at - merge.merged_at).abs();
        let mut found = BTreeMap::new();
        let mut commits: BTreeMap<u64, Result<BTreeSet<String>, Gap>> = BTreeMap::new();
        for merge in merges.values_mut().filter(|merge| !merge.commit.is_empty()) {
            let own = suites
                .iter()
                .filter(|suite| suite.after == merge.commit)
                .min_by_key(|suite| away(merge, suite));
            if let Some(suite) = own {
                found.insert(merge.number, suite.clone());
                continue;
            }
            let mut near: Vec<&Suite> = suites
                .iter()
                .filter(|suite| away(merge, suite) <= Duration::minutes(SAME_PUSH_MINUTES))
                .collect();
            near.sort_by_key(|suite| away(merge, suite));
            for suite in near.into_iter().take(SAME_PUSH_CANDIDATES) {
                if let Entry::Vacant(unread) = commits.entry(suite.id) {
                    let read = if self.budget.reads == 0 {
                        Err(collect::gap(SourceError::Unavailable))
                    } else {
                        self.budget.reads -= 1;
                        self.commits_of(suite).await
                    };
                    unread.insert(read);
                }
                match &commits[&suite.id] {
                    Ok(pushed) if pushed.contains(&merge.commit) => {
                        found.insert(merge.number, suite.clone());
                        break;
                    }
                    Ok(_) => {}
                    Err(gap) => merge.standing = Standing::Unread(*gap),
                }
            }
        }
        found
    }

    /// What each of `suites` states, read a few at a time: bypassed ones first, then the newest,
    /// so a run that must stop early has read what can fail.
    async fn standings(&mut self, mut suites: Vec<Suite>) -> BTreeMap<u64, Standing> {
        suites.sort_by_key(|suite| {
            (
                !suite.bypassed,
                std::cmp::Reverse(suite.pushed_at),
                suite.id,
            )
        });
        suites.dedup_by_key(|suite| suite.id);
        let left = suites.split_off(suites.len().min(self.budget.reads));
        self.budget.reads -= suites.len();
        let too_many = Gap {
            detail: Some("more merges were made than one run reads"),
            ..Gap::because(CoverageReason::RateLimit)
        };
        let mut standings: BTreeMap<u64, Standing> = left
            .iter()
            .map(|suite| (suite.id, Standing::Unread(too_many)))
            .collect();
        let mut stopped = None;
        for some in suites.chunks(READS_AT_ONCE) {
            if let Some(gap) = stopped {
                standings.extend(some.iter().map(|suite| (suite.id, Standing::Unread(gap))));
                continue;
            }
            let reader = &*self;
            let read = join_all(some.iter().map(|suite| async move {
                let id = suite.id.to_string();
                let path = [
                    "repos",
                    reader.owner,
                    reader.name,
                    "rulesets",
                    "rule-suites",
                    &id,
                ];
                (suite, reader.get(&path, &[]).await)
            }))
            .await;
            for (suite, answer) in read {
                let standing = match answer {
                    Ok(detail) => standing(suite, &detail),
                    Err(gap) => {
                        // Asking on after a refusal for too many requests makes GitHub refuse longer.
                        if matches!(
                            gap.reason,
                            CoverageReason::RateLimit | CoverageReason::CredentialRefused
                        ) {
                            stopped = Some(gap);
                        }
                        Standing::Unread(gap)
                    }
                };
                standings.insert(suite.id, standing);
            }
        }
        standings
    }
}

/// Reads the merges of one repository in the [`WINDOW_DAYS`] before `started_at`, and what GitHub
/// states about the required checks of each.
pub async fn read(
    transport: &GitHubTransport,
    credentials: &AppCredentials,
    installation: &Installation,
    repository_id: NonZeroU64,
    facts: &RepositoryFacts,
    started_at: DateTime<Utc>,
    budget: &mut Budget,
) -> Result<Merges, Gap> {
    let to = started_at - Duration::minutes(SETTLE_MINUTES);
    let from = started_at - Duration::days(WINDOW_DAYS);
    for permission in [PULL_REQUESTS, ADMINISTRATION] {
        collect::require(installation, permission)?;
    }
    let contents = collect::granted(installation, CONTENTS);
    let mut permissions = vec![METADATA, PULL_REQUESTS, ADMINISTRATION];
    permissions.extend(contents.then_some(CONTENTS));
    let (owner, name) = facts
        .full_name
        .split_once('/')
        .ok_or_else(|| Gap::because(CoverageReason::SourceUnavailable))?;
    let token = tokio::time::timeout_at(
        budget.deadline,
        transport.settings_token(credentials, Some(&[repository_id]), &permissions),
    )
    .await
    .unwrap_or(Err(SourceError::Unavailable))
    .map_err(collect::gap)?;
    let mut reader = Reader {
        transport,
        token,
        owner,
        name,
        branch: &facts.default_branch,
        contents,
        budget,
    };
    let (mut merges, gap) = reader.merged(from, to).await;
    if !merges.is_empty() {
        let (suites, unlisted) = reader.suites().await;
        if let Some(gap) = unlisted {
            for merge in merges.values_mut().filter(|merge| !merge.commit.is_empty()) {
                merge.standing = Standing::Unread(gap);
            }
        }
        let pushes = reader.pushes(&mut merges, &suites).await;
        let standings = reader.standings(pushes.values().cloned().collect()).await;
        for (number, suite) in pushes {
            if let (Some(merge), Some(standing)) =
                (merges.get_mut(&number), standings.get(&suite.id))
            {
                merge.standing = standing.clone();
            }
        }
    }
    Ok(Merges {
        from,
        to,
        merges: merges.into_values().collect(),
        gap,
    })
}

fn merge_detail(merge: &Merge) -> String {
    let commit: String = merge.commit.chars().take(COMMIT_CHARS).collect();
    let merged = format!(
        "Merged {}",
        format_when(Some(merge.merged_at), "at an unknown time")
    );
    let merged = if commit.is_empty() {
        merged
    } else {
        format!("{merged} as {commit}")
    };
    match &merge.standing {
        Standing::Passed => format!("{merged}. Its required checks had passed."),
        Standing::NotPassed(reasons) => {
            let reasons: Vec<&str> = reasons
                .iter()
                .map(String::as_str)
                .filter(|reason| !reason.is_empty())
                .collect();
            if reasons.is_empty() {
                format!("{merged} before its required checks had passed.")
            } else {
                format!(
                    "{merged} before its required checks had passed. GitHub's reason: {}",
                    reasons.join(" ")
                )
            }
        }
        Standing::NoneRequired => format!("{merged}. No check was required."),
        Standing::Unread(gap) => format!("{merged}. {}", unread(gap)),
    }
}

fn outcome(read: &Merges) -> Outcome {
    let any = |test: fn(&Standing) -> bool| read.merges.iter().any(|merge| test(&merge.standing));
    if any(|standing| matches!(standing, Standing::NotPassed(_))) {
        Outcome::Failed
    } else if read.gap.is_some() || any(|standing| *standing != Standing::Passed) {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(read.merges.len())
    }
}

/// The rule's result on one repository. `read` is `Err` when the repository or its merges could not
/// be read at all.
pub fn result(
    workspace: &str,
    target: Target,
    branch: Option<&str>,
    read: Result<&Merges, Gap>,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let mut gaps: Vec<Gap> = Vec::new();
    let mut detail = Vec::new();
    let mut merges: Vec<&Merge> = Vec::new();
    match read {
        Err(gap) => {
            gaps.push(gap);
            detail.push(fact(
                "merged-pull-requests".to_owned(),
                "Merged pull requests",
                unread(&gap),
            ));
        }
        Ok(read) => {
            gaps.extend(read.gap);
            merges.extend(&read.merges);
            merges.sort_by_key(|merge| (merge.standing.order(), merge.merged_at, merge.number));
            for merge in &merges {
                if let Standing::Unread(gap) = merge.standing
                    && !gaps.contains(&gap)
                {
                    gaps.push(gap);
                }
            }
            let count = |order| {
                merges
                    .iter()
                    .filter(|merge| merge.standing.order() == order)
                    .count()
            };
            detail.push(fact(
                "merged-pull-requests".to_owned(),
                "Merged pull requests",
                format!(
                    "Merged into {} from {} to {}: {}. Required checks had passed: {}. Had not passed: {}. None required: {}. Could not be judged: {}.",
                    branch.unwrap_or("the default branch"),
                    format_when(Some(read.from), ""),
                    format_when(Some(read.to), ""),
                    merges.len(),
                    count(Standing::Passed.order()),
                    count(Standing::NotPassed(Vec::new()).order()),
                    count(Standing::NoneRequired.order()),
                    merges
                        .iter()
                        .filter(|merge| matches!(merge.standing, Standing::Unread(_)))
                        .count(),
                ),
            ));
            if let Some(gap) = read.gap {
                detail.push(fact(
                    "merged-pull-requests-missing".to_owned(),
                    "Pull requests that may be missing",
                    unread(&gap),
                ));
            }
        }
    }
    let decided = read.map_or(Outcome::InsufficientEvidence, outcome);
    let coverage = gaps.iter().fold(Coverage::complete(), |coverage, gap| {
        coverage.and(!merges.is_empty(), gap.reason)
    });
    // A list of what failed is whole only when everything was read.
    let failing = gaps.is_empty().then(|| {
        merges
            .iter()
            .filter(|merge| matches!(merge.standing, Standing::NotPassed(_)))
            .map(|merge| {
                FailingResource::new(
                    format!("pull-request/{}", merge.number),
                    format!("Pull request #{}", merge.number),
                )
            })
            .collect::<Vec<_>>()
    });
    let observation = |(key, label, detail): (String, String, String)| Observation {
        key,
        label,
        detail,
        source: format!("{SOURCE}, {}", target.name),
        observed_at: finished_at,
    };
    let permissions: BTreeSet<&str> = gaps.iter().filter_map(|gap| gap.permission).collect();
    let keeping = |kept: usize| {
        let mut observations: Vec<Observation> = detail.iter().cloned().map(observation).collect();
        observations.extend(merges[..kept].iter().map(|merge| {
            observation(fact(
                format!("pull-request-{}", merge.number),
                &format!("Pull request #{}", merge.number),
                merge_detail(merge),
            ))
        }));
        if kept < merges.len() {
            observations.push(observation(fact(
                "pull-requests-not-listed".to_owned(),
                "Not listed",
                format!(
                    "{} more of the pull requests counted above are not listed here.",
                    merges.len() - kept
                ),
            )));
        }
        observations.extend(permissions.iter().map(|permission| {
            observation(fact(
                format!("{}{permission}", run::MISSING_PERMISSION_KEY),
                "Permission to accept",
                (*permission).to_owned(),
            ))
        }));
        CheckResult::new(
            Collection {
                rule: MERGED_WITH_PASSING_CHECKS,
                run: CollectionRun {
                    requested_scope: vec![target.id.clone()],
                    window_from: read.ok().map(|read| read.from),
                    as_of: finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at,
                    finished_at,
                },
                target: target.clone(),
                coverage: coverage.clone(),
            },
            decided,
            observations,
            format!("{} on {}.", MERGED_WITH_PASSING_CHECKS.title, target.name),
        )
        .with_failing_resources(failing.clone())
    };
    run::fitting(workspace, merges.len(), keeping)
}
