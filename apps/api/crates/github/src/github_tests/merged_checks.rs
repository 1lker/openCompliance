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
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{AssertSqlSafe, PgConnection};
use tokio::time::Instant;

use super::{
    collect,
    evaluate::{BranchProtection, BranchRules, Gap, RepositoryFacts, unread},
    rules::{ADMINISTRATION, CONTENTS, MERGED_WITH_PASSING_CHECKS, METADATA, PULL_REQUESTS},
    run,
    security_issues::{clean_inline, fact},
};
use crate::{
    checks::{PASS_COUNTS_DAYS, result_counts},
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
/// How long one run may spend on this test, so its results are recorded within the run's lease.
const RUN_TIME: std::time::Duration = std::time::Duration::from_secs(60);
const READS_AT_ONCE: usize = 8;
/// How long a repository a run did not reach keeps its last result. Less than the window, so the
/// next reading reaches back to the last one, and less than the days a pass counts.
const KEPT_DAYS: i64 = WINDOW_DAYS - 1;
const _: () = assert!(KEPT_DAYS < PASS_COUNTS_DAYS as i64);
/// How far back a run looks for each repository's last readings. It reads merges from the end of the
/// last finished one when that is before the window, so no day between two of them is left out, and
/// this far back when none was finished. Within what GitHub lists of its evaluations
/// ([`SUITES_PERIOD`]).
const LOOK_BACK_DAYS: i32 = 28;
/// The observation that says which branch and rules a result was read under.
const RULES_KEY: &str = "branch-rules";
/// The leading part of the ID of each failing pull request.
const PULL_REQUEST: &str = "pull-request";
/// The observation of a reading that left nothing for a later one to read again.
const FINISHED_KEY: &str = "finished-reading";
/// The observation of a reading that needed more than one run has.
const CUT_SHORT_KEY: &str = "cut-short-reading";
/// The bytes of the digest of the rules a result shows.
const RULES_BYTES: usize = 6;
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
    resource_scope: "Every pull request merged into the default branch of each repository selected for the GitHub connection in the last 7 days, or since it was last read in full when that is longer ago, up to 28 days.",
    how_to_fix: "Find out why each listed pull request was merged before its required checks passed, and run the checks on the merged change. Then take people and apps that do not need it off the bypass list of the ruleset, or turn on “Do not allow bypassing the above settings” in the branch protection rule. When no check was required, require status checks for the default branch.",
    versions: &[RuleVersion {
        version: MERGED_WITH_PASSING_CHECKS.version,
        why_it_matters: Some(
            "Someone who may bypass the rules can merge a change that never passed its checks.",
        ),
        checks: "Every pull request merged into the default branch in the 7 days before the run, or since the repository was last read in full when that is longer ago (up to 28 days), and GitHub's own evaluation of the branch's rules when each was merged, read with Pull requests (read) and Administration (read). Required status checks of branch protection and rulesets and the required workflows of a ruleset count; rules in evaluate mode do not. GitHub counts a skipped or neutral check as passed. Pull requests a merge queue put on the branch together are found through the commits of that push, read with Contents (read). A merge in the last 10 minutes waits for the next run. A repository a run does not reach keeps its last result, passed or not, for up to 6 days while its default branch and rules stay the same; each result says when it was read.",
        passes_when: "Every merge in the period was read, and GitHub states for each that its required checks had passed.",
        fails_when: "GitHub states for at least one merge that a required check had not passed, for example because someone bypassed the rule.",
        insufficient_when: "No failure was found and the merges or GitHub's evaluations could not be read in full, for example because the GitHub App has not been granted Administration (read), GitHub limited requests, or more merges were made than one run reads (1,000 for all repositories together, in 60 seconds) and the repository has no reading of the last 6 days under the same rules; GitHub states no evaluation for a merge; a ruleset was deleted, switched on or switched off since, so GitHub no longer shows which checks were required; or no check was required when a pull request was merged.",
    }],
};

/// What one run may still spend on this test, over all its repositories.
pub struct Budget {
    time: std::time::Duration,
    reads: usize,
    /// Whether a repository was read already, so the next one has less than a whole run.
    begun: bool,
}

impl Budget {
    pub fn for_run() -> Self {
        Self::of(RUN_TIME, RUN_READS)
    }

    pub fn of(time: std::time::Duration, reads: usize) -> Self {
        Self {
            time,
            reads,
            begun: false,
        }
    }
}

/// The last time a repository's merges were read, however far that read came.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Turn {
    pub read_at: DateTime<Utc>,
    /// The end of the period of the last reading that was finished ([`Merges::finished`]), which can
    /// be an earlier one: a fault in the run that catches up must not lose the days before it.
    pub read_to: Option<DateTime<Utc>>,
    /// Whether the last reading needed more than one run has. Reading as far back again would stop
    /// again, so without a finished reading the next one covers the window alone.
    pub cut_short: bool,
    /// Whether its result still counts: a disconnect ends every pass, and a repository taken out of
    /// scope counts again only from its next reading.
    pub counts: bool,
    /// The branch and rules it was read under ([`rules_of`]).
    pub rules: Option<String>,
}

/// The last [`Turn`] of each repository, by its ID. A run starts with the repository waiting
/// longest, so one that ran out of time goes on with those it did not reach.
pub type Turns = BTreeMap<String, Turn>;

/// The end of the period a run that began at `started_at` reads.
fn settled(started_at: DateTime<Utc>) -> DateTime<Utc> {
    started_at - Duration::minutes(SETTLE_MINUTES)
}

/// Target, when it was read, when the last run that finished reading it began, whether the last
/// reading was cut short, whether the result counts, and its rules.
type TurnRow = (
    String,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
    bool,
    bool,
    Option<String>,
);

/// The [`Turns`] of a workspace. A run states the window of a result only once it read the
/// repository's merges.
pub async fn turns(connection: &mut PgConnection, workspace: &str) -> Result<Turns, sqlx::Error> {
    let counts = result_counts(
        "$1",
        "'github'",
        "last.target_id",
        "last.status",
        "last.checked_at",
    );
    let rows: Vec<TurnRow> = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT last.target_id, last.checked_at, last.finished, last.cut_short, {counts}, last.rules FROM (
         SELECT DISTINCT ON (record.target_id) record.target_id, item.checked_at, item.status::text AS status,
                max((record.record #>> '{{run,startedAt}}')::timestamptz)
                  FILTER (WHERE record.record->'observations' @> jsonb_build_array(jsonb_build_object('key', $5::text)))
                  OVER (PARTITION BY record.target_id) AS finished,
                record.record->'observations' @> jsonb_build_array(jsonb_build_object('key', $6::text)) AS cut_short,
                (SELECT fact->>'detail' FROM jsonb_array_elements(record.record->'observations') fact
                 WHERE fact->>'key' = $3) AS rules
         FROM connector_check_records record
         JOIN checks item ON item.workspace_id = record.workspace_id AND item.id = record.check_id
         WHERE record.workspace_id = $1 AND record.provider = 'github' AND record.rule_id = $2
           AND record.record->'run'->>'windowFrom' IS NOT NULL
           AND item.checked_at > statement_timestamp() - make_interval(days => $4)
         ORDER BY record.target_id, item.checked_at DESC, record.check_id DESC) last"
    )))
    .bind(workspace)
    .bind(MERGED_WITH_PASSING_CHECKS.id)
    .bind(RULES_KEY)
    .bind(LOOK_BACK_DAYS)
    .bind(FINISHED_KEY)
    .bind(CUT_SHORT_KEY)
    .fetch_all(connection)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(target, read_at, finished, cut_short, counts, rules)| {
            let turn = Turn {
                read_at,
                read_to: finished.map(settled),
                cut_short,
                counts,
                rules,
            };
            (target, turn)
        })
        .collect())
}

/// The default branch and the protection and rules on it, as a result states them; `None` when they
/// could not be read, so nobody can say they are the same.
pub fn rules_of(facts: &RepositoryFacts) -> Option<String> {
    let mut protection = match facts.protection.as_ref().ok()? {
        BranchProtection::Protected(settings) => settings.clone(),
        BranchProtection::Unprotected => json!("unprotected"),
        BranchProtection::UnavailableOnPlan => json!("unavailable"),
    };
    protection.sort_all_objects();
    let mut rules = match facts.rules.as_ref().ok()? {
        BranchRules::Rules(rules) => rules
            .iter()
            .map(|rule| {
                let mut rule = rule.clone();
                rule.sort_all_objects();
                rule.to_string()
            })
            .collect(),
        BranchRules::UnavailableOnPlan => vec!["unavailable".to_owned()],
    };
    // GitHub promises no order for them.
    rules.sort();
    let digest: String = Sha256::digest(json!([protection, rules]).to_string())
        .iter()
        .take(RULES_BYTES)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Some(format!(
        "{}, with the rules {digest}. A run that does not reach this repository keeps the result only while they stay the same.",
        facts.default_branch
    ))
}

/// Why a merge beyond [`RUN_READS`] was not read.
fn too_many() -> Gap {
    Gap {
        detail: Some("more merges were made than one run reads"),
        ..Gap::because(CoverageReason::RateLimit)
    }
}

/// Why something was not read once the run's time for this test was over.
fn out_of_time() -> Gap {
    Gap {
        detail: Some("the time one run has for this test ran out"),
        ..Gap::because(CoverageReason::PaginationGap)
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
    /// The branch and rules they were read under.
    pub rules: Option<String>,
    /// Whether an earlier finished reading ends where this one begins, or later.
    pub follows: bool,
}

impl Merges {
    /// Whether the run's limits cut the reading short.
    fn cut_short(&self) -> bool {
        let limit = |gap: &Gap| *gap == out_of_time() || *gap == too_many();
        self.gap.as_ref().is_some_and(limit)
            || self
                .merges
                .iter()
                .any(|merge| matches!(&merge.standing, Standing::Unread(gap) if limit(gap)))
    }

    /// Whether reading again could tell nothing more. A merge GitHub states no more about counts as
    /// read, or it would hold the test back for as long as a run looks back.
    pub fn finished(&self) -> bool {
        self.gap.is_none()
            && self.merges.iter().all(|merge| match &merge.standing {
                Standing::Unread(gap) => gap.reason == CoverageReason::NotStated,
                _ => true,
            })
    }

    fn failed(&self) -> bool {
        outcome(self) == Outcome::Failed
    }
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
fn suite(record: &Value, reference: &str) -> Option<Suite> {
    // The listing was asked for this branch alone; a push to another one says nothing about it.
    if record.get("ref")?.as_str()? != reference {
        return None;
    }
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

/// What one suite states about the checks the branch required. GitHub states each rule's
/// enforcement as it is today, and only the suite's own result as it was at the push. Where the two
/// do not fit, a rule was switched on or off since, and nobody can tell which checks were required.
fn standing(suite: &Suite, detail: &Value) -> Standing {
    let evaluations = detail.get("rule_evaluations").and_then(Value::as_array);
    let (Some(evaluations), Some(after)) = (evaluations, text(detail, "after_sha")) else {
        return Standing::Unread(Gap::not_stated(NO_EVALUATION));
    };
    if after != suite.after {
        return Standing::Unread(Gap::because(CoverageReason::Contradictory));
    }
    let failed_now = |enforcement: &str, any_rule: bool| {
        evaluations.iter().any(|evaluation| {
            let is = |key, value| evaluation.get(key).and_then(Value::as_str) == Some(value);
            is("enforcement", enforcement)
                && is("result", "fail")
                && (any_rule || CHECK_RULES.iter().any(|kind| is("rule_type", kind)))
        })
    };
    let mut passed = false;
    let mut unstated = if suite.bypassed {
        (!failed_now("active", true) || failed_now("evaluate", false))
            .then_some("which rule was bypassed for the merge")
    } else {
        failed_now("active", false)
            .then_some("whether a check that had not passed was required at the merge")
    };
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
        _ if suite.bypassed && !reasons.is_empty() => Standing::NotPassed(reasons),
        Some(left_out) => Standing::Unread(Gap::not_stated(left_out)),
        None if passed => Standing::Passed,
        None => Standing::NoneRequired,
    }
}

/// The repository whose merges are read, as GitHub names it now.
#[derive(Clone, Copy, Debug)]
pub struct Repository<'a> {
    pub id: NonZeroU64,
    pub full_name: &'a str,
    pub default_branch: &'a str,
    /// What [`rules_of`] says of it now.
    pub rules: Option<&'a str>,
    pub turn: Option<&'a Turn>,
}

impl Repository<'_> {
    /// Whether the last result still stands while the repository waits for its turn.
    fn keeps_last(&self, started_at: DateTime<Utc>) -> bool {
        self.turn.is_some_and(|turn| {
            turn.counts
                && turn.read_at > started_at - Duration::days(KEPT_DAYS)
                && self.rules.is_some()
                && turn.rules.as_deref() == self.rules
        })
    }
}

/// What a run has to say about one repository.
#[derive(Debug)]
pub enum Reading {
    Judged(Result<Merges, Gap>),
    /// The run did not reach it, and its last result stands, whatever it was: nothing is recorded.
    Kept,
}

/// Reads one repository with a token of its own.
struct Reader<'a> {
    transport: &'a GitHubTransport,
    token: String,
    owner: &'a str,
    name: &'a str,
    branch: &'a str,
    contents: bool,
    deadline: Instant,
    budget: &'a mut Budget,
}

impl Reader<'_> {
    /// `gap`, or that the time ran out when that is why something was not read.
    fn why(&self, gap: Gap) -> Gap {
        if gap.reason == CoverageReason::SourceUnavailable && Instant::now() >= self.deadline {
            out_of_time()
        } else {
            gap
        }
    }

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
                self.deadline,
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
                    self.deadline,
                )
                .await;
            rows.extend(again);
            error = error.or(failed);
        }
        let mut gap = error.map(|error| self.why(collect::page_gap(error)));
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
                self.deadline,
            )
            .await;
        (
            rows.iter().filter_map(|row| suite(row, &branch)).collect(),
            error.map(|error| self.why(collect::page_gap(error))),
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
        match tokio::time::timeout_at(self.deadline, read).await {
            Ok(Ok(SettingAnswer::Body(body))) => Ok(body),
            Ok(Ok(SettingAnswer::Forbidden(reason))) => Err(collect::forbidden_gap(reason)),
            Ok(Ok(SettingAnswer::NotFound)) => Err(Gap::not_stated(NO_EVALUATION)),
            Ok(Ok(SettingAnswer::Empty(_))) => Err(collect::gap(SourceError::InvalidResponse)),
            Ok(Err(error)) => Err(self.why(collect::gap(error))),
            Err(_) => Err(out_of_time()),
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
                        Err(too_many())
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
        let mut standings: BTreeMap<u64, Standing> = left
            .iter()
            .map(|suite| (suite.id, Standing::Unread(too_many())))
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
/// states about the required checks of each. The time it takes comes off `budget`.
pub async fn read(
    transport: &GitHubTransport,
    credentials: &AppCredentials,
    installation: &Installation,
    repository: Repository<'_>,
    started_at: DateTime<Utc>,
    budget: &mut Budget,
) -> Reading {
    let waiting = |gap| {
        if repository.keeps_last(started_at) {
            Reading::Kept
        } else {
            Reading::Judged(Err(gap))
        }
    };
    if budget.time.is_zero() {
        return waiting(out_of_time());
    }
    let begun = Instant::now();
    let deadline = begun + budget.time;
    let read = read_until(
        transport,
        credentials,
        installation,
        repository,
        started_at,
        deadline,
        budget,
    )
    .await;
    budget.time = budget.time.saturating_sub(begun.elapsed());
    match read {
        // Reached with what others left over: it goes first in the next run, with a whole one. A
        // failure found on the way is never held back.
        Ok(merges) if budget.begun && merges.cut_short() && !merges.failed() => {
            waiting(out_of_time())
        }
        Err(gap) if gap == out_of_time() || gap == too_many() => waiting(gap),
        read => {
            budget.begun |= read.is_ok();
            Reading::Judged(read)
        }
    }
}

async fn read_until(
    transport: &GitHubTransport,
    credentials: &AppCredentials,
    installation: &Installation,
    repository: Repository<'_>,
    started_at: DateTime<Utc>,
    deadline: Instant,
    budget: &mut Budget,
) -> Result<Merges, Gap> {
    let to = settled(started_at);
    let window = started_at - Duration::days(WINDOW_DAYS);
    let last = repository.turn.and_then(|turn| turn.read_to);
    let from = match (last, repository.turn) {
        (Some(read_to), _) => read_to.min(window),
        (None, Some(turn)) if !turn.cut_short => started_at - Duration::days(LOOK_BACK_DAYS.into()),
        (None, _) => window,
    };
    for permission in [PULL_REQUESTS, ADMINISTRATION] {
        collect::require(installation, permission)?;
    }
    let contents = collect::granted(installation, CONTENTS);
    let mut permissions = vec![METADATA, PULL_REQUESTS, ADMINISTRATION];
    permissions.extend(contents.then_some(CONTENTS));
    let (owner, name) = repository
        .full_name
        .split_once('/')
        .ok_or_else(|| Gap::because(CoverageReason::SourceUnavailable))?;
    let token = tokio::time::timeout_at(
        deadline,
        transport.settings_token(credentials, Some(&[repository.id]), &permissions),
    )
    .await
    .map_err(|_| out_of_time())?
    .map_err(collect::gap)?;
    let mut reader = Reader {
        transport,
        token,
        owner,
        name,
        branch: repository.default_branch,
        contents,
        deadline,
        budget,
    };
    let (mut merges, gap) = reader.merged(from, to).await;
    if !merges.is_empty() && reader.budget.reads == 0 {
        return Err(too_many());
    }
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
        rules: repository.rules.map(str::to_owned),
        follows: last.is_some(),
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
            if !read.follows {
                detail.push(fact(
                    "earlier-merges".to_owned(),
                    "Earlier merges",
                    format!(
                        "Merges before {} were not tested here: no reading of this repository was finished in the {LOOK_BACK_DAYS} days before this one.",
                        format_when(Some(read.from), "")
                    ),
                ));
            }
            if read.finished() {
                detail.push(fact(
                    FINISHED_KEY.to_owned(),
                    "Read in full",
                    format!(
                        "Every merge up to {} was read, as far as GitHub states it. A later run goes back to here when more than {WINDOW_DAYS} days have passed.",
                        format_when(Some(read.to), "")
                    ),
                ));
            }
            if read.cut_short() && !read.failed() {
                detail.push(fact(
                    CUT_SHORT_KEY.to_owned(),
                    "Stopped at a limit",
                    format!(
                        "Reading these merges needs more than one run has. When no reading was finished in {LOOK_BACK_DAYS} days, the next one covers {WINDOW_DAYS} days."
                    ),
                ));
            }
            if let Some(rules) = &read.rules {
                detail.push(fact(
                    RULES_KEY.to_owned(),
                    "Branch and rules",
                    rules.clone(),
                ));
            }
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
                    format!("{PULL_REQUEST}/{}", merge.number),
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
        // A change merged without its checks stays merged that way. A later run passes because the
        // merge left the period, never because it was fixed.
        .passing_over(vec![PULL_REQUEST.to_owned()])
    };
    run::fitting(workspace, merges.len(), keeping)
}
