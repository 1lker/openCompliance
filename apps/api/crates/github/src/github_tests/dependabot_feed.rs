//! Dependabot's alerts on their way to the vulnerability register, for a workspace that turned
//! that on.
//!
//! A run lists the alerts that are not fixed, and asks GitHub about every open finding of the
//! register that is not among them. Only an answer that says `fixed` closes it. That an alert is on
//! no list proves nothing: alerts turned off and on list nothing yet, one can change pages while they
//! are read, and GitHub withdraws alerts and pauses those of unused repositories. An alert somebody
//! dismissed stays listed and enters as ignored.

use std::{
    collections::{BTreeSet, HashSet},
    num::NonZeroU64,
    time::Duration,
};

use chrono::{DateTime, Utc};
use open_compliance_connectors::{
    vulnerability_feed::{self, FeedFinding, FeedSeverity, SyncContext},
    vulnerability_feed_setting::{self, FeedReadState, FeedSource},
};
use open_compliance_core::{canonical_json::sha256_hex, limits::TITLE_MAX};
use serde_json::Value;
use sqlx::PgConnection;
use tokio::time::Instant;

use super::{
    evaluate::{Gap, RepositoryFacts},
    rules::VULNERABILITY_ALERTS,
};
use crate::{
    connector_contract::CoverageReason,
    github_transport::{AppCredentials, GitHubTransport, SourceError, Unlisted},
};

/// The name the register gives these findings.
const SCANNER_NAME: &str = "Dependabot";
/// Every state but `fixed`, in one listing: an alert whose state changes while the pages are read
/// is still on one of them.
/// https://docs.github.com/en/rest/dependabot/alerts#list-dependabot-alerts-for-a-repository
pub(super) const UNFIXED_STATES: &str = "open,dismissed,auto_dismissed";
/// The state of an alert whose fix GitHub saw on the default branch.
const FIXED_STATE: &str = "fixed";
/// How many missing alerts one run asks GitHub about, each with a request of its own. An
/// installation has 5,000 requests an hour for all its repositories.
const QUESTIONS_PER_RUN: usize = 200;
/// How much of the advisory's summary a title keeps at most, and at least: enough for a CVE.
const NAME_CHARS: usize = 90;
const SHORT_NAME_CHARS: usize = 30;

/// What one repository sends to the register.
#[derive(Debug, Default)]
struct RepositoryFeed {
    /// The start of the key of every finding of the repository.
    prefix: String,
    id: Option<NonZeroU64>,
    /// `owner/name`, as GitHub shows it now.
    name: String,
    findings: Vec<FeedFinding>,
    /// Whether every alert was read, or Dependabot alerts are off.
    complete: bool,
    scanning: bool,
    /// The numbers GitHub listed as not fixed.
    listed: HashSet<u64>,
    /// The keys of the alerts GitHub calls fixed.
    fixed: Vec<String>,
    /// The keys of those GitHub no longer has.
    withdrawn: Vec<String>,
    /// Alerts that are listed but do not enter, so they are not fixed either.
    keep_open: Vec<String>,
    unrated: usize,
}

/// What one run sends to the register.
#[derive(Debug)]
pub(crate) struct DependabotFeed {
    read_at: DateTime<Utc>,
    repositories: Vec<RepositoryFeed>,
    /// Missing alerts the next run asks about.
    waiting: usize,
    /// The findings a run asked about without an answer. Nothing changes on their records.
    unanswered: BTreeSet<String>,
    /// Whether a question of this run stayed without an answer.
    partly_answered: bool,
}

/// An open Dependabot finding of the register.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct OpenFinding {
    external_key: String,
    /// GitHub no longer had the alert when an earlier run asked.
    is_unlisted: bool,
    /// GitHub did not answer when an earlier run asked.
    is_unanswered: bool,
}

/// The open findings in the order a run asks about them, or `None` while the feed is off: the oldest
/// first. Those GitHub no longer had or gave no answer about come last and take turns, so that they
/// never keep a run from the others.
pub(super) async fn open_findings(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Vec<OpenFinding>>, sqlx::Error> {
    let source = FeedSource::Dependabot;
    if !vulnerability_feed_setting::read(connection, workspace, source)
        .await?
        .enabled
    {
        return Ok(None);
    }
    sqlx::query_as(
        "SELECT external_key, is_unlisted, is_unanswered
         FROM (
             SELECT finding.external_key, finding.found_at, finding.id,
                    finding.source_unlisted_at IS NOT NULL AS is_unlisted,
                    finding.external_key = ANY (feed.unanswered_keys) AS is_unanswered
             FROM vulnerabilities finding
             JOIN vulnerability_feeds feed
               ON feed.workspace_id = finding.workspace_id AND feed.source = $3
             WHERE finding.workspace_id = $1 AND finding.scanner_name = $2
               AND finding.external_key IS NOT NULL
               AND finding.status IN ('open', 'in_progress')
         ) open
         ORDER BY is_unlisted OR is_unanswered,
                  CASE WHEN is_unlisted OR is_unanswered THEN random() END, found_at, id",
    )
    .bind(workspace)
    .bind(SCANNER_NAME)
    .bind(source.as_str())
    .fetch_all(connection)
    .await
    .map(Some)
}

impl DependabotFeed {
    pub(super) fn new(read_at: DateTime<Utc>) -> Self {
        Self {
            read_at,
            repositories: Vec::new(),
            waiting: 0,
            unanswered: BTreeSet::new(),
            partly_answered: false,
        }
    }

    /// Adds what was read of the repository `id` on the GitHub at `host`. A GitHub Enterprise
    /// counts its repositories from 1 too, so the key names the host.
    pub(super) fn add(&mut self, host: &str, id: u64, facts: Result<&RepositoryFacts, Gap>) {
        let mut feed = RepositoryFeed {
            prefix: format!("dependabot:{host}:{id}:"),
            id: NonZeroU64::new(id),
            ..RepositoryFeed::default()
        };
        match facts.map(|facts| (facts, &facts.unfixed_dependabot)) {
            Ok((facts, Some(Ok(alerts)))) => {
                feed.scanning = true;
                feed.name.clone_from(&facts.full_name);
                feed.complete = true;
                for alert in alerts {
                    if !feed.add_alert(alert, self.read_at) {
                        feed.complete = false;
                    }
                }
            }
            Ok((_, Some(Err(gap)))) if gap.reason == CoverageReason::NotInUse => {
                feed.complete = true;
            }
            _ => {}
        }
        self.repositories.push(feed);
    }

    /// Asks GitHub about each open finding whose alert is missing from a repository that was read to
    /// the end, up to [`QUESTIONS_PER_RUN`] and for at most `limit`. A question without an answer
    /// leaves only its own finding undecided.
    pub(super) async fn ask_about_missing(
        &mut self,
        transport: &GitHubTransport,
        credentials: &AppCredentials,
        open: &[OpenFinding],
        limit: Duration,
    ) {
        self.unanswered = open
            .iter()
            .filter(|finding| finding.is_unanswered)
            .map(|finding| finding.external_key.clone())
            .collect();
        let missing: Vec<(usize, u64, &OpenFinding)> = open
            .iter()
            .filter_map(|finding| {
                let (_, number) = finding.external_key.rsplit_once(':')?;
                let prefix = finding.external_key.strip_suffix(number)?;
                let number = number.parse().ok()?;
                let at = self.repositories.iter().position(|repository| {
                    repository.prefix == prefix && repository.scanning && repository.complete
                })?;
                (!self.repositories[at].listed.contains(&number)).then_some((at, number, finding))
            })
            .collect();
        let asked = missing.len().min(QUESTIONS_PER_RUN);
        let mut ids: Vec<NonZeroU64> = missing[..asked]
            .iter()
            .filter_map(|(at, ..)| self.repositories[*at].id)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.is_empty() {
            return;
        }
        let deadline = Instant::now() + limit;
        let token = tokio::time::timeout_at(
            deadline,
            transport.settings_token(credentials, Some(&ids), &[VULNERABILITY_ALERTS]),
        )
        .await
        .unwrap_or(Err(SourceError::Unavailable));
        let mut asked_about = 0;
        if let Ok(token) = token {
            for (at, number, finding) in &missing[..asked] {
                let repository = &mut self.repositories[*at];
                let answer =
                    tokio::time::timeout_at(deadline, repository.ask(transport, &token, *number))
                        .await;
                // Not about this alert: the next run asks again.
                if answer == Ok(Err(Unlisted::Failed(SourceError::RateLimited))) {
                    self.partly_answered = true;
                    break;
                }
                asked_about += 1;
                let key = &finding.external_key;
                if answer
                    .as_ref()
                    .is_ok_and(|answer| repository.add_answer(*number, answer, self.read_at))
                {
                    self.unanswered.remove(key);
                } else {
                    self.unanswered.insert(key.clone());
                    self.partly_answered = true;
                }
                if answer.is_err() {
                    break;
                }
            }
        } else {
            self.partly_answered = true;
        }
        self.waiting = missing[asked_about..]
            .iter()
            .filter(|(.., finding)| !finding.is_unlisted)
            .count();
    }
}

impl RepositoryFeed {
    async fn ask(
        &self,
        transport: &GitHubTransport,
        token: &str,
        number: u64,
    ) -> Result<Value, Unlisted> {
        let Some((owner, name)) = self.name.split_once('/') else {
            return Err(Unlisted::Failed(SourceError::InvalidResponse));
        };
        let number = number.to_string();
        let path = ["repos", owner, name, "dependabot", "alerts", &number];
        transport.read_alert(token, &path).await
    }

    /// Takes GitHub's answer about the alert `number`, which its listing did not hold. False when it
    /// says nothing about the alert.
    fn add_answer(
        &mut self,
        number: u64,
        answer: &Result<Value, Unlisted>,
        read_at: DateTime<Utc>,
    ) -> bool {
        let key = format!("{}{number}", self.prefix);
        match answer {
            Ok(alert) if alert.get("number").and_then(Value::as_u64) != Some(number) => false,
            Ok(alert) if text(alert, "/state") == Some(FIXED_STATE) => {
                self.fixed.push(key);
                true
            }
            // It changed pages while they were read, or was opened again since.
            Ok(alert) => self.add_alert(alert, read_at),
            Err(Unlisted::Gone | Unlisted::NotFound) => {
                self.withdrawn.push(key);
                true
            }
            Err(_) => false,
        }
    }

    /// Takes an alert that is not fixed. False when it cannot be read.
    fn add_alert(&mut self, alert: &Value, read_at: DateTime<Utc>) -> bool {
        let Some(number) = alert.get("number").and_then(Value::as_u64) else {
            return false;
        };
        self.listed.insert(number);
        let key = format!("{}{number}", self.prefix);
        let ignored = match text(alert, "/state") {
            Some("open") => false,
            Some("dismissed" | "auto_dismissed") => true,
            _ => return false,
        };
        let severity = text(alert, "/security_advisory/severity")
            .or_else(|| text(alert, "/security_vulnerability/severity"))
            .and_then(FeedSeverity::parse_snyk);
        let Some(severity) = severity else {
            self.keep_open.push(key);
            self.unrated += 1;
            return true;
        };
        let cvss = cvss(alert);
        let created_at = text(alert, "/created_at")
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .map_or(read_at, |value| value.with_timezone(&Utc));
        self.findings.push(FeedFinding {
            external_key: key,
            title: title(alert, &self.name),
            description: description(alert, &self.name),
            severity,
            severity_scale: Some(cvss.as_ref().map_or("qualitative", |cvss| cvss.scale)),
            cvss_score_tenths: cvss.as_ref().map(|cvss| cvss.score_tenths),
            cvss_vector: cvss.map(|cvss| cvss.vector),
            found_at: created_at.date_naive(),
            references: references(alert),
            ignored_upstream: ignored,
            upstream_ignore_id: None,
            // GitHub lists an open alert for as long as the default branch uses the package. It keeps
            // a dismissed one whatever happens to the package, which is no reason to open a finding
            // again that a member marked fixed.
            last_seen_at: (!ignored).then_some(read_at),
        });
        true
    }
}

struct Cvss {
    scale: &'static str,
    score_tenths: i16,
    vector: String,
}

/// The advisory's score, version 4 first. GitHub states a score of 0 where there is none.
fn cvss(alert: &Value) -> Option<Cvss> {
    [
        ("cvss_v4", "/security_advisory/cvss_severities/cvss_v4"),
        ("cvss_v3", "/security_advisory/cvss_severities/cvss_v3"),
        ("cvss_v3", "/security_advisory/cvss"),
    ]
    .into_iter()
    .find_map(|(scale, pointer)| {
        let stated = alert.pointer(pointer)?;
        let score = stated.get("score")?.as_f64()?;
        (score > 0.0 && score <= 10.0).then_some(Cvss {
            scale,
            score_tenths: (score * 10.0).round() as i16,
            vector: text(stated, "/vector_string")?.to_owned(),
        })
    })
}

fn text<'a>(record: &'a Value, pointer: &str) -> Option<&'a str> {
    record
        .pointer(pointer)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

/// The advisory with its CVE, so that the register can compare it with the list of exploited
/// vulnerabilities, then the package, the repository and the file: one advisory gives an alert for
/// every file that names the package.
fn title(alert: &Value, repository: &str) -> String {
    let id = text(alert, "/security_advisory/cve_id")
        .or_else(|| text(alert, "/security_advisory/ghsa_id"));
    let summary = text(alert, "/security_advisory/summary");
    let name = match (id, summary) {
        (Some(id), Some(summary)) => format!("{id} - {summary}"),
        (Some(only), None) | (None, Some(only)) => only.to_owned(),
        (None, None) => "Dependabot alert".to_owned(),
    };
    let package = text(alert, "/dependency/package/name")
        .map_or(String::new(), |package| format!("{package} of "));
    let file =
        text(alert, "/dependency/manifest_path").map_or(String::new(), |path| format!(", {path}"));
    let place = format!(" in {package}{repository}{file}");
    let room = TITLE_MAX
        .saturating_sub(place.chars().count())
        .clamp(SHORT_NAME_CHARS, NAME_CHARS);
    let name: String = name.chars().take(room).collect();
    format!("{}{place}", name.trim_end())
}

/// The text on one line, so that what somebody wrote cannot pass for a line of the description.
fn line(record: &Value, pointer: &str) -> Option<String> {
    let words: Vec<&str> = text(record, pointer)?.split_whitespace().collect();
    Some(words.join(" "))
}

fn description(alert: &Value, repository: &str) -> String {
    let mut lines = Vec::new();
    if let Some(package) = line(alert, "/dependency/package/name") {
        let ecosystem = line(alert, "/dependency/package/ecosystem")
            .map_or(String::new(), |ecosystem| format!(" ({ecosystem})"));
        let versions = line(alert, "/security_vulnerability/vulnerable_version_range")
            .map_or(String::new(), |range| {
                format!(", affected versions {range}")
            });
        lines.push(format!("Package: {package}{ecosystem}{versions}."));
    }
    lines.push(
        match line(
            alert,
            "/security_vulnerability/first_patched_version/identifier",
        ) {
            Some(version) => format!("Fixed in version {version}."),
            None => "GitHub names no fixed version.".to_owned(),
        },
    );
    lines.push(match line(alert, "/dependency/manifest_path") {
        Some(path) => format!("File: {path} in {repository}."),
        None => format!("Repository: {repository}."),
    });
    if text(alert, "/state") == Some("auto_dismissed") {
        lines.push("A GitHub rule dismissed the alert.".to_owned());
    }
    if let Some(reason) = line(alert, "/dismissed_reason") {
        lines.push(format!(
            "Dismissed in GitHub as: {}.",
            reason.replace('_', " ")
        ));
    }
    if let Some(comment) = line(alert, "/dismissed_comment") {
        lines.push(format!(
            "Comment left with it: \"{}\"",
            comment.replace('"', "'")
        ));
    }
    lines.extend(text(alert, "/security_advisory/description").map(str::to_owned));
    lines.join("\n")
}

/// The alert's own page first, then the CVE's, then what the advisory links to.
fn references(alert: &Value) -> Vec<String> {
    let cve = text(alert, "/security_advisory/cve_id")
        .map(|id| format!("https://nvd.nist.gov/vuln/detail/{id}"));
    let mut references: Vec<String> = text(alert, "/html_url")
        .map(str::to_owned)
        .into_iter()
        .chain(cve)
        .collect();
    let stated = alert
        .pointer("/security_advisory/references")
        .and_then(Value::as_array);
    for url in stated
        .into_iter()
        .flatten()
        .filter_map(|reference| text(reference, "/url"))
    {
        if !references.iter().any(|known| known == url) {
            references.push(url.to_owned());
        }
    }
    references
}

/// Puts what a run read into the register, unless the workspace turned the feed off in the
/// meantime. `member` is who started the run, or `None` for a scheduled one.
pub(crate) async fn store(
    connection: &mut PgConnection,
    workspace: &str,
    member: Option<&str>,
    feed: &DependabotFeed,
) -> Result<(), sqlx::Error> {
    let source = FeedSource::Dependabot;
    let Some(saved_by) =
        vulnerability_feed_setting::hold_enabled(connection, workspace, source).await?
    else {
        return Ok(());
    };
    let actor = match member {
        Some(member) => Some(member.to_owned()),
        None => {
            vulnerability_feed::resolve_scheduled_actor(connection, workspace, Some(&saved_by))
                .await?
        }
    };
    let Some(actor) = actor else {
        return Ok(());
    };
    let (whole, broken): (Vec<_>, Vec<_>) = feed
        .repositories
        .iter()
        .partition(|repository| repository.complete);
    // The register loads every Dependabot finding for a sync, so the repositories share one. Those
    // that could not be read to the end get their own, which closes nothing.
    for (repositories, complete) in [(&whole, true), (&broken, false)] {
        let part = if complete { "whole" } else { "partial" };
        let request_id = format!("dependabot:{part}:{}", feed.read_at.timestamp_micros());
        let findings: Vec<FeedFinding> = repositories
            .iter()
            .flat_map(|repository| repository.findings.iter().cloned())
            .collect();
        let keys: Vec<&str> = findings
            .iter()
            .map(|finding| finding.external_key.as_str())
            .collect();
        let of_all = |keys: fn(&RepositoryFeed) -> &Vec<String>| -> Vec<String> {
            repositories
                .iter()
                .flat_map(|repository| keys(repository).iter().cloned())
                .collect()
        };
        let fixed = of_all(|repository| &repository.fixed);
        // A missing alert GitHub was not asked about, or gave no answer about, is on no list, so nothing
        // changes on its record.
        let mut unlisted = of_all(|repository| &repository.withdrawn);
        unlisted.extend(fixed.iter().cloned());
        let keep_open = of_all(|repository| &repository.keep_open);
        vulnerability_feed::sync_scanner_findings(
            connection,
            &SyncContext {
                workspace_id: workspace,
                scanner_name: SCANNER_NAME,
                actor_member_id: &actor,
                started_by: member,
                request_id: &request_id,
                snapshot_digest_hex: &sha256_hex(keys.join("\n").as_bytes()),
                scan_complete: complete,
                close_missing_key_prefixes: &fixed,
                keep_open_key_prefixes: &keep_open,
                listed_key_prefixes: &unlisted,
            },
            &findings,
        )
        .await?;
    }
    let read = &feed.repositories;
    let state = if read.is_empty()
        || feed.partly_answered
        || read.iter().any(|repository| !repository.complete)
    {
        FeedReadState::Partial
    } else if read.iter().any(|repository| repository.scanning) {
        FeedReadState::Complete
    } else {
        FeedReadState::NotScanning
    };
    let unanswered: Vec<String> = feed.unanswered.iter().cloned().collect();
    vulnerability_feed_setting::note_unanswered(connection, workspace, source, &unanswered).await?;
    let unrated = read.iter().map(|repository| repository.unrated).sum();
    vulnerability_feed_setting::note_reading(
        connection,
        workspace,
        source,
        feed.read_at,
        state,
        unrated,
        feed.waiting,
    )
    .await
}
