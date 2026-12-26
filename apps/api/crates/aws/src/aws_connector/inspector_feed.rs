//! Amazon Inspector's findings on their way to the vulnerability register, for a workspace that
//! turned that on. The tests' own listings fill it, and [`read_again`] lists both once more.
//!
//! A finding the register holds is closed only when nothing of the account was left unread, neither
//! reading lists it, and Inspector says that it scanned the resource, or Inspector or EC2 that the resource is gone.
//! Inspector also drops findings of what it no longer scans, and lists none yet right after it was
//! turned on: a finding that is absent is no proof of a fix.

use std::{
    collections::HashSet,
    sync::{Mutex, PoisonError},
};

use chrono::{DateTime, Utc};
use open_compliance_connectors::{
    vulnerability_feed::{self, FeedFinding, FeedSeverity, SyncContext},
    vulnerability_feed_setting::{self, FeedReadState, FeedSource},
};
use open_compliance_core::canonical_json::sha256_hex;
use sqlx::PgConnection;
use tokio::time::Instant;

use super::{
    collect::{all_pages, by},
    essential_eight_constants::normalize_token,
    source::{
        CallError, Ec2Instance, InspectorAccountStatus, InspectorCoveredResource, InspectorFinding,
        MetadataService, Source,
    },
};

/// The name the register gives these findings.
const SCANNER_NAME: &str = "Amazon Inspector";
/// How many hexadecimal characters of a resource's digest a finding's key holds: enough to tell the
/// resources of one account apart, and short enough for the register's key.
const RESOURCE_DIGEST_CHARS: usize = 16;
/// The packages a finding's description names; it counts the rest.
const NAMED_PACKAGES: usize = 10;

/// How much of Inspector's own title a finding keeps, so that the register's title still has room
/// for the resource.
const NAME_CHARS: usize = 90;
/// How many characters of an image's digest a person reads, as `docker` shows them.
const IMAGE_DIGEST_CHARS: usize = 12;

/// The feed of a run that sends nothing to the register.
pub(crate) static OFF: InspectorFeed = InspectorFeed {
    on: false,
    regions: Mutex::new(Vec::new()),
};

/// What Inspector scans separately. Each can be off while the others are on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scanned {
    Servers,
    Images,
    Functions,
    FunctionCode,
    /// Anything else, such as a code repository. A run does not read whether Inspector still scans
    /// it, so nothing closes its findings.
    Other,
}

impl Scanned {
    fn of(resource_type: Option<&str>, is_code: bool) -> Self {
        match resource_type.map(normalize_token).as_deref() {
            Some("aws_ec2_instance") => Self::Servers,
            Some("aws_ecr_container_image") => Self::Images,
            Some("aws_lambda_function") if is_code => Self::FunctionCode,
            Some("aws_lambda_function") => Self::Functions,
            _ => Self::Other,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Servers => "ec2",
            Self::Images => "ecr",
            Self::Functions => "lambda",
            Self::FunctionCode => "lambda-code",
            Self::Other => "other",
        }
    }
}

/// What a run read of one Region. What stays `None` was not read.
#[derive(Debug, Default)]
struct RegionReading {
    region: String,
    status: Option<InspectorAccountStatus>,
    /// The servers EC2 lists as terminated, which it does for a while.
    terminated: Vec<String>,
    findings: Option<Vec<InspectorFinding>>,
    coverage: Option<Vec<InspectorCoveredResource>>,
    /// Both listings, read once more. Inspector states no total, and an item that moves to a page
    /// already read is missing from a listing that looks whole.
    again: Option<(Vec<InspectorFinding>, Vec<InspectorCoveredResource>)>,
}

impl RegionReading {
    /// Every finding either reading lists.
    fn all_findings(&self) -> Vec<&InspectorFinding> {
        let mut listed = HashSet::new();
        self.findings
            .iter()
            .chain(self.again.as_ref().map(|(findings, _)| findings))
            .flatten()
            .filter(|finding| listed.insert(finding.id.as_str()))
            .collect()
    }
}

/// Collects what one account's run reads of Inspector, if the workspace wants it in the register.
#[derive(Debug, Default)]
pub(crate) struct InspectorFeed {
    on: bool,
    regions: Mutex<Vec<RegionReading>>,
}

impl InspectorFeed {
    pub(crate) fn new(on: bool) -> Self {
        Self {
            on,
            regions: Mutex::default(),
        }
    }

    /// Whether the run also asks for the findings a suppression rule hides. Without them, a finding
    /// somebody suppressed would look fixed.
    pub(crate) fn on(&self) -> bool {
        self.on
    }

    fn note(&self, region: &str, note: impl FnOnce(&mut RegionReading)) {
        if !self.on {
            return;
        }
        let mut regions = self.regions.lock().unwrap_or_else(PoisonError::into_inner);
        let position = regions
            .iter()
            .position(|reading| reading.region == region)
            .unwrap_or_else(|| {
                regions.push(RegionReading {
                    region: region.to_owned(),
                    ..RegionReading::default()
                });
                regions.len() - 1
            });
        note(&mut regions[position]);
    }

    pub(crate) fn status(&self, region: &str, status: &Result<InspectorAccountStatus, CallError>) {
        self.note(region, |reading| {
            reading.status = status.as_ref().ok().cloned()
        });
    }

    pub(crate) fn servers(&self, region: &str, servers: &[Ec2Instance]) {
        self.note(region, |reading| {
            reading.terminated = servers
                .iter()
                .filter(|server| server.metadata == MetadataService::Terminated)
                .map(|server| server.id.clone())
                .collect();
        });
    }

    pub(crate) fn findings(&self, region: &str, findings: &[InspectorFinding]) {
        self.note(region, |reading| reading.findings = Some(findings.to_vec()));
    }

    pub(crate) fn coverage(&self, region: &str, coverage: &[InspectorCoveredResource]) {
        self.note(region, |reading| reading.coverage = Some(coverage.to_vec()));
    }

    /// Whether the Region's first reading was whole, so that a second one can prove what is gone.
    fn first_was_whole(&self, region: &str) -> bool {
        let regions = self.regions.lock().unwrap_or_else(PoisonError::into_inner);
        regions.iter().any(|reading| {
            reading.region == region && reading.findings.is_some() && reading.coverage.is_some()
        })
    }

    /// What the register takes of the account. `regions` are the ones the run set out to read.
    pub(crate) fn settle(
        &self,
        account: &str,
        label: &str,
        regions: &[String],
        read_at: DateTime<Utc>,
    ) -> AccountFeed {
        let mut feed = AccountFeed {
            complete: !regions.is_empty(),
            ..AccountFeed::default()
        };
        let readings = self.regions.lock().unwrap_or_else(PoisonError::into_inner);
        for region in regions {
            match readings.iter().find(|reading| reading.region == *region) {
                Some(reading) => feed.add(reading, account, label, read_at),
                None => feed.complete = false,
            }
        }
        feed
    }
}

/// Lists the findings and the scanned resources of every Region a second time. The tests judge the
/// first reading alone; a second one that breaks off only keeps findings from closing.
pub(crate) async fn read_again<S: Source>(source: &S, regions: &[String], deadline: Instant) {
    let feed = source.inspector_feed();
    if !feed.on {
        return;
    }
    for region in regions.iter().filter(|region| feed.first_was_whole(region)) {
        let findings = by(
            deadline,
            all_pages(|token| source.inspector_findings(region, token)),
        )
        .await;
        let coverage = by(
            deadline,
            all_pages(|token| source.inspector_coverage(region, token)),
        )
        .await;
        if let (Ok(findings), Ok(coverage)) = (findings, coverage) {
            feed.note(region, |reading| reading.again = Some((findings, coverage)));
        }
    }
}

/// What one account sends to the register.
#[derive(Debug, Default)]
pub(crate) struct AccountFeed {
    findings: Vec<FeedFinding>,
    /// Whether every Region was read to the end, or has Inspector off.
    complete: bool,
    scanning: bool,
    /// Where a finding that is gone is fixed.
    close: Vec<String>,
    /// Where one that is gone is not.
    keep_open: Vec<String>,
    /// The kinds of resource Inspector scans, whose findings it therefore lists.
    listed: Vec<String>,
    unrated: usize,
}

impl AccountFeed {
    fn add(&mut self, reading: &RegionReading, account: &str, label: &str, now: DateTime<Utc>) {
        let Some(status) = &reading.status else {
            self.complete = false;
            return;
        };
        match status
            .account_status
            .as_deref()
            .map(normalize_token)
            .as_deref()
        {
            Some("enabled") => self.scanning = true,
            Some("disabled") => return,
            // Being turned on or off, or suspended: what it lists is not the whole of it.
            _ => self.complete = false,
        }
        let place = |scanned: Scanned| {
            format!(
                "inspector:{account}:{}:{}:",
                reading.region,
                scanned.as_str()
            )
        };
        self.add_findings(
            &reading.all_findings(),
            account,
            label,
            &reading.region,
            now,
            place,
        );
        let (Some(_), Some(coverage), Some((_, coverage_again))) =
            (&reading.findings, &reading.coverage, &reading.again)
        else {
            self.complete = false;
            return;
        };
        let scans = |scanned: Scanned| {
            let state = match scanned {
                Scanned::Servers => &status.ec2_status,
                Scanned::Images => &status.ecr_status,
                Scanned::Functions => &status.lambda_status,
                Scanned::FunctionCode => &status.lambda_code_status,
                Scanned::Other => return false,
            };
            is(state, "enabled")
        };
        self.listed.extend(
            [
                Scanned::Servers,
                Scanned::Images,
                Scanned::Functions,
                Scanned::FunctionCode,
            ]
            .into_iter()
            .filter(|scanned| scans(*scanned))
            .map(place),
        );
        let is_terminated = |id: &str| {
            let name = resource_name(id);
            reading.terminated.iter().any(|server| server == name)
        };
        let servers = reading.terminated.iter();
        self.close.extend(
            servers.map(|id| format!("{}{}:", place(Scanned::Servers), resource_digest(id))),
        );
        for resource in coverage
            .iter()
            .chain(coverage_again)
            .filter(|resource| is_of(resource.account.as_deref(), account))
            .filter(|resource| !is_terminated(&resource.resource_id))
        {
            let scan = resource.scan_type.as_deref().map(normalize_token);
            let kinds: &[bool] = match scan.as_deref() {
                Some("network") => &[],
                Some("package") => &[false],
                Some("code") => &[true],
                _ => &[false, true],
            };
            let gone = is_gone(resource);
            let scanned_through = scan.is_some() && was_scanned(resource);
            for is_code in kinds {
                let scanned = Scanned::of(resource.resource_type.as_deref(), *is_code);
                let below = format!(
                    "{}{}:",
                    place(scanned),
                    resource_digest(&resource.resource_id)
                );
                // One version of a function that was not scanned keeps the function's open.
                if gone || scanned_through && scans(scanned) {
                    self.close.push(below);
                } else {
                    self.keep_open.push(below);
                }
            }
        }
    }

    fn add_findings(
        &mut self,
        findings: &[&InspectorFinding],
        account: &str,
        label: &str,
        region: &str,
        now: DateTime<Utc>,
        place: impl Fn(Scanned) -> String,
    ) {
        // An organization's Inspector administrator also lists the findings of its member accounts.
        // Those belong to the member's own connection.
        for finding in findings
            .iter()
            .filter(|finding| is_of(finding.report.account.as_deref(), account))
        {
            let suppressed = match finding.status.as_deref().map(normalize_token).as_deref() {
                Some("active") => false,
                Some("suppressed") => true,
                Some("closed") => continue,
                _ => {
                    self.complete = false;
                    continue;
                }
            };
            let is_code = match finding
                .finding_type
                .as_deref()
                .map(normalize_token)
                .as_deref()
            {
                Some("package_vulnerability") => false,
                Some("code_vulnerability") => true,
                // An open port is not a vulnerability of a package; the AWS tests judge those.
                Some("network_reachability") => continue,
                _ => {
                    self.complete = false;
                    continue;
                }
            };
            let Some(resource) = finding.resource_id.as_deref() else {
                self.complete = false;
                continue;
            };
            let scanned = Scanned::of(finding.resource_type.as_deref(), is_code);
            let key = format!(
                "{}{}:{}",
                place(scanned),
                resource_digest(resource),
                finding.id
            );
            let rated = finding.severity.as_deref().unwrap_or_default();
            let Some(severity) = FeedSeverity::parse_snyk(rated) else {
                // Still there, only not rated (or informational), so it is not fixed either.
                self.keep_open.push(key);
                if normalize_token(rated) != "informational" {
                    self.unrated += 1;
                }
                continue;
            };
            let report = &finding.report;
            let mut references = report.references.clone();
            references.extend(
                report
                    .related
                    .iter()
                    .filter(|id| id.starts_with("CVE-"))
                    .map(|id| format!("https://nvd.nist.gov/vuln/detail/{id}")),
            );
            self.findings.push(FeedFinding {
                external_key: key,
                title: title(finding, resource),
                description: description(finding, resource, label, region),
                severity,
                severity_scale: Some(match &report.cvss {
                    Some(cvss) if cvss.version.starts_with('4') => "cvss_v4",
                    Some(_) => "cvss_v3",
                    None => "qualitative",
                }),
                cvss_score_tenths: report.cvss.as_ref().map(|cvss| cvss.score_tenths),
                cvss_vector: report.cvss.as_ref().map(|cvss| cvss.vector.clone()),
                found_at: finding.first_observed_at.unwrap_or(now).date_naive(),
                references,
                ignored_upstream: suppressed,
                upstream_ignore_id: None,
                last_seen_at: report.last_observed_at,
            });
        }
    }
}

/// Whether Inspector says the item is of `account`. One that names none is of the account asked.
fn is_of(named: Option<&str>, account: &str) -> bool {
    named.is_none_or(|named| named == account)
}

fn is(value: &Option<String>, word: &str) -> bool {
    value.as_deref().map(normalize_token).as_deref() == Some(word)
}

/// Whether Inspector scans the resource and its last scan went through. One that waits for its first
/// scan, or was scanned in part, has no findings to miss.
fn was_scanned(resource: &InspectorCoveredResource) -> bool {
    is(&resource.status_code, "active") && is(&resource.status_reason, "successful")
}

/// Whether Inspector says that the resource no longer exists.
fn is_gone(resource: &InspectorCoveredResource) -> bool {
    is(&resource.status_reason, "resource_terminated")
}

/// The resource without what one listing adds and the other may not: a function's version.
fn resource_name(id: &str) -> &str {
    let id = id.trim();
    if let Some((_, function)) = id.split_once(":function:") {
        return function.split(':').next().unwrap_or(function);
    }
    id.split_once(":repository/")
        .or_else(|| id.split_once(":instance/"))
        .map_or(id, |(_, name)| name)
}

/// The resource as a person reads it: an image by the start of its digest.
fn shown_name(id: &str) -> String {
    let name = resource_name(id);
    match name.split_once("sha256:") {
        Some((image, digest)) => {
            let start: String = digest.chars().take(IMAGE_DIGEST_CHARS).collect();
            format!("{image}sha256:{start}")
        }
        None => name.to_owned(),
    }
}

fn resource_digest(id: &str) -> String {
    let mut digest = sha256_hex(resource_name(id).as_bytes());
    digest.truncate(RESOURCE_DIGEST_CHARS);
    digest
}

/// Inspector's title with the vulnerability's ID, so that the register can compare it with the list
/// of exploited vulnerabilities, and the resource, since one vulnerability is found on many.
fn title(finding: &InspectorFinding, resource: &str) -> String {
    let stated = finding.report.title.as_deref().unwrap_or_default().trim();
    let id = finding.vulnerability_id.as_deref().unwrap_or_default();
    let name = match (stated.contains(id), stated.is_empty()) {
        (_, true) if id.is_empty() => "Inspector finding".to_owned(),
        (_, true) => id.to_owned(),
        (true, false) => stated.to_owned(),
        (false, false) => format!("{id} - {stated}"),
    };
    let name: String = name.chars().take(NAME_CHARS).collect();
    format!("{name} on {}", shown_name(resource))
}

fn description(finding: &InspectorFinding, resource: &str, label: &str, region: &str) -> String {
    let report = &finding.report;
    let mut lines = vec![format!(
        "Resource: {} in {region}, {label}.",
        shown_name(resource)
    )];
    if !report.packages.is_empty() {
        let named = report
            .packages
            .iter()
            .take(NAMED_PACKAGES)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let more = match report.packages.len().saturating_sub(NAMED_PACKAGES) {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        lines.push(format!("Packages: {named}{more}."));
    }
    lines.extend(report.description.clone());
    lines.join("\n")
}

/// Puts what a run read of every account into the register, unless the workspace turned the feed off
/// in the meantime. `every_account` is false when an account was not read at all.
pub(crate) async fn store(
    connection: &mut PgConnection,
    workspace: &str,
    member: Option<&str>,
    accounts: &[(String, AccountFeed)],
    every_account: bool,
    started_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let source = FeedSource::AmazonInspector;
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
    for (account, feed) in accounts {
        let request_id = format!("inspector:{account}:{}", started_at.timestamp_micros());
        let keys: Vec<&str> = feed
            .findings
            .iter()
            .map(|finding| finding.external_key.as_str())
            .collect();
        vulnerability_feed::sync_scanner_findings(
            connection,
            &SyncContext {
                workspace_id: workspace,
                scanner_name: SCANNER_NAME,
                actor_member_id: &actor,
                started_by: member,
                request_id: &request_id,
                snapshot_digest_hex: &sha256_hex(keys.join("\n").as_bytes()),
                scan_complete: feed.complete,
                close_missing_key_prefixes: &feed.close,
                keep_open_key_prefixes: &feed.keep_open,
                listed_key_prefixes: &feed.listed,
            },
            &feed.findings,
        )
        .await?;
    }
    let state = if !every_account || accounts.iter().any(|(_, feed)| !feed.complete) {
        FeedReadState::Partial
    } else if accounts.iter().any(|(_, feed)| feed.scanning) {
        FeedReadState::Complete
    } else {
        FeedReadState::NotScanning
    };
    let unrated = accounts.iter().map(|(_, feed)| feed.unrated).sum();
    vulnerability_feed_setting::note_reading(
        connection, workspace, source, started_at, state, unrated, 0,
    )
    .await
}
