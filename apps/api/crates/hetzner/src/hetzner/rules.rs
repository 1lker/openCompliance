//! The five Hetzner Cloud tests as pure functions of what one run observed: administration ports
//! closed to the internet, a firewall on every public server, server backups, HTTPS on public load
//! balancers and valid certificates.
//!
//! One run reads every connected project, and each test covers them all. A stored receipt holds
//! what was read (never a token, a server's address or a certificate) and replays offline to the same
//! outcome. Recorded checks carry compact judged inputs so portable exports replay offline and
//! reject tampering.
use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use open_compliance_connectors::address_ranges::{EVERY_ADDRESS, public_sources};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    TARGET,
    client::{Certificate, Firewall, InboundRule, Listing, LoadBalancer, Project, Server},
    constants::ADMIN_PORTS,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        FAILING_RESOURCES_MAX, FailingResource, Observation, Outcome as ContractOutcome, Provider,
        RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        format_when,
        portable::{self, Judge, Judged},
        settle,
    },
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

/// What the API token of each project needs.
pub const READ_PERMISSION: &str = "Read permission on the project";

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
        provider: Provider::Hetzner,
        permissions: &[READ_PERMISSION],
        check_prefix,
        record_addressed: true,
        title,
        statement,
    }
}

pub const ADMIN_PORTS_RULE: RuleIdentity = rule(
    "hetzner.server-admin-ports",
    "hetzner.server-admin-ports@1",
    "hetzner-server-admin-ports",
    "Hetzner server SSH and RDP closed to the internet",
    "No Hetzner Cloud server with a public address accepts SSH (22) or RDP (3389) from every address.",
);

pub const FIREWALL_RULE: RuleIdentity = rule(
    "hetzner.server-firewall",
    "hetzner.server-firewall@1",
    "hetzner-server-firewall",
    "Hetzner servers behind a firewall",
    "Every Hetzner Cloud server with a public address has a Hetzner Cloud Firewall applied.",
);

pub const BACKUPS_RULE: RuleIdentity = rule(
    "hetzner.server-backups",
    "hetzner.server-backups@1",
    "hetzner-server-backups",
    "Hetzner server backups",
    "Every Hetzner Cloud server that is not left out by label has automatic daily backups turned on.",
);

pub const HTTPS_RULE: RuleIdentity = rule(
    "hetzner.load-balancer-https",
    "hetzner.load-balancer-https@1",
    "hetzner-load-balancer-https",
    "Hetzner load balancer HTTPS",
    "Every public Hetzner Cloud Load Balancer that serves websites serves them over HTTPS only.",
);

pub const CERTIFICATES_RULE: RuleIdentity = rule(
    "hetzner.certificates-valid",
    "hetzner.certificates-valid@1",
    "hetzner-certificates-valid",
    "Hetzner certificates valid",
    "Every certificate in use in Hetzner Cloud is in date, and those Hetzner manages are issued and renewed without an error.",
);

/// How many tests a run records.
pub const COUNT: usize = 5;

pub const RULES: [RuleIdentity; COUNT] = [
    ADMIN_PORTS_RULE,
    FIREWALL_RULE,
    BACKUPS_RULE,
    HTTPS_RULE,
    CERTIFICATES_RULE,
];

pub const CATALOG: [CatalogRule; COUNT] = [
    CatalogRule {
        rule: ADMIN_PORTS_RULE,
        resource_scope: "Every server with a public IPv4, IPv6 or floating address in the connected Hetzner Cloud projects. Dedicated (Robot) servers are not read.",
        how_to_fix: "In Hetzner Console open Firewalls, and in the inbound rules for ports 22 and 3389 replace Any IPv4 and Any IPv6 with your office or VPN addresses. Apply a firewall to every listed server that has none.",
        versions: &[RuleVersion {
            version: "hetzner.server-admin-ports@1",
            checks: "Reads GET /v1/servers and GET /v1/firewalls of every connected project. For each public server it joins the inbound TCP rules of all applied firewalls that cover port 22 or 3389 and asks whether their sources together hold every IPv4 or every IPv6 address.",
            passes_when: "Every project was read, and no public server accepts port 22 or 3389 from every address.",
            fails_when: "A public server accepts port 22 or 3389 from every address, or has no Hetzner firewall.",
            insufficient_when: "A project was not read whole, or a firewall of a public server is still being applied, was not found or has a rule whose port cannot be read, with no confirmed failure. A complete read with no public server is not applicable.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: FIREWALL_RULE,
        resource_scope: "Every server with a public IPv4, IPv6 or floating address in the connected Hetzner Cloud projects. Dedicated (Robot) servers are not read.",
        how_to_fix: "In Hetzner Console open Firewalls, create a firewall with the inbound rules the server needs, and apply it to the listed servers or to a label they carry. A firewall inside the server is not seen by this test: record an exception if you rely on one.",
        versions: &[RuleVersion {
            version: "hetzner.server-firewall@1",
            checks: "Reads GET /v1/servers of every connected project and the firewalls Hetzner lists on each server's public interface, with their status.",
            passes_when: "Every project was read, and every public server has at least one applied firewall.",
            fails_when: "A public server has no firewall.",
            insufficient_when: "A project was not read whole, or a public server's only firewall is still being applied or its firewalls are not stated, with no confirmed failure. A complete read with no public server is not applicable.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: BACKUPS_RULE,
        resource_scope: "Every server in the connected Hetzner Cloud projects, except those with a label named in this test's settings. Attached Volumes are not part of a Hetzner server backup and are not judged.",
        how_to_fix: "In Hetzner Console open each listed server, choose Backups and turn them on. For servers that hold no data, such as Kubernetes nodes, add their label to this test's settings. Back up attached Volumes another way, because Hetzner's server backups leave them out.",
        versions: &[RuleVersion {
            version: "hetzner.server-backups@1",
            checks: "Reads GET /v1/servers of every connected project and whether each server has a backup window, which Hetzner sets while backups are on. It does not read the backups themselves or try a restore.",
            passes_when: "Every project was read, and every server in scope has a backup window.",
            fails_when: "A server in scope has no backup window.",
            insufficient_when: "A project was not read whole, or Hetzner did not state a server's backup window, with no confirmed failure. A complete read with no server in scope is not applicable.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: HTTPS_RULE,
        resource_scope: "Every Load Balancer with its public interface on and an HTTP or HTTPS service, in the connected Hetzner Cloud projects. One that only forwards TCP is not judged, because Hetzner cannot tell what runs inside.",
        how_to_fix: "In Hetzner Console open the listed Load Balancer, and under Services replace the HTTP service with an HTTPS service that has a certificate. Turn on its HTTP redirect to send visitors on port 80 to HTTPS.",
        versions: &[RuleVersion {
            version: "hetzner.load-balancer-https@1",
            checks: "Reads GET /v1/load_balancers of every connected project, whether the public interface is on, and the protocol and port of each service.",
            passes_when: "Every project was read, and every public Load Balancer in scope has HTTPS services and no HTTP service.",
            fails_when: "A public Load Balancer has an HTTP service. The redirect of an HTTPS service is not one.",
            insufficient_when: "A project was not read whole, or a service has a protocol this test does not know, with no confirmed failure. A complete read with no Load Balancer in scope is not applicable.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: CERTIFICATES_RULE,
        resource_scope: "Every certificate that a resource uses in the connected Hetzner Cloud projects. Unused certificates are left out.",
        how_to_fix: "Upload a new certificate in place of the listed one and select it in the Load Balancer's HTTPS service, or use a certificate Hetzner manages. For a managed certificate with an error, check that its domain still uses Hetzner DNS and retry it.",
        versions: &[RuleVersion {
            version: "hetzner.certificates-valid@1",
            checks: "Reads GET /v1/certificates of every connected project: the expiry date, what uses the certificate, and for a managed one the state of its issuance and renewal.",
            passes_when: "Every project was read, and every certificate in use is in date beyond the days set, if any, with no issuance or renewal error.",
            fails_when: "A certificate in use has expired, expires within the days set, or its issuance or renewal failed.",
            insufficient_when: "A project was not read whole, or a certificate in use is still being issued or has no expiry date, with no confirmed failure. A complete read with no certificate in use is not applicable.",
            ..RuleVersion::BASE
        }],
    },
];

const LEFT_OUT: &str = "servers_without_backup_labels";
const MIN_DAYS: &str = "min_certificate_days";

/// The position of each test that has a setting.
const BACKUPS: usize = 2;
const CERTIFICATES: usize = 4;

/// The longest `key=value` label: Hetzner allows a 253-character prefix, `/`, and 63 characters
/// each for the name and the value.
const LABEL_MAX: usize = 253 + 1 + 63 + 1 + 63;

/// A label as Hetzner writes it: `key` or `key=value`.
fn valid_label(label: &str) -> bool {
    let label = label.trim();
    !label.is_empty()
        && label.len() <= LABEL_MAX
        && !label.starts_with('=')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b'='))
}

const fn no_parameters(rule: RuleIdentity) -> RuleParameters {
    RuleParameters {
        rule_id: rule.id,
        parameters: &[],
    }
}

pub const PARAMETERS: [RuleParameters; COUNT] = [
    no_parameters(ADMIN_PORTS_RULE),
    no_parameters(FIREWALL_RULE),
    RuleParameters {
        rule_id: BACKUPS_RULE.id,
        parameters: &[Parameter {
            key: LEFT_OUT,
            label: "Labels of servers without backups",
            description: "Optional. Servers with one of these Hetzner labels are left out, for example Kubernetes nodes that hold no data. Write key, or key=value.",
            kind: Kind::Names,
            default: None,
            valid_name: valid_label,
            name_hint: "a label such as backup=none",
            ignore_case: false,
        }],
    },
    no_parameters(HTTPS_RULE),
    RuleParameters {
        rule_id: CERTIFICATES_RULE.id,
        parameters: &[Parameter {
            key: MIN_DAYS,
            label: "Fewest days before a certificate expires",
            description: "Optional. A certificate that expires within this many days fails. Leave unset to fail only expired ones.",
            kind: Kind::Days,
            default: None,
            valid_name: test_settings::valid_positive_days,
            name_hint: "",
            ignore_case: false,
        }],
    },
];

pub const JUDGES: [Judge; COUNT] = [
    judge_of(ADMIN_PORTS_RULE, |judged| judge(judged, 0)),
    judge_of(FIREWALL_RULE, |judged| judge(judged, 1)),
    judge_of(BACKUPS_RULE, |judged| judge(judged, BACKUPS)),
    judge_of(HTTPS_RULE, |judged| judge(judged, 3)),
    judge_of(CERTIFICATES_RULE, |judged| judge(judged, CERTIFICATES)),
];

const fn judge_of(rule: RuleIdentity, judge: fn(&Judged<'_>) -> Option<ContractOutcome>) -> Judge {
    Judge {
        rule_id: rule.id,
        rule_version: rule.version,
        judge,
    }
}

pub async fn resolve(
    db: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<[Settings; COUNT], sqlx::Error> {
    Ok([
        test_settings::resolve(db, workspace, &PARAMETERS[0]).await?,
        test_settings::resolve(db, workspace, &PARAMETERS[1]).await?,
        test_settings::resolve(db, workspace, &PARAMETERS[2]).await?,
        test_settings::resolve(db, workspace, &PARAMETERS[3]).await?,
        test_settings::resolve(db, workspace, &PARAMETERS[4]).await?,
    ])
}

/// The optional test settings a run applied. No test waits for one.
#[derive(Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = HetznerParameters)]
pub struct Parameters {
    /// Labels whose servers the backup test leaves out.
    pub servers_without_backup_labels: Vec<String>,
    #[schema(required = true)]
    pub min_certificate_days: Option<u16>,
}

impl Parameters {
    pub fn from_settings(settings: &[Settings; COUNT]) -> Self {
        Self {
            servers_without_backup_labels: settings[BACKUPS]
                .names(LEFT_OUT)
                .unwrap_or_default()
                .iter()
                .map(|label| label.trim().to_owned())
                .collect(),
            min_certificate_days: settings[CERTIFICATES].days(MIN_DAYS),
        }
    }

    /// Whether the settings leave a server with this `key` or `key=value` label out.
    pub(super) fn leaves_out(&self, label: &str) -> bool {
        self.servers_without_backup_labels.iter().any(|wanted| {
            wanted == label || label.split_once('=').is_some_and(|(key, _)| wanted == key)
        })
    }
}

/// Why a read did not finish cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HetznerSourceError)]
pub enum SourceError {
    /// The token file on the server could not be read or holds no token.
    SecretUnreadable,
    /// Hetzner rejected the token (HTTP 401).
    Authentication,
    /// Hetzner denied a required read (HTTP 403).
    PermissionDenied,
    /// The token reads a project that another token of this connection already reads.
    DuplicateProject,
    /// Hetzner returned HTTP 429 and retries within the run deadline did not succeed.
    RateLimited,
    /// A page was missing or repeated records, or the listing did not end.
    PaginationGap,
    /// Hetzner was unreachable, timed out, returned HTTP 5xx, or attempted a redirect.
    Unavailable,
    /// Hetzner returned malformed JSON or a record with an unexpected field.
    InvalidResponse,
    /// A response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

pub(crate) fn coverage_reason(error: SourceError) -> CoverageReason {
    match error {
        SourceError::PermissionDenied => CoverageReason::MissingPermission,
        SourceError::RateLimited => CoverageReason::RateLimit,
        SourceError::PaginationGap => CoverageReason::PaginationGap,
        SourceError::Authentication
        | SourceError::SecretUnreadable
        | SourceError::DuplicateProject => CoverageReason::CredentialRefused,
        SourceError::Unavailable | SourceError::InvalidResponse | SourceError::ResponseTooLarge => {
            CoverageReason::SourceUnavailable
        }
    }
}

fn source_error_reason(project: &str, error: SourceError) -> String {
    let reason = match error {
        SourceError::SecretUnreadable => "the API token is unreadable on the server",
        SourceError::Authentication => "Hetzner rejected the API token",
        SourceError::PermissionDenied => "Hetzner denied a required read",
        SourceError::DuplicateProject => {
            "its API token reads a project that is already connected; use a token made in this project"
        }
        SourceError::RateLimited => "Hetzner rate limited the collection",
        SourceError::PaginationGap => "a page of the Hetzner API was missing or repeated",
        SourceError::InvalidResponse => "Hetzner returned incomplete or invalid fields",
        SourceError::ResponseTooLarge => "a Hetzner response exceeded the size limit",
        SourceError::Unavailable => "the Hetzner API was unavailable",
    };
    format!("Project {project}: {reason}.")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = HetznerOutcome)]
pub enum Outcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl Outcome {
    pub fn contract(self) -> ContractOutcome {
        match self {
            Self::NotApplicable => ContractOutcome::NotApplicable,
            Self::Passed => ContractOutcome::Passed,
            Self::Failed => ContractOutcome::Failed,
            Self::InsufficientEvidence => ContractOutcome::InsufficientEvidence,
        }
    }

    fn of(outcome: ContractOutcome) -> Self {
        match outcome {
            ContractOutcome::Passed => Self::Passed,
            ContractOutcome::Failed => Self::Failed,
            ContractOutcome::NotApplicable => Self::NotApplicable,
            ContractOutcome::InsufficientEvidence => Self::InsufficientEvidence,
        }
    }

    pub fn as_str(self) -> &'static str {
        self.contract().as_str()
    }
}

/// Everything one run observed, one entry per connected project.
#[derive(Serialize, Deserialize)]
pub struct Inputs {
    pub observed_at: DateTime<Utc>,
    pub parameters: Parameters,
    pub projects: Vec<Project>,
}

impl Inputs {
    /// Each project that was not read whole, with why.
    fn errors(&self) -> impl Iterator<Item = (&Project, SourceError)> {
        self.projects
            .iter()
            .filter_map(|project| project.error().map(|error| (project, error)))
    }

    pub fn primary_source_error(&self) -> Option<SourceError> {
        self.errors().next().map(|(_, error)| error)
    }

    /// The error every project ended with, when they all ended with the same one.
    pub(super) fn shared_error(&self) -> Option<SourceError> {
        let first = self.projects.first()?.error()?;
        self.projects
            .iter()
            .all(|project| project.error() == Some(first))
            .then_some(first)
    }

    /// Why the connection needs attention: each unread project with its reason.
    pub fn error_reasons(&self) -> Option<String> {
        let reasons: Vec<String> = self
            .errors()
            .map(|(project, error)| source_error_reason(&project.name, error))
            .collect();
        (!reasons.is_empty()).then(|| reasons.join(" "))
    }

    /// Whether every project's token was allowed to read. A token Hetzner does not know says
    /// nothing about its permission.
    pub fn permission_granted(&self) -> Option<bool> {
        if self
            .errors()
            .any(|(_, error)| error == SourceError::PermissionDenied)
        {
            Some(false)
        } else {
            self.primary_source_error().is_none().then_some(true)
        }
    }
}

#[derive(Serialize, Deserialize, ToSchema)]
#[schema(as = HetznerAssessment)]
#[serde(rename_all = "camelCase")]
pub struct Assessment {
    pub rule_id: String,
    pub outcome: Outcome,
    pub coverage: CoverageState,
    pub coverage_reasons: Vec<CoverageReason>,
    /// Always empty: every setting of these tests is optional.
    pub missing_parameters: Vec<String>,
    /// What the run found, or why it could not read a project.
    pub reason: String,
    pub failing_resources: Vec<FailingResource>,
    /// Servers, Load Balancers or certificates in scope, over all projects.
    pub in_scope: u32,
    pub passing: u32,
    pub failing: u32,
    pub undecided: u32,
}

/// What a recorded check replays from.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Facts {
    /// Whether every project was read whole.
    read: bool,
    passing: u32,
    failing: u32,
    undecided: u32,
    /// The earliest expiry among certificates in use; only for the certificate test.
    earliest_expiry: Option<DateTime<Utc>>,
}

impl Facts {
    fn outcome(&self) -> ContractOutcome {
        if self.failing > 0 {
            ContractOutcome::Failed
        } else if !self.read || self.undecided > 0 {
            ContractOutcome::InsufficientEvidence
        } else if self.passing == 0 {
            ContractOutcome::NotApplicable
        } else {
            ContractOutcome::Passed
        }
    }
}

/// Whether a certificate has expired, or does so within the days set.
fn expires_too_soon(expiry: DateTime<Utc>, now: DateTime<Utc>, days: Option<u16>) -> bool {
    expiry - now <= Duration::days(i64::from(days.unwrap_or(0)))
}

fn judge(judged: &Judged<'_>, i: usize) -> Option<ContractOutcome> {
    let facts: Facts = serde_json::from_value(judged.judged.clone()).ok()?;
    facts
        .passing
        .checked_add(facts.failing)?
        .checked_add(facts.undecided)?;
    let expired = facts.earliest_expiry.is_some_and(|expiry| {
        expires_too_soon(expiry, judged.finished_at, judged.settings.days(MIN_DAYS))
    });
    if !judged.settings.conforms(PARAMETERS[i].parameters)
        || (i != CERTIFICATES && facts.earliest_expiry.is_some())
        || (expired && facts.failing == 0)
    {
        return None;
    }
    Some(facts.outcome())
}

/// What a test found out about one resource.
enum Standing {
    Passed,
    /// Why it fails, as a sentence.
    Failed(String),
    /// Why it cannot be decided, as a sentence.
    Undecided(String),
    OutOfScope,
}

/// Whether an inbound rule covers `port`; `None` when its port cannot be read.
fn covers(rule: &InboundRule, port: u16) -> Option<bool> {
    let ports = rule.port.as_deref()?.trim();
    let (first, last) = ports.split_once('-').unwrap_or((ports, ports));
    let (first, last): (u16, u16) = (first.trim().parse().ok()?, last.trim().parse().ok()?);
    Some((first..=last).contains(&port))
}

const FIREWALLS_NOT_STATED: &str = "Hetzner did not state the server's firewalls.";
const NO_FIREWALL: &str =
    "It has a public address and no Hetzner firewall, so Hetzner blocks no port.";
const APPLIED: &str = "applied";

fn admin_ports(server: &Server, firewalls: &BTreeMap<u64, &Firewall>) -> Standing {
    if !server.addresses.any() {
        return Standing::OutOfScope;
    }
    let Some(on_server) = &server.firewalls else {
        return Standing::Undecided(FIREWALLS_NOT_STATED.into());
    };
    if on_server.is_empty() {
        return Standing::Failed(NO_FIREWALL.into());
    }
    let applied: Vec<Option<&Firewall>> = on_server
        .iter()
        .filter(|firewall| firewall.status == APPLIED)
        .map(|firewall| firewalls.get(&firewall.id).copied())
        .collect();
    let mut unclear = None;
    let rules: Vec<&InboundRule> = applied
        .iter()
        .flatten()
        .flat_map(|firewall| &firewall.inbound)
        .filter(|rule| rule.protocol == "tcp")
        .collect();
    // Firewalls only ever add to what another one allows, so a port that is open stays open
    // whatever the unclear parts say.
    let mut open = Vec::new();
    for (port, service) in ADMIN_PORTS {
        let mut sources = Vec::new();
        for rule in &rules {
            match covers(rule, port) {
                Some(true) => sources.extend(rule.sources.iter().map(String::as_str)),
                Some(false) => {}
                None => unclear = Some("A firewall rule has a port this test cannot read."),
            }
        }
        let [every_ipv4, every_ipv6] =
            EVERY_ADDRESS.map(|range| !public_sources(&sources, &[range]).is_empty());
        if (every_ipv4 && server.addresses.ipv4) || (every_ipv6 && server.addresses.ipv6) {
            open.push(format!("{service} ({port})"));
        } else if (every_ipv4 || every_ipv6) && server.addresses.floating {
            unclear = Some(
                "Its firewall lets every IPv4 or every IPv6 address reach SSH or RDP, and Hetzner did not state which of the two its Floating IP is.",
            );
        }
    }
    if !open.is_empty() {
        return Standing::Failed(format!(
            "Its firewall lets every address reach {}.",
            open.join(" and ")
        ));
    }
    if applied.contains(&None) {
        unclear = Some("A firewall on the server was not in the firewall list.");
    }
    if applied.len() < on_server.len() {
        unclear = Some("Hetzner is still applying a firewall to the server.");
    }
    unclear.map_or(Standing::Passed, |reason| {
        Standing::Undecided(reason.into())
    })
}

fn has_firewall(server: &Server) -> Standing {
    if !server.addresses.any() {
        return Standing::OutOfScope;
    }
    match server.firewalls.as_deref() {
        None => Standing::Undecided(FIREWALLS_NOT_STATED.into()),
        Some([]) => Standing::Failed(NO_FIREWALL.into()),
        Some(on_server) if on_server.iter().any(|f| f.status == APPLIED) => Standing::Passed,
        Some(_) => {
            Standing::Undecided("Hetzner is still applying the server's only firewall.".into())
        }
    }
}

fn backups(server: &Server, parameters: &Parameters) -> Standing {
    if server
        .labels
        .iter()
        .any(|label| parameters.leaves_out(label))
    {
        return Standing::OutOfScope;
    }
    match server.backups {
        Some(true) => Standing::Passed,
        Some(false) => Standing::Failed("Automatic backups are off.".into()),
        None => Standing::Undecided("Hetzner did not state whether backups are on.".into()),
    }
}

fn https(balancer: &LoadBalancer) -> Standing {
    if !balancer.public {
        return Standing::OutOfScope;
    }
    let ports: Vec<String> = balancer
        .services
        .iter()
        .filter(|service| service.protocol == "http")
        .map(|service| service.listen_port.to_string())
        .collect();
    if !ports.is_empty() {
        return Standing::Failed(format!(
            "It serves unencrypted HTTP on port {}.",
            ports.join(", ")
        ));
    }
    if balancer
        .services
        .iter()
        .any(|service| !matches!(service.protocol.as_str(), "https" | "tcp"))
    {
        return Standing::Undecided("A service has a protocol this test does not know.".into());
    }
    if balancer
        .services
        .iter()
        .any(|service| service.protocol == "https")
    {
        Standing::Passed
    } else {
        Standing::OutOfScope
    }
}

fn certificate(certificate: &Certificate, now: DateTime<Utc>, days: Option<u16>) -> Standing {
    if certificate.used_by.is_empty() {
        return Standing::OutOfScope;
    }
    let state = |state: fn(&super::client::CertificateStatus) -> Option<&str>| {
        certificate.status.as_ref().and_then(state)
    };
    let issuance = state(|status| status.issuance.as_deref());
    if issuance == Some("failed") {
        return Standing::Failed("Hetzner could not issue it.".into());
    }
    let expiry = certificate.not_valid_after;
    if let Some(expiry) = expiry.filter(|expiry| expires_too_soon(*expiry, now, days)) {
        let verb = if expiry <= now { "expired" } else { "expires" };
        return Standing::Failed(format!("It {verb} on {}.", format_when(Some(expiry), "")));
    }
    if state(|status| status.renewal.as_deref()) == Some("failed") {
        return Standing::Failed("Hetzner could not renew it.".into());
    }
    if issuance == Some("pending") {
        return Standing::Undecided("Hetzner is still issuing it.".into());
    }
    if expiry.is_none() {
        return Standing::Undecided("Hetzner did not state its expiry date.".into());
    }
    Standing::Passed
}

/// A failing or undecided resource, named with its project.
struct Finding {
    resource: FailingResource,
    reason: String,
}

struct Evaluation {
    facts: Facts,
    failures: Vec<Finding>,
    undecided: Vec<Finding>,
    outcome: ContractOutcome,
    coverage: Coverage,
    summary: String,
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Gathers one test over every project.
#[derive(Default)]
struct Tally {
    passing: usize,
    failures: Vec<Finding>,
    undecided: Vec<Finding>,
    /// Whether any project answered, so an unread one leaves the test partly read.
    observed_any: bool,
    gaps: Vec<CoverageReason>,
    errors: Vec<String>,
}

impl Tally {
    fn listing<T>(&mut self, project: &Project, listing: &Listing<T>) {
        self.observed_any |= listing.error.is_none() || !listing.items.is_empty();
        if let Some(error) = listing.error {
            self.gaps.push(coverage_reason(error));
            let reason = source_error_reason(&project.name, error);
            if !self.errors.contains(&reason) {
                self.errors.push(reason);
            }
        }
    }

    fn add(&mut self, project: &Project, kind: &str, id: u64, name: &str, standing: Standing) {
        let finding = |reason| Finding {
            resource: FailingResource::new(
                format!("{kind}/{id}"),
                format!("{} / {name}", project.name),
            ),
            reason,
        };
        match standing {
            Standing::Passed => self.passing += 1,
            Standing::Failed(reason) => self.failures.push(finding(reason)),
            Standing::Undecided(reason) => self.undecided.push(finding(reason)),
            Standing::OutOfScope => {}
        }
    }
}

/// What each test counts, as its summary names it, and the listings it reads.
const SUBJECTS: [(&str, &[&str]); COUNT] = [
    ("servers with a public address", &["servers", "firewalls"]),
    ("servers with a public address", &["servers"]),
    ("servers", &["servers"]),
    (
        "public Load Balancers with web traffic",
        &["load_balancers"],
    ),
    ("certificates in use", &["certificates"]),
];

impl Inputs {
    fn evaluate(&self, i: usize) -> Evaluation {
        let mut tally = Tally::default();
        let mut earliest_expiry: Option<DateTime<Utc>> = None;
        for project in &self.projects {
            match i {
                0..=BACKUPS => {
                    tally.listing(project, &project.servers);
                    if i == 0 {
                        tally.listing(project, &project.firewalls);
                    }
                    let firewalls = project
                        .firewalls
                        .items
                        .iter()
                        .map(|firewall| (firewall.id, firewall))
                        .collect();
                    for server in &project.servers.items {
                        let standing = match i {
                            0 => admin_ports(server, &firewalls),
                            1 => has_firewall(server),
                            _ => backups(server, &self.parameters),
                        };
                        tally.add(project, "server", server.id, &server.name, standing);
                    }
                }
                3 => {
                    tally.listing(project, &project.load_balancers);
                    for balancer in &project.load_balancers.items {
                        let standing = https(balancer);
                        tally.add(
                            project,
                            "load-balancer",
                            balancer.id,
                            &balancer.name,
                            standing,
                        );
                    }
                }
                _ => {
                    tally.listing(project, &project.certificates);
                    for item in &project.certificates.items {
                        let standing = certificate(
                            item,
                            self.observed_at,
                            self.parameters.min_certificate_days,
                        );
                        if !item.used_by.is_empty()
                            && let Some(expiry) = item.not_valid_after
                        {
                            earliest_expiry =
                                Some(earliest_expiry.map_or(expiry, |old| old.min(expiry)));
                        }
                        tally.add(project, "certificate", item.id, &item.name, standing);
                    }
                }
            }
        }
        let facts = Facts {
            read: tally.errors.is_empty(),
            passing: count(tally.passing),
            failing: count(tally.failures.len()),
            undecided: count(tally.undecided.len()),
            earliest_expiry,
        };
        let mut coverage = tally
            .gaps
            .iter()
            .fold(Coverage::complete(), |coverage, gap| {
                coverage.and(tally.observed_any, *gap)
            });
        if !tally.undecided.is_empty() {
            coverage = coverage.and(true, CoverageReason::NotStated);
        }
        let total = tally.passing + tally.failures.len() + tally.undecided.len();
        let subject = SUBJECTS[i].0;
        let mut summary = if total == 0 {
            format!("No {subject} found.")
        } else {
            format!(
                "{} of {total} {subject} meet this test; {} do not, {} undecided.",
                facts.passing, facts.failing, facts.undecided
            )
        };
        for error in &tally.errors {
            summary.push(' ');
            summary.push_str(error);
        }
        Evaluation {
            outcome: facts.outcome(),
            facts,
            failures: tally.failures,
            undecided: tally.undecided,
            coverage,
            summary,
        }
    }

    pub fn assessment(&self, i: usize) -> Assessment {
        let e = self.evaluate(i);
        Assessment {
            rule_id: RULES[i].id.to_owned(),
            outcome: Outcome::of(settle(&e.coverage, e.outcome)),
            coverage: e.coverage.state(),
            coverage_reasons: e.coverage.reasons().to_vec(),
            missing_parameters: Vec::new(),
            reason: e.summary,
            in_scope: e
                .facts
                .passing
                .saturating_add(e.facts.failing)
                .saturating_add(e.facts.undecided),
            passing: e.facts.passing,
            failing: e.facts.failing,
            undecided: e.facts.undecided,
            failing_resources: e.failures.into_iter().map(|f| f.resource).collect(),
        }
    }

    pub fn result(
        &self,
        workspace: &str,
        i: usize,
        settings: Settings,
        started_at: DateTime<Utc>,
    ) -> CheckResult {
        let e = self.evaluate(i);
        let rule = RULES[i];
        let source = "Hetzner Cloud API";
        // Keep the all-or-nothing resource list separate from the bounded observation list.
        let resources = (e.coverage.state() == CoverageState::Complete).then(|| {
            e.failures
                .iter()
                .map(|failure| failure.resource.clone())
                .collect::<Vec<_>>()
        });
        let judged = serde_json::json!(e.facts);
        let findings: Vec<(&str, &Finding)> = e
            .failures
            .iter()
            .map(|finding| ("failed", finding))
            .chain(e.undecided.iter().map(|finding| ("undecided", finding)))
            .take(FAILING_RESOURCES_MAX)
            .collect();
        let result = portable::fit_check(workspace, findings.len(), |keep| {
            let mut facts = vec![Observation {
                key: "summary".into(),
                label: rule.title.into(),
                detail: e.summary.clone(),
                source: source.into(),
                observed_at: self.observed_at,
            }];
            facts.extend(
                findings
                    .iter()
                    .take(keep)
                    .map(|(state, finding)| Observation {
                        key: format!("{state}-{}", finding.resource.id),
                        label: finding.resource.name.clone(),
                        detail: finding.reason.clone(),
                        source: source.into(),
                        observed_at: self.observed_at,
                    }),
            );
            CheckResult::new(
                Collection {
                    rule,
                    target: Target {
                        id: TARGET.into(),
                        name: "Hetzner Cloud".into(),
                    },
                    run: CollectionRun {
                        requested_scope: SUBJECTS[i].1.iter().map(|s| (*s).to_owned()).collect(),
                        window_from: None,
                        as_of: self.observed_at,
                        collector_version: "hetzner-collector@1",
                        started_at,
                        finished_at: self.observed_at,
                    },
                    coverage: e.coverage.clone(),
                },
                e.outcome,
                facts,
                rule.title.into(),
            )
            .with_judged(judged.clone())
            .with_settings(settings.clone())
            .with_blocking_settings(Vec::<String>::new())
        });
        portable::without_unfit_resources(workspace, result.with_failing_resources(resources))
    }
}

#[derive(Serialize, Deserialize)]
pub struct Receipt {
    versions: [String; COUNT],
    pub inputs: Inputs,
}

impl Receipt {
    pub fn new(inputs: Inputs) -> Self {
        Self {
            inputs,
            versions: RULES.map(|r| r.version.to_owned()),
        }
    }

    pub fn replay(&self) -> Option<[Assessment; COUNT]> {
        (self.versions == RULES.map(|r| r.version))
            .then(|| std::array::from_fn(|i| self.inputs.assessment(i)))
    }

    pub fn overall_outcome(&self) -> Outcome {
        let Some(results) = self.replay() else {
            return Outcome::InsufficientEvidence;
        };
        if results.iter().any(|r| r.outcome == Outcome::Failed) {
            Outcome::Failed
        } else if results
            .iter()
            .all(|r| matches!(r.outcome, Outcome::Passed | Outcome::NotApplicable))
        {
            Outcome::Passed
        } else {
            Outcome::InsufficientEvidence
        }
    }
}

#[cfg(test)]
mod tests;
