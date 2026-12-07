//! Opt-in probes that prove sign-in, each enabled connector and the HTTPS endpoint work.
//!
//! Every probe is one function in its own file and returns a [`Probe`]. Reasons and hints are
//! static strings, so a probe cannot echo a secret, a token or a provider response.

use std::{io, path::PathBuf, sync::Arc};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::{
    access::AccessPolicy,
    aws_connector,
    config::setting,
    control_register::prowler,
    github_routes::{self, Connection},
    google_routes,
    oidc_routes::{self, ProviderSettings},
};

mod aws;
mod azure;
mod database;
pub(crate) mod entra;
mod evidence;
mod github;
mod google;
mod google_cloud;
mod oidc;
pub(crate) mod okta;
pub(crate) mod rippling;
mod tls;

#[cfg(test)]
mod tests;

const TLS_WARNING_DAYS: &str = "OPEN_COMPLIANCE_PREFLIGHT_TLS_WARNING_DAYS";
const CLOCK_SKEW_SECONDS: &str = "OPEN_COMPLIANCE_PREFLIGHT_CLOCK_SKEW_SECONDS";
const MIN_FREE_MEBIBYTES: &str = "OPEN_COMPLIANCE_PREFLIGHT_MIN_FREE_MEBIBYTES";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Status {
    Ok,
    Warning,
    Failed,
    Skipped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProbeId {
    OidcDiscovery,
    OidcAcr,
    GithubApp,
    GithubWorkspace,
    GoogleClient,
    GoogleWorkspace,
    GoogleCloud,
    AwsAccount,
    ProwlerWorkspace,
    AzureConnection,
    AzureWorkspace,
    EntraConnection,
    EntraWorkspace,
    OktaConnection,
    OktaWorkspace,
    RipplingConnection,
    RipplingWorkspace,
    TlsCertificate,
    EvidenceDirectory,
    ClockSkew,
    ActiveOperator,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Probe {
    pub(crate) id: ProbeId,
    pub(crate) status: Status,
    /// Stable machine-readable reason for the status.
    pub(crate) code: &'static str,
    /// The next step to fix or understand the result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) hint: Option<&'static str>,
    /// When the served certificate stops being valid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expires_at: Option<DateTime<Utc>>,
    /// Database clock minus this host's clock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) clock_skew_seconds: Option<i64>,
    /// Free space on the volume holding the evidence directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) free_mebibytes: Option<u64>,
}

impl Probe {
    fn new(id: ProbeId, status: Status, code: &'static str, hint: Option<&'static str>) -> Self {
        Self {
            id,
            status,
            code,
            hint,
            expires_at: None,
            clock_skew_seconds: None,
            free_mebibytes: None,
        }
    }

    pub(crate) fn ok(id: ProbeId, code: &'static str) -> Self {
        Self::new(id, Status::Ok, code, None)
    }

    pub(crate) fn warning(id: ProbeId, code: &'static str, hint: &'static str) -> Self {
        Self::new(id, Status::Warning, code, Some(hint))
    }

    pub(crate) fn failed(id: ProbeId, code: &'static str, hint: &'static str) -> Self {
        Self::new(id, Status::Failed, code, Some(hint))
    }

    pub(crate) fn skipped(id: ProbeId, code: &'static str, hint: &'static str) -> Self {
        Self::new(id, Status::Skipped, code, Some(hint))
    }

    fn with_hint(mut self, hint: &'static str) -> Self {
        self.hint = Some(hint);
        self
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Report {
    /// False when any probe failed. Warnings and skipped probes do not fail the report.
    pub(crate) ready: bool,
    pub(crate) probes: Vec<Probe>,
}

impl Report {
    pub(crate) fn new(probes: Vec<Probe>) -> Self {
        Self {
            ready: probes.iter().all(|probe| probe.status != Status::Failed),
            probes,
        }
    }
}

/// A product-owner threshold read from the environment. Without a value the probe reports the
/// measured value for information and never fails on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Threshold {
    Unset,
    Value(u64),
    Invalid,
}

impl Threshold {
    fn from_environment(key: &str) -> Self {
        match setting(key) {
            None => Self::Unset,
            Some(value) => value.parse().map_or(Self::Invalid, Self::Value),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Thresholds {
    pub(crate) tls_warning_days: Threshold,
    pub(crate) clock_skew_seconds: Threshold,
    pub(crate) min_free_mebibytes: Threshold,
}

impl Thresholds {
    pub(crate) fn from_environment() -> Self {
        Self {
            tls_warning_days: Threshold::from_environment(TLS_WARNING_DAYS),
            clock_skew_seconds: Threshold::from_environment(CLOCK_SKEW_SECONDS),
            min_free_mebibytes: Threshold::from_environment(MIN_FREE_MEBIBYTES),
        }
    }
}

/// A connector or sign-in setting as the offline check sees it.
pub(crate) enum Setup<T> {
    Disabled,
    Ready(T),
    Invalid,
}

impl<T> From<io::Result<Option<T>>> for Setup<T> {
    fn from(result: io::Result<Option<T>>) -> Self {
        match result {
            Ok(None) => Self::Disabled,
            Ok(Some(value)) => Self::Ready(value),
            Err(_) => Self::Invalid,
        }
    }
}

/// A connector setting parsed with the exact reason it was refused, so Setup check names the
/// missing or invalid setting without echoing any value.
pub(crate) enum ConnectorSetup<T, E> {
    Disabled,
    Ready(T),
    Invalid {
        /// The configured workspace when one was valid, so a workspace-scoped report hides
        /// another workspace's misconfigured connector just like a healthy one.
        workspace: Option<String>,
        issue: E,
    },
}

fn configured_workspace(key: &str, read: impl Fn(&str) -> Option<String>) -> Option<String> {
    read(key).filter(|id| crate::valid_id(id) && id != crate::access::DEMO_WORKSPACE)
}

/// Which workspaces a report may describe.
#[derive(Clone, Copy)]
pub(crate) enum Scope<'a> {
    /// The whole installation, for the operator at the command line.
    Installation,
    /// One workspace. A connector bound to another workspace reads as not enabled.
    Workspace(&'a str),
}

impl Scope<'_> {
    fn includes(&self, workspace: &str) -> bool {
        match self {
            Self::Installation => true,
            Self::Workspace(own) => *own == workspace,
        }
    }

    fn workspace(&self) -> Option<&str> {
        match self {
            Self::Installation => None,
            Self::Workspace(own) => Some(own),
        }
    }
}

pub(crate) struct Target {
    pub(crate) origin: String,
    pub(crate) public_demo: bool,
    pub(crate) oidc: Setup<ProviderSettings>,
    pub(crate) github: Setup<Connection>,
    pub(crate) google: Setup<Arc<google_routes::Config>>,
    pub(crate) google_cloud: Setup<Arc<crate::google_cloud::Config>>,
    pub(crate) aws: Result<Option<Arc<aws_connector::Config>>, aws_connector::ConfigError>,
    pub(crate) prowler_workspace: Setup<String>,
    pub(crate) azure: Setup<Arc<crate::azure::Config>>,
    pub(crate) entra: ConnectorSetup<Arc<crate::entra::Config>, entra::Issue>,
    pub(crate) okta: ConnectorSetup<Arc<crate::okta_connector::Config>, okta::Issue>,
    pub(crate) rippling: ConnectorSetup<Arc<crate::rippling::Config>, rippling::Issue>,
    pub(crate) evidence_directory: Option<PathBuf>,
    pub(crate) thresholds: Thresholds,
}

impl Target {
    /// Reads the same settings the server reads at startup.
    pub(crate) fn from_environment(policy: &AccessPolicy) -> Self {
        let oidc = oidc_routes::live_provider_settings(policy);
        let shared_oidc = matches!(oidc, Ok(Some(_)));
        Self {
            origin: policy.origin().to_owned(),
            public_demo: policy.public_demo,
            oidc: oidc.into(),
            github: github_routes::configure(policy, shared_oidc).into(),
            google: google_routes::Config::load(policy, shared_oidc).into(),
            google_cloud: crate::google_cloud::Config::load(policy, shared_oidc).into(),
            aws: aws_connector::Config::load(policy.public_demo, shared_oidc),
            prowler_workspace: prowler::configure()
                .map(|scope| scope.map(|scope| scope.workspace().to_owned()))
                .into(),
            azure: crate::azure::Config::load(policy, shared_oidc).into(),
            entra: entra::load(policy, shared_oidc),
            okta: okta::load(policy, shared_oidc),
            rippling: rippling::load(policy, shared_oidc),
            evidence_directory: setting("OPEN_COMPLIANCE_EVIDENCE_DIRECTORY").map(PathBuf::from),
            thresholds: Thresholds::from_environment(),
        }
    }
}

const COLLECTION_PAUSED_HINT: &str = "Collection is paused until an administrator confirms this restored installation as production.";

fn paused_probe(id: ProbeId, ready: bool) -> Vec<Probe> {
    if ready {
        vec![Probe::skipped(
            id,
            crate::installation_identity::COLLECTION_PAUSED_ERROR,
            COLLECTION_PAUSED_HINT,
        )]
    } else {
        Vec::new()
    }
}

/// Runs every probe once, concurrently, and returns them in a fixed order.
pub(crate) async fn run(target: &Target, pool: Option<&PgPool>, scope: Scope<'_>) -> Report {
    let issuer = match &target.oidc {
        Setup::Ready(settings) => Some(settings.issuer()),
        _ => None,
    };
    let shared_oidc = matches!(target.oidc, Setup::Ready(_));
    let paused = match pool {
        Some(pool) => crate::installation_identity::is_paused(pool)
            .await
            .unwrap_or(false),
        None => false,
    };
    let (
        oidc,
        github,
        google,
        cloud,
        azure,
        aws,
        entra,
        okta,
        rippling,
        tls,
        evidence,
        clock,
        operator,
        workspaces,
    ) = tokio::join!(
        oidc::probes(&target.oidc),
        async {
            if paused {
                paused_probe(ProbeId::GithubApp, matches!(target.github, Setup::Ready(_)))
            } else {
                github::probes(&target.github, pool, scope).await
            }
        },
        async {
            if paused {
                paused_probe(
                    ProbeId::GoogleClient,
                    matches!(target.google, Setup::Ready(_)),
                )
            } else {
                google::probes(&target.google, scope).await
            }
        },
        async {
            if paused {
                paused_probe(
                    ProbeId::GoogleCloud,
                    matches!(target.google_cloud, Setup::Ready(_)),
                )
            } else {
                google_cloud::probes(&target.google_cloud, scope, target.public_demo, shared_oidc)
                    .await
            }
        },
        async {
            if paused {
                paused_probe(
                    ProbeId::AzureConnection,
                    matches!(target.azure, Setup::Ready(_)),
                )
            } else {
                azure::probes(&target.azure, scope).await
            }
        },
        async {
            if paused {
                paused_probe(ProbeId::AwsAccount, matches!(target.aws, Ok(Some(_))))
            } else {
                aws::probes(&target.aws, scope).await
            }
        },
        async {
            if paused {
                paused_probe(
                    ProbeId::EntraConnection,
                    matches!(target.entra, ConnectorSetup::Ready(_)),
                )
            } else {
                entra::probes(&target.entra, scope).await
            }
        },
        async {
            if paused {
                paused_probe(
                    ProbeId::OktaConnection,
                    matches!(target.okta, ConnectorSetup::Ready(_)),
                )
            } else {
                okta::probes(&target.okta, scope).await
            }
        },
        async {
            if paused {
                paused_probe(
                    ProbeId::RipplingConnection,
                    matches!(target.rippling, ConnectorSetup::Ready(_)),
                )
            } else {
                rippling::probes(&target.rippling, scope).await
            }
        },
        tls::certificate(&target.origin, target.thresholds.tls_warning_days),
        evidence::directory(
            target.evidence_directory.as_deref(),
            target.thresholds.min_free_mebibytes
        ),
        database::clock_skew(pool, target.thresholds.clock_skew_seconds),
        database::active_operator(pool, scope.workspace(), issuer, target.public_demo),
        database::connector_workspaces(pool, target, scope),
    );
    let mut probes = Vec::new();
    probes.extend(oidc);
    probes.push(tls);
    probes.extend(github);
    probes.extend(google);
    probes.extend(cloud);
    probes.extend(azure);
    probes.extend(aws);
    probes.extend(entra);
    probes.extend(okta);
    probes.extend(rippling);
    probes.extend(workspaces);
    probes.push(evidence);
    probes.push(clock);
    probes.push(operator);
    Report::new(probes)
}

const FIX_CONFIGURATION: &str =
    "Fix the configuration problem reported by the offline check, then run this check again.";
