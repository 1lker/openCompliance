use std::sync::Arc;

use crate::aws_connector::{
    Config, ConfigError,
    sdk::{Session, SessionError},
    source::CallError,
};

use super::{FIX_CONFIGURATION, Probe, ProbeId, Scope, paused_probe};

pub(super) async fn probes(
    setup: &Result<Option<Arc<Config>>, ConfigError>,
    scope: Scope<'_>,
    paused: bool,
) -> Vec<Probe> {
    match setup {
        Err(error) => vec![refusal(error.clone())],
        Ok(Some(config)) if scope.includes(config.workspace()) => {
            if paused {
                return vec![paused_probe(ProbeId::AwsAccount)];
            }
            vec![session(Session::open(config).await.map(drop))]
        }
        // A connector bound to another workspace reads exactly like no connector.
        Ok(_) => vec![Probe::skipped(
            ProbeId::AwsAccount,
            "not_enabled",
            "The AWS connector is not enabled.",
        )],
    }
}

/// Why the deployment's AWS settings were refused at startup.
pub(super) fn refusal(error: ConfigError) -> Probe {
    match error {
        ConfigError::PublicDemo => Probe::failed(
            ProbeId::AwsAccount,
            "public_demo",
            "The public demo cannot read an AWS account. Remove the OPEN_COMPLIANCE_AWS_* settings.",
        ),
        ConfigError::SignInRequired => Probe::failed(
            ProbeId::AwsAccount,
            "shared_sign_in_required",
            "Configure shared OIDC sign-in before enabling the AWS connector.",
        ),
        ConfigError::Invalid(_) | ConfigError::InvalidEntry { .. } => Probe::failed(
            ProbeId::AwsAccount,
            "invalid_configuration",
            FIX_CONFIGURATION,
        ),
    }
}

/// Whether the role can be assumed in the configured account.
pub(super) fn session(result: Result<(), SessionError>) -> Probe {
    match result {
        Ok(()) => Probe::ok(ProbeId::AwsAccount, "role_assumed"),
        Err(SessionError::NoRegion) => Probe::failed(
            ProbeId::AwsAccount,
            "region_missing",
            "Set AWS_REGION, a region in the AWS profile, or OPEN_COMPLIANCE_AWS_REGIONS.",
        ),
        Err(SessionError::AccountMismatch) => Probe::failed(
            ProbeId::AwsAccount,
            "account_mismatch",
            "The role belongs to another AWS account than OPEN_COMPLIANCE_AWS_ACCOUNT_ID. Nothing was read.",
        ),
        Err(
            SessionError::AssumeRole(CallError::Denied) | SessionError::Identity(CallError::Denied),
        ) => Probe::failed(
            ProbeId::AwsAccount,
            "assume_role_denied",
            "AWS refused to let the source credentials assume the role. Check the trusted principal, the external ID and that the source session has not expired.",
        ),
        Err(SessionError::AssumeRole(_) | SessionError::Identity(_)) => Probe::failed(
            ProbeId::AwsAccount,
            "aws_unreachable",
            "AWS STS could not be reached or did not answer. Check outbound HTTPS access from this host and run the check again.",
        ),
    }
}
