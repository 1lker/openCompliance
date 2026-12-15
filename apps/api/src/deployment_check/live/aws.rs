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
        ConfigError::Invalid(setting) => {
            let (code, hint) = match setting {
                "OPEN_COMPLIANCE_AWS_WORKSPACE" => (
                    "workspace_invalid",
                    "Set OPEN_COMPLIANCE_AWS_WORKSPACE to the private workspace that owns the AWS connector.",
                ),
                "OPEN_COMPLIANCE_AWS_ACCOUNT_ID" => (
                    "account_id_invalid",
                    "Set OPEN_COMPLIANCE_AWS_ACCOUNT_ID to the 12-digit ID of the AWS account to read.",
                ),
                "OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID"
                | "OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE" => (
                    "access_key_invalid",
                    "Set OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID to a long-term access key ID (AKIA...) together with OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE, a readable file holding its secret access key, or remove both. Connect on the AWS page saves both.",
                ),
                "OPEN_COMPLIANCE_AWS_ROLE_ARN" | "OPEN_COMPLIANCE_AWS_EXTERNAL_ID" => (
                    "role_invalid",
                    "Set OPEN_COMPLIANCE_AWS_ROLE_ARN to a role in OPEN_COMPLIANCE_AWS_ACCOUNT_ID together with OPEN_COMPLIANCE_AWS_EXTERNAL_ID, the external ID its trust policy requires (2 to 1224 characters of letters, digits and + = , . @ : / _ -), or remove both.",
                ),
                "OPEN_COMPLIANCE_AWS_REGIONS" => (
                    "regions_invalid",
                    "OPEN_COMPLIANCE_AWS_REGIONS must list AWS region names separated by commas, such as eu-west-1, or be removed.",
                ),
                "OPEN_COMPLIANCE_AWS_PASSWORD_MINIMUM_LENGTH"
                | "OPEN_COMPLIANCE_AWS_PASSWORD_REUSE_PREVENTION"
                | "OPEN_COMPLIANCE_AWS_PASSWORD_MAX_AGE_DAYS" => (
                    "password_standard_invalid",
                    "Each OPEN_COMPLIANCE_AWS_PASSWORD_* setting must be a whole number above zero, or be removed to use its default.",
                ),
                _ => ("invalid_configuration", FIX_CONFIGURATION),
            };
            Probe::failed(ProbeId::AwsAccount, code, hint)
        }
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
