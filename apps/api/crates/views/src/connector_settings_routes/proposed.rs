//! Checks an edit of a connected connector's settings before it is saved, with the code that reads
//! them when the server starts. A connector that works is then never replaced by settings the
//! server would refuse a moment later.

use open_compliance_connectors::saved_settings::Proposed;

use crate::{access::AccessPolicy, aws_connector, connector_contract::Provider};

/// Why the server would refuse `proposed`, naming the setting and what is wrong and never its
/// value; `None` when it takes them. A connected connector already has the shared sign-in its
/// settings need.
pub(super) fn refusal(
    provider: Provider,
    policy: &AccessPolicy,
    proposed: &Proposed,
) -> Option<String> {
    let read = |key: &str| proposed.read(key);
    macro_rules! refused {
        ($name:ident) => {
            crate::$name::Config::from_settings(policy, true, read)
                .err()
                .map(|refused| refused.to_string())
        };
        ($name:ident, $prefix:literal) => {
            crate::$name::Config::from_settings(policy, true, |key| {
                read(&format!("{}{key}", $prefix))
            })
            .err()
            .map(|refused| refused.to_string())
        };
    }
    match provider {
        Provider::Anthropic => refused!(anthropic),
        Provider::Auth0 => refused!(auth0),
        Provider::Aws => aws_connector::Config::from_settings(read, policy.public_demo)
            .err()
            .map(|refused| refused.to_string()),
        Provider::Azure => refused!(azure, "OPEN_COMPLIANCE_AZURE_"),
        Provider::Bamboohr => refused!(bamboohr),
        Provider::Clerk => refused!(clerk),
        Provider::Cloudflare => refused!(cloudflare),
        Provider::Confluence => refused!(confluence),
        Provider::CrowdstrikeFalcon => refused!(crowdstrike_falcon),
        Provider::Datadog => refused!(datadog),
        Provider::Deel => refused!(deel),
        Provider::Doppler => refused!(doppler),
        Provider::Entra => refused!(entra, "OPEN_COMPLIANCE_ENTRA_"),
        Provider::Fleet => refused!(fleet),
        Provider::GoogleCloud => refused!(google_cloud, "OPEN_COMPLIANCE_GCP_"),
        Provider::Hibob => refused!(hibob),
        Provider::Intune => refused!(intune),
        Provider::JamfPro => refused!(jamf_pro),
        Provider::Jira => refused!(jira),
        Provider::Kandji => refused!(kandji),
        Provider::Knowbe4 => refused!(knowbe4),
        Provider::Kubernetes => refused!(kubernetes),
        Provider::Linear => refused!(linear),
        Provider::MicrosoftDefenderEndpoint => refused!(microsoft_defender_endpoint),
        Provider::Netlify => refused!(netlify),
        Provider::Notion => refused!(notion),
        Provider::Oci => refused!(oci),
        Provider::Okta => refused!(okta_connector),
        Provider::Onepassword => refused!(onepassword),
        Provider::Openai => refused!(openai),
        Provider::Pagerduty => refused!(pagerduty_connector),
        Provider::Personio => refused!(personio),
        Provider::Posthog => refused!(posthog),
        Provider::QualysVmdr => refused!(qualys_vmdr),
        Provider::Rippling => refused!(rippling),
        Provider::Sentinelone => refused!(sentinelone),
        Provider::Sentry => refused!(sentry),
        Provider::Snowflake => refused!(snowflake),
        Provider::Snyk => refused!(snyk),
        Provider::SophosCentral => refused!(sophos_central),
        Provider::Supabase => refused!(supabase),
        Provider::Tailscale => refused!(tailscale),
        Provider::TenableVm => refused!(tenable_vm),
        Provider::Terraform => refused!(terraform),
        Provider::Vercel => refused!(vercel),
        Provider::Zendesk => refused!(zendesk),
        _ => None,
    }
}
