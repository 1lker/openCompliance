use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::ADMINISTER;

/// Connections whose latest recorded health is degraded or revoked, waiting since that health was
/// recorded. Every operator is asked. A connection that was never set up is not work.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::ConnectorAttention,
    action: WorkAction::OpenConnection,
    asks: ADMINISTER,
    grouped: false,
    items,
    everyone_items: Some(items),
    no_owner_items: None,
};

/// The name each provider's connection page carries.
const PROVIDER_NAMES: &[(&str, &str)] = &[
    ("github", "GitHub"),
    ("google_workspace", "Google Workspace"),
    ("google_cloud", "Google Cloud"),
    ("slack", "Slack"),
    ("email_domain", "Email domains"),
    ("websites", "Websites"),
    ("azure", "Azure"),
    ("aws", "AWS"),
    ("entra", "Microsoft Entra ID"),
    ("okta", "Okta"),
    ("rippling", "Rippling"),
    ("jumpcloud", "JumpCloud"),
    ("supabase", "Supabase"),
    ("vercel", "Vercel"),
    ("cloudflare", "Cloudflare"),
    ("netlify", "Netlify"),
    ("render", "Render"),
    ("digitalocean", "DigitalOcean"),
    ("mongodb_atlas", "MongoDB Atlas"),
    ("intune", "Microsoft Intune"),
    ("jamf_pro", "Jamf Pro"),
    ("kandji", "Kandji (Iru)"),
    ("fleet", "Fleet"),
    ("personio", "Personio"),
    ("hibob", "HiBob"),
    ("auth0", "Auth0"),
    ("tailscale", "Tailscale"),
    ("sentinelone", "SentinelOne"),
    ("oci", "OCI"),
    ("anthropic", "Anthropic"),
    ("openai", "OpenAI"),
    ("clerk", "Clerk"),
    ("doppler", "Doppler"),
    ("hetzner", "Hetzner"),
    ("terraform", "Terraform"),
    ("kubernetes", "Kubernetes"),
    ("sentry", "Sentry"),
    ("posthog", "PostHog"),
    ("notion", "Notion"),
    ("confluence", "Confluence"),
    ("zendesk", "Zendesk"),
    ("azure_devops", "Azure DevOps"),
    ("bitbucket", "Bitbucket Cloud"),
    ("gitlab", "GitLab"),
    ("crowdstrike_falcon", "CrowdStrike Falcon"),
    (
        "microsoft_defender_endpoint",
        "Microsoft Defender for Endpoint",
    ),
    ("datadog", "Datadog"),
    ("knowbe4", "KnowBe4"),
    ("onepassword", "1Password"),
    ("pagerduty", "PagerDuty"),
    ("bamboohr", "BambooHR"),
    ("deel", "Deel"),
    ("jira", "Jira Cloud"),
    ("linear", "Linear"),
    ("snyk", "Snyk"),
    ("sophos_central", "Sophos Central"),
    ("snowflake", "Snowflake"),
    ("people_joins", "People joins"),
    ("tenable_vm", "Tenable Vulnerability Management"),
    ("qualys_vmdr", "Qualys VMDR"),
];

fn items() -> String {
    let names = PROVIDER_NAMES
        .iter()
        .map(|(provider, name)| format!("WHEN '{provider}' THEN '{name}'"))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "SELECT latest.provider AS id,NULL::text AS parent_id,NULL::int AS revision,NULL::text AS check_id,
                NULL::text AS evidence_revision_digest,
                CASE latest.provider {names} ELSE latest.provider END AS title,
                NULL::text AS detail,NULL::date AS due_on,
                latest.recorded_at AS waiting_since,
                NULL::text AS owner_member_id,NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         FROM (
             SELECT DISTINCT ON (provider) provider,state,recorded_at
             FROM connector_health_events
             WHERE workspace_id=$1
             ORDER BY provider,id DESC
         ) latest
         WHERE latest.state IN ('degraded','revoked')
           -- One a member disconnected waits for nobody.
           AND connector_disconnected_at($1,latest.provider) IS NULL"
    )
}
