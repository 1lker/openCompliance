//! The approval example's connectors. The example's server holds no connector credentials, so
//! every provider would read as not enabled and every test as disabled. Instead each provider the
//! server leaves unconfigured reads as connected to a synthetic account, with the health, runs and
//! results the example's seed recorded, so the example shows what each connector and its tests
//! do. Nothing here calls a provider: the example never reads a real account.

use chrono::{DateTime, Duration, Utc};
use sqlx::PgConnection;

use super::{Bootstrap, Connector, SecretReference, describe};
use crate::connector_contract::Provider;

/// How often the example's connectors say they run.
pub const INTERVAL_HOURS: i32 = 24;

/// The GitHub App installation the example's GitHub results say they were read through.
pub const GITHUB_INSTALLATION: u64 = 4_242_001;

/// Where the example's connectors say their credential comes from: no file, no secret.
const CREDENTIAL: &str = "example data, no credentials";

/// Every provider, in the order the inventory lists them.
pub const PROVIDERS: [Provider; 60] = [
    Provider::Github,
    Provider::GoogleWorkspace,
    Provider::GoogleCloud,
    Provider::Slack,
    Provider::EmailDomain,
    Provider::Websites,
    Provider::Azure,
    Provider::Aws,
    Provider::Entra,
    Provider::Okta,
    Provider::Rippling,
    Provider::Jumpcloud,
    Provider::Supabase,
    Provider::Vercel,
    Provider::Cloudflare,
    Provider::Netlify,
    Provider::Render,
    Provider::Digitalocean,
    Provider::MongodbAtlas,
    Provider::Intune,
    Provider::JamfPro,
    Provider::Kandji,
    Provider::AzureDevops,
    Provider::Bitbucket,
    Provider::Gitlab,
    Provider::CrowdstrikeFalcon,
    Provider::MicrosoftDefenderEndpoint,
    Provider::Datadog,
    Provider::Knowbe4,
    Provider::Onepassword,
    Provider::Pagerduty,
    Provider::Bamboohr,
    Provider::Deel,
    Provider::Jira,
    Provider::Linear,
    Provider::Snyk,
    Provider::PeopleJoins,
    Provider::SophosCentral,
    Provider::Snowflake,
    Provider::TenableVm,
    Provider::QualysVmdr,
    Provider::Fleet,
    Provider::Personio,
    Provider::Hibob,
    Provider::Auth0,
    Provider::Tailscale,
    Provider::Sentinelone,
    Provider::Oci,
    Provider::Anthropic,
    Provider::Openai,
    Provider::Clerk,
    Provider::Doppler,
    Provider::Hetzner,
    Provider::Terraform,
    Provider::Kubernetes,
    Provider::Sentry,
    Provider::Posthog,
    Provider::Notion,
    Provider::Confluence,
    Provider::Zendesk,
];

/// Whether the inventory reports on the provider. Slack, email domains, websites and people joins
/// report on their own screens, no connector reads the workspace's own lists, and the inventory never
/// lists them.
pub fn in_inventory(provider: Provider) -> bool {
    !matches!(
        provider,
        Provider::Slack
            | Provider::EmailDomain
            | Provider::Websites
            | Provider::PeopleJoins
            | Provider::CustomLists
    )
}

/// The synthetic account each example connector reads: its selected resources, as the inventory
/// shows them. The first one names the target of the provider's example results.
pub fn resources(provider: Provider) -> Vec<String> {
    let names: &[&str] = match provider {
        Provider::Github => &["1lker/opencompliance"],
        Provider::GoogleWorkspace => &["example.com"],
        Provider::GoogleCloud => &["opencompliance-example"],
        Provider::Slack => &["Open Compliance"],
        Provider::EmailDomain => &["example.com"],
        Provider::Websites => &["www.example.com"],
        Provider::Azure => &["Open Compliance production"],
        Provider::Aws => &["210987654321", "eu-central-1"],
        Provider::Entra => &["example.onmicrosoft.com"],
        Provider::Okta => &["example.okta.com"],
        Provider::Rippling => &["Open Compliance"],
        Provider::Jumpcloud => &["Open Compliance"],
        Provider::Supabase => &["Open Compliance", "opencompliance-example"],
        Provider::Vercel => &["open-compliance"],
        Provider::Cloudflare => &["Open Compliance", "example.com"],
        Provider::Netlify => &["open-compliance"],
        Provider::Render => &["Open Compliance"],
        Provider::Digitalocean => &["Open Compliance"],
        Provider::MongodbAtlas => &["Open Compliance"],
        Provider::Intune => &["example.onmicrosoft.com"],
        Provider::JamfPro => &["example.jamfcloud.com"],
        Provider::Kandji => &["example.api.kandji.io"],
        Provider::AzureDevops => &["open-compliance", "opencompliance"],
        Provider::Bitbucket => &["open-compliance", "opencompliance"],
        Provider::Gitlab => &["gitlab.com", "open-compliance/opencompliance"],
        Provider::CrowdstrikeFalcon => &["US-1"],
        Provider::MicrosoftDefenderEndpoint => &["example.onmicrosoft.com"],
        Provider::Datadog => &["datadoghq.eu"],
        Provider::Knowbe4 => &["Open Compliance"],
        Provider::Onepassword => &["example.1password.com"],
        Provider::Pagerduty => &["Open Compliance", "Open Compliance API"],
        Provider::Bamboohr => &["opencompliance"],
        Provider::Deel => &["Open Compliance"],
        Provider::Jira => &["example.atlassian.net", "SEC"],
        Provider::Linear => &["Open Compliance", "Security"],
        Provider::Snyk => &["open-compliance", "1lker/opencompliance"],
        Provider::PeopleJoins => &["HR roster", "Screening", "Training"],
        Provider::CustomLists => &[],
        Provider::SophosCentral => &["Open Compliance endpoints"],
        Provider::Snowflake => &["EXAMPLE-ACCOUNT"],
        Provider::TenableVm => &["Open Compliance assets"],
        Provider::QualysVmdr => &["Open Compliance hosts"],
        Provider::Fleet => &["fleet.example.com"],
        Provider::Sentinelone => &["example.sentinelone.net"],
        Provider::Tailscale => &["example.com"],
        Provider::Auth0 => &["example.eu.auth0.com"],
        Provider::Personio => &["Open Compliance"],
        Provider::Hibob => &["Open Compliance"],
        Provider::Oci => &["ocid1.tenancy.oc1..example/eu-frankfurt-1"],
        Provider::Anthropic => &["org_example"],
        Provider::Openai => &["org-example"],
        Provider::Clerk => &["ins_example"],
        Provider::Doppler => &["example"],
        Provider::Hetzner => &["hetzner-cloud"],
        Provider::Terraform => &["app.terraform.io/example"],
        Provider::Kubernetes => &["api.example.com"],
        Provider::Sentry => &["sentry.io/open-compliance"],
        Provider::Posthog => &["us.posthog.com/11111111-1111-4111-8111-111111111111/42"],
        Provider::Notion => &["Open Compliance"],
        Provider::Confluence => &["opencompliance.atlassian.net"],
        Provider::Zendesk => &["opencompliance.zendesk.com"],
    };
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// When a provider's results were recorded, and whether the latest read its whole scope.
#[derive(sqlx::FromRow)]
pub struct RecordedRuns {
    provider: String,
    last_attempt_at: Option<DateTime<Utc>>,
    last_complete_run_at: Option<DateTime<Utc>>,
    last_run_complete: Option<bool>,
}

/// The runs of `providers` as the results the seed recorded tell them, read once for all of them. A
/// provider without a result has no row.
pub async fn recorded_runs(
    connection: &mut PgConnection,
    workspace: &str,
    providers: &[Provider],
) -> Result<Vec<RecordedRuns>, sqlx::Error> {
    sqlx::query_as(
        "SELECT record.provider, max(checks.checked_at) AS last_attempt_at,
                max(checks.checked_at) FILTER (WHERE record.coverage = 'complete')
                    AS last_complete_run_at,
                (array_agg(record.coverage = 'complete'
                           ORDER BY checks.checked_at DESC, checks.id DESC))[1] AS last_run_complete
         FROM connector_check_records record
         JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.provider = ANY($2)
         GROUP BY record.provider",
    )
    .bind(workspace)
    .bind(
        providers
            .iter()
            .map(|provider| provider.as_str())
            .collect::<Vec<_>>(),
    )
    .fetch_all(connection)
    .await
}

/// The example's connector for `provider`: connected to its synthetic account, with the health
/// the seed recorded and the run times in `runs` ([`recorded_runs`]).
pub async fn connector(
    connection: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    runs: &[RecordedRuns],
) -> Result<Connector, sqlx::Error> {
    let bootstrap = Bootstrap {
        provider,
        resources: resources(provider),
        selected_by_id: false,
        secret: SecretReference::setting(CREDENTIAL),
        runtime_changes: false,
        collected: None,
        rotatable: false,
        secret_problem: None,
        has_connection: true,
    };
    let mut connector = describe(connection, workspace, &bootstrap).await?;
    if let Some(run) = runs.iter().find(|run| run.provider == provider.as_str()) {
        connector.last_attempt_at = run.last_attempt_at.or(connector.last_attempt_at);
        connector.last_complete_run_at =
            run.last_complete_run_at.or(connector.last_complete_run_at);
        if let Some(complete) = run.last_run_complete {
            connector.last_run_coverage = Some(if complete {
                super::RunCoverage::Complete
            } else {
                super::RunCoverage::Incomplete
            });
        }
    }
    connector.next_run_at = connector
        .last_attempt_at
        .map(|at| at + Duration::hours(i64::from(INTERVAL_HOURS)));
    Ok(connector)
}
