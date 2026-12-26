//! Which starter catalog vendor a connected service or a mail sender stands for.

use open_compliance_connectors::connector_contract::Provider;

/// The catalog vendor behind a connector. `None` for a connector that reads no company's service.
pub(super) fn connected_vendor(provider: Provider) -> Option<&'static str> {
    Some(match provider {
        Provider::EmailDomain
        | Provider::Websites
        | Provider::Kubernetes
        | Provider::PeopleJoins
        | Provider::CustomLists => return None,
        Provider::Github => "github",
        Provider::GoogleWorkspace => "google-workspace",
        Provider::GoogleCloud => "google-cloud",
        Provider::Slack => "slack",
        Provider::Azure => "microsoft-azure",
        Provider::Aws => "amazon-web-services",
        Provider::Entra => "microsoft-entra-id",
        Provider::Okta => "okta",
        Provider::Rippling => "rippling",
        Provider::Jumpcloud => "jumpcloud",
        Provider::Supabase => "supabase",
        Provider::Vercel => "vercel",
        Provider::Cloudflare => "cloudflare",
        Provider::Netlify => "netlify",
        Provider::Render => "render",
        Provider::Digitalocean => "digitalocean",
        Provider::MongodbAtlas => "mongodb-atlas",
        Provider::Intune => "microsoft-intune",
        Provider::JamfPro => "jamf",
        Provider::Kandji => "kandji",
        Provider::AzureDevops => "azure-devops",
        Provider::Bitbucket => "bitbucket",
        Provider::Gitlab => "gitlab",
        Provider::CrowdstrikeFalcon => "crowdstrike",
        Provider::MicrosoftDefenderEndpoint => "microsoft-defender-for-endpoint",
        Provider::Datadog => "datadog",
        Provider::Knowbe4 => "knowbe4",
        Provider::Onepassword => "1password",
        Provider::Pagerduty => "pagerduty",
        Provider::Bamboohr => "bamboohr",
        Provider::Deel => "deel",
        Provider::Jira | Provider::Confluence => "atlassian",
        Provider::Linear => "linear",
        Provider::Snyk => "snyk",
        Provider::SophosCentral => "sophos",
        Provider::Snowflake => "snowflake",
        Provider::TenableVm => "tenable",
        Provider::QualysVmdr => "qualys",
        Provider::Fleet => "fleet",
        Provider::Personio => "personio",
        Provider::Hibob => "hibob",
        Provider::Auth0 => "auth0",
        Provider::Tailscale => "tailscale",
        Provider::Sentinelone => "sentinelone",
        Provider::Oci => "oracle-cloud-infrastructure",
        Provider::Anthropic => "anthropic",
        Provider::Openai => "openai",
        Provider::Clerk => "clerk",
        Provider::Doppler => "doppler",
        Provider::Hetzner => "hetzner",
        Provider::Terraform => "hcp-terraform",
        Provider::Sentry => "sentry",
        Provider::Posthog => "posthog",
        Provider::Notion => "notion",
        Provider::Zendesk => "zendesk",
    })
}

/// Domains that companies name in their SPF record to let a service send mail for them, with the
/// catalog vendor that runs each. A subdomain of one belongs to the same vendor.
const MAIL_SENDERS: &[(&str, &str)] = &[
    ("_spf.google.com", "google-workspace"),
    ("spf.protection.outlook.com", "microsoft-365"),
    ("amazonses.com", "amazon-ses"),
    ("sendgrid.net", "sendgrid"),
    ("mailgun.org", "mailgun"),
    ("mcsv.net", "mailchimp"),
    ("mandrillapp.com", "mailchimp"),
    ("mtasv.net", "postmark"),
    ("hubspotemail.net", "hubspot"),
    ("mail.zendesk.com", "zendesk"),
    ("_spf.salesforce.com", "salesforce"),
    ("_spf.atlassian.net", "atlassian"),
    ("helpscoutemail.com", "help-scout"),
    ("email.freshdesk.com", "freshworks"),
];

/// The catalog vendor that sends mail through `domain`.
pub(super) fn mail_vendor(domain: &str) -> Option<&'static str> {
    MAIL_SENDERS
        .iter()
        .find(|(sender, _)| {
            domain == *sender
                || domain
                    .strip_suffix(sender)
                    .is_some_and(|rest| rest.ends_with('.'))
        })
        .map(|(_, vendor)| *vendor)
}
