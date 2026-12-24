//! Which starter catalog vendor a connected service, a mail sender or an app name stands for.

use std::{collections::HashMap, sync::OnceLock};

use open_compliance_connectors::{connector_contract::Provider, vendor_apps::name_key};

use crate::{AppError, vendors::catalog};

/// The catalog vendor behind a connector. `None` for a connector that reads no company's service.
pub(super) fn connected_vendor(provider: Provider) -> Option<&'static str> {
    Some(match provider {
        Provider::EmailDomain | Provider::Kubernetes | Provider::PeopleJoins => return None,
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
        Provider::Auth0 => "auth0",
        Provider::Tailscale => "tailscale",
        Provider::Sentinelone => "sentinelone",
        Provider::Oci => "oracle-cloud-infrastructure",
        Provider::Anthropic => "anthropic",
        Provider::Openai => "openai",
        Provider::Clerk => "clerk",
        Provider::Doppler => "doppler",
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

/// Names under which identity providers list a catalog vendor's product, beside the vendor's own
/// name and catalog ID, reduced as `name_key` reduces them.
const PRODUCT_NAMES: &[(&str, &str)] = &[
    ("adobesign", "adobe-acrobat-sign"),
    ("marketo", "adobe-marketo-engage"),
    ("aws", "amazon-web-services"),
    ("awsaccountfederation", "amazon-web-services"),
    ("awsiamidentitycenter", "amazon-web-services"),
    ("awssinglesignon", "amazon-web-services"),
    ("awsclientvpn", "amazon-web-services"),
    ("azure", "microsoft-azure"),
    ("azureportal", "microsoft-azure"),
    ("atlassiancloud", "atlassian"),
    ("confluence", "atlassian"),
    ("confluencecloud", "atlassian"),
    ("jira", "atlassian"),
    ("jiracloud", "atlassian"),
    ("jamfpro", "jamf"),
    ("chatgpt", "openai"),
    ("chatgptenterprise", "openai"),
    ("claude", "anthropic"),
    ("claudeai", "anthropic"),
    ("crowdstrikefalcon", "crowdstrike"),
    ("docker", "docker-hub"),
    ("dropboxbusiness", "dropbox"),
    ("elasticcloud", "elastic"),
    ("freshdesk", "freshworks"),
    ("freshservice", "freshworks"),
    ("githubenterprise", "github"),
    ("githubenterprisecloud", "github"),
    ("githubenterprisemanageduser", "github"),
    ("gitlabcom", "gitlab"),
    ("google", "google-workspace"),
    ("gsuite", "google-workspace"),
    ("googlecloudplatform", "google-cloud"),
    ("grafana", "grafana-labs"),
    ("grafanacloud", "grafana-labs"),
    ("lucidchart", "lucid"),
    ("lucidspark", "lucid"),
    ("microsoftoffice365", "microsoft-365"),
    ("office365", "microsoft-365"),
    ("mongodbcloud", "mongodb-atlas"),
    ("netsuite", "oracle-netsuite"),
    ("salesforcecom", "salesforce"),
    ("sentryio", "sentry"),
    ("statuspage", "atlassian-statuspage"),
    ("terraformcloud", "hcp-terraform"),
    ("twiliosendgrid", "sendgrid"),
    ("zoomus", "zoom"),
    ("zoomworkplace", "zoom"),
];

/// Words an app's label adds to the product's name for its sign-in or its environment.
const LABEL_WORDS: [&str; 10] = [
    "saml",
    "sso",
    "oidc",
    "scim",
    "swa",
    "app",
    "login",
    "prod",
    "production",
    "cloud",
];

fn names() -> Result<&'static HashMap<String, &'static str>, AppError> {
    static NAMES: OnceLock<HashMap<String, &'static str>> = OnceLock::new();
    let shipped = catalog::shipped()?;
    Ok(NAMES.get_or_init(|| {
        let mut names: HashMap<String, &'static str> = PRODUCT_NAMES
            .iter()
            .map(|(name, id)| ((*name).to_owned(), *id))
            .collect();
        for vendor in &shipped.vendors {
            names.insert(name_key(&vendor.id), &vendor.id);
        }
        for vendor in &shipped.vendors {
            names.insert(name_key(&vendor.name), &vendor.id);
        }
        names
    }))
}

/// The catalog vendor an app or a registered vendor of this name stands for. A label's note in
/// brackets and its last words about sign-in are left out: "Slack (EU) SSO" is Slack.
pub(super) fn named_vendor(name: &str) -> Result<Option<&'static str>, AppError> {
    let names = names()?;
    if let Some(id) = names.get(&name_key(name)) {
        return Ok(Some(id));
    }
    let bare = name.split(['(', '[']).next().unwrap_or_default();
    let mut words: Vec<&str> = bare.split_whitespace().collect();
    while !words.is_empty() {
        if let Some(id) = names.get(&name_key(&words.concat())) {
            return Ok(Some(id));
        }
        let last = name_key(words[words.len() - 1]);
        if !last.is_empty() && !LABEL_WORDS.contains(&last.as_str()) {
            return Ok(None);
        }
        words.pop();
    }
    Ok(None)
}
