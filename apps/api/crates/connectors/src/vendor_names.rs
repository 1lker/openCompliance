//! Which starter catalog vendor a name stands for: an app an identity provider lists, or a vendor of
//! the register.

use std::{collections::HashMap, sync::LazyLock};

use serde::Deserialize;

/// The starter vendor catalog as shipped, which the vendor register reads in full.
pub static SHIPPED_CATALOG: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vendor-catalog/vendor-catalog.json"
));
/// The longest reduced name compared, as a vendor's name allows.
pub(crate) const NAME_MAX: usize = 160;

/// A name reduced to its lowercase letters and digits, by which names are compared.
pub fn name_key(name: &str) -> String {
    name.chars()
        .filter(|ch| ch.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .take(NAME_MAX)
        .collect()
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

/// A vendor of the starter catalog, as far as its name is matched. The vendor register checks the
/// whole file and refuses a malformed one.
#[derive(Deserialize)]
struct Named {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct CatalogNames {
    vendors: Vec<Named>,
}

static VENDORS: LazyLock<Vec<Named>> = LazyLock::new(|| {
    serde_json::from_str::<CatalogNames>(SHIPPED_CATALOG)
        .map(|catalog| catalog.vendors)
        .unwrap_or_default()
});

/// Every reduced name of a catalog vendor with the vendor's ID. A vendor's own name wins over an
/// ID, and an ID over a product name.
static NAMES: LazyLock<HashMap<String, String>> = LazyLock::new(|| {
    let products = PRODUCT_NAMES
        .iter()
        .map(|(name, id)| ((*name).to_owned(), (*id).to_owned()));
    let ids = VENDORS
        .iter()
        .map(|vendor| (name_key(&vendor.id), vendor.id.clone()));
    let own = VENDORS
        .iter()
        .map(|vendor| (name_key(&vendor.name), vendor.id.clone()));
    products.chain(ids).chain(own).collect()
});

/// The catalog vendor an app or a registered vendor of this name stands for. A label's note in
/// brackets and its last words about sign-in are left out: "Slack (EU) SSO" is Slack.
pub fn named_vendor(name: &str) -> Option<&'static str> {
    if let Some(id) = NAMES.get(&name_key(name)) {
        return Some(id);
    }
    let bare = name.split(['(', '[']).next().unwrap_or_default();
    let mut words: Vec<&str> = bare.split_whitespace().collect();
    while !words.is_empty() {
        if let Some(id) = NAMES.get(&name_key(&words.concat())) {
            return Some(id);
        }
        let last = name_key(words[words.len() - 1]);
        if !last.is_empty() && !LABEL_WORDS.contains(&last.as_str()) {
            return None;
        }
        words.pop();
    }
    None
}

/// The catalog's own name for the vendor `name` stands for. It carries none of the notes someone
/// wrote beside it, which can name a person.
pub(crate) fn catalog_name(name: &str) -> Option<&'static str> {
    let id = named_vendor(name)?;
    VENDORS
        .iter()
        .find(|vendor| vendor.id == id)
        .map(|vendor| vendor.name.as_str())
}
