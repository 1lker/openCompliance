//! The connector platform: the contract every connector rule implements, checks, collection
//! catch-up, the connector inventory, and the people and device rosters connectors record for the
//! tests of other connectors. It uses `core` and the two client crates only.

pub mod account_identity;
pub mod address_ranges;
pub mod admin_roster;
pub mod asset_inventory;
pub mod checks;
pub mod collection_catch_up;
pub mod connector_contract;
pub mod connector_inventory;
pub mod device_roster;
pub mod email;
pub mod hr_roster;
pub mod http;
pub mod http_support;
pub mod lifecycle_catalog;
pub mod microsoft_graph;
pub mod oauth_return_page;
pub mod past_targets;
pub mod people_list;
pub mod people_source;
pub mod public_tls;
pub mod repeated_completion;
pub mod repository_scope;
pub mod roster_age;
pub mod saved_settings;
pub mod secret_file;
pub mod startup;
pub mod test_settings;
pub mod test_title_search;
pub mod ticketing_approval;
pub mod token_account;
pub mod training_roster;
pub mod vendor_apps;
pub mod vendor_names;
pub mod vulnerability_feed;
pub mod vulnerability_feed_setting;
pub mod vulnerability_primitives;

use open_compliance_core::{
    AppError, AppState, ErrorCode, access, config, errors, people, valid_id,
};
use open_compliance_github_client::{github_approval, github_transport};

/// The subset of directory data that may be frozen for a review. Never retain raw responses.
#[derive(Default, serde::Serialize)]
pub struct ReviewIdentity {
    /// The provider's own ID of the account. An access review matches workspace identities by it and
    /// does not export it; the list of accounts keeps it as the key of the account.
    pub subject: Option<String>,
    /// What the review calls the account.
    pub account: String,
    /// The provider's own user name when `account` says more than that. Used only to match
    /// workspace members and people; an access review does not export it.
    pub user_name: Option<String>,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub roles: Vec<String>,
    pub mfa: Option<bool>,
    pub last_activity: Option<chrono::DateTime<chrono::Utc>>,
    /// Whether the system says that the account cannot sign in. False also when it says nothing:
    /// an account is taken to work until the system states otherwise.
    pub blocked: bool,
    /// Whether this is a group or domain whose members the system does not name. Anybody the list
    /// lacks may still hold access through it, so nobody's access counts as ended.
    pub members_unnamed: bool,
}
