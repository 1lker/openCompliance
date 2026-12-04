//! Contract tests of the Azure tests on recorded Azure Resource Manager responses. No test
//! calls Azure.

use std::{collections::HashMap, sync::Mutex};

use chrono::Utc;
use serde_json::{Value, json};

use super::{
    Config, Credentials, Parameters,
    auth::{self, AuthError},
    collect::{self, PERMISSIONS_API},
    routes::{SubscriptionAccess, action_matches, missing_permissions, verify_with},
    rules::{self, RULES},
    run,
    source::{Fetch, RESOURCE_MANAGER, SourceError},
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CheckResult, CoverageReason, CoverageState, Outcome, RuleIdentity},
};

const SUBSCRIPTION: &str = "6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11";
const TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
const OTHER_TENANT: &str = "9d4a1e27-3c6b-48f0-a5d9-e2b17c3f6a80";
const SQL_SERVER_ID: &str = "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-data/providers/Microsoft.Sql/servers/northwind-orders";

struct Recorded {
    responses: HashMap<String, Result<Value, SourceError>>,
    requested: Mutex<Vec<String>>,
}

impl Recorded {
    fn set(&mut self, url: String, response: Result<Value, SourceError>) {
        self.responses.insert(url, response);
    }

    fn list(&mut self, path: &str, api: &str, items: Value) {
        self.set(provider(path, api), Ok(json!({ "value": items })));
    }

    fn fail(&mut self, path: &str, api: &str, error: SourceError) {
        self.set(provider(path, api), Err(error));
    }
}

impl Fetch for Recorded {
    async fn get(&self, url: String) -> Result<Value, SourceError> {
        self.requested
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(url.clone());
        self.responses
            .get(&url)
            .cloned()
            .unwrap_or(Err(SourceError::NotFound))
    }
}

fn provider(path: &str, api: &str) -> String {
    format!("{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}/providers/{path}?api-version={api}")
}

fn subscription_url() -> String {
    format!(
        "{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}?api-version={}",
        collect::SUBSCRIPTIONS_API
    )
}

fn firewall_url() -> String {
    format!(
        "{RESOURCE_MANAGER}{SQL_SERVER_ID}/firewallRules?api-version={}",
        collect::SQL_API
    )
}

const PRICINGS: &str = "Microsoft.Security/pricings";
const CONTACTS: &str = "Microsoft.Security/securityContacts";
const STORAGE: &str = "Microsoft.Storage/storageAccounts";
const NSGS: &str = "Microsoft.Network/networkSecurityGroups";
const SQL: &str = "Microsoft.Sql/servers";
const VAULTS: &str = "Microsoft.KeyVault/vaults";
const DIAGNOSTICS: &str = "Microsoft.Insights/diagnosticSettings";

fn plans(tier: &str) -> Value {
    Value::Array(
        super::DEFAULT_DEFENDER_PLANS
            .iter()
            .map(|plan| json!({ "name": plan, "properties": { "pricingTier": tier } }))
            .collect(),
    )
}

fn contact() -> Value {
    json!({
        "name": "default",
        "properties": {
            "isEnabled": true,
            "emails": "security@northwind.example",
            "notificationsSources": [{ "sourceType": "Alert", "minimalSeverity": "High" }],
            "notificationsByRole": { "state": "On", "roles": ["Owner"] }
        }
    })
}

fn account(name: &str, https: bool, tls: &str, public_blob: bool) -> Value {
    json!({
        "id": format!("/subscriptions/{SUBSCRIPTION}/resourceGroups/northwind-data/providers/Microsoft.Storage/storageAccounts/{name}"),
        "name": name,
        "properties": {
            "supportsHttpsTrafficOnly": https,
            "minimumTlsVersion": tls,
            "allowBlobPublicAccess": public_blob
        }
    })
}

fn nsg_rule(name: &str, source: &str, ports: &str) -> Value {
    json!({
        "name": name,
        "properties": {
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefix": source,
            "destinationPortRange": ports,
            "priority": 300
        }
    })
}

fn nsg(rules: Value) -> Value {
    json!({
        "name": "northwind-web-nsg",
        "properties": {
            "securityRules": rules,
            "defaultSecurityRules": [{
                "name": "AllowVnetInBound",
                "properties": {
                    "direction": "Inbound", "access": "Allow", "protocol": "*",
                    "sourceAddressPrefix": "VirtualNetwork", "destinationPortRange": "*",
                    "priority": 65000
                }
            }]
        }
    })
}

fn firewall_rule(name: &str, start: &str, end: &str) -> Value {
    json!({ "name": name, "properties": { "startIpAddress": start, "endIpAddress": end } })
}

/// A subscription where every test passes.
fn compliant() -> Recorded {
    let mut recorded = Recorded {
        responses: HashMap::new(),
        requested: Mutex::new(Vec::new()),
    };
    recorded.set(
        subscription_url(),
        Ok(json!({
            "subscriptionId": SUBSCRIPTION,
            "displayName": "Northwind Production",
            "tenantId": TENANT,
            "state": "Enabled"
        })),
    );
    recorded.list(PRICINGS, collect::PRICINGS_API, plans("Standard"));
    recorded.list(CONTACTS, collect::SECURITY_CONTACTS_API, json!([contact()]));
    recorded.list(
        STORAGE,
        collect::STORAGE_API,
        json!([account("northwindlogs", true, "TLS1_2", false)]),
    );
    recorded.list(
        NSGS,
        collect::NETWORK_API,
        json!([nsg(json!([nsg_rule("allow-https", "Internet", "443")]))]),
    );
    recorded.list(
        SQL,
        collect::SQL_API,
        json!([{ "id": SQL_SERVER_ID, "name": "northwind-orders", "properties": { "publicNetworkAccess": "Enabled" } }]),
    );
    recorded.set(
        firewall_url(),
        Ok(json!({ "value": [firewall_rule("office", "203.0.113.10", "203.0.113.10")] })),
    );
    recorded.list(
        VAULTS,
        collect::KEY_VAULT_API,
        json!([{ "name": "northwind-keys", "properties": { "enableSoftDelete": true, "enablePurgeProtection": true } }]),
    );
    recorded.list(
        DIAGNOSTICS,
        collect::DIAGNOSTIC_SETTINGS_API,
        json!([{
            "name": "activity-to-workspace",
            "properties": {
                "workspaceId": "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-ops/providers/Microsoft.OperationalInsights/workspaces/northwind-logs",
                "logs": [
                    { "category": "Administrative", "enabled": true },
                    { "category": "Security", "enabled": true },
                    { "category": "Policy", "enabled": false }
                ]
            }
        }]),
    );
    recorded
}

/// Parameters an operator set in place of the defaults.
fn parameters() -> Parameters {
    Parameters {
        internet_sources: vec!["*".into(), "0.0.0.0/0".into(), "Internet".into()],
        rdp_ports: vec![3389],
        ssh_ports: vec![22],
        activity_log_categories: vec!["Administrative".into(), "Security".into()],
        ..Parameters::default()
    }
}

fn config(parameters: Parameters) -> Config {
    Config {
        workspace: "northwind".into(),
        tenant_id: TENANT.into(),
        subscriptions: vec![SUBSCRIPTION.into()],
        credentials: Credentials::AzureCli,
        parameters,
    }
}

async fn results(recorded: &Recorded, parameters: Parameters) -> Vec<CheckResult> {
    run::collect(recorded, &config(parameters)).await
}

fn of(results: &[CheckResult], rule: RuleIdentity) -> &CheckResult {
    results
        .iter()
        .find(|result| result.collection().rule.id == rule.id)
        .unwrap()
}

fn outcome(results: &[CheckResult], rule: RuleIdentity) -> Outcome {
    of(results, rule).outcome()
}

#[tokio::test]
async fn a_compliant_subscription_passes_every_test_with_one_check_each() {
    let results = results(&compliant(), parameters()).await;
    assert_eq!(results.len(), RULES.len());
    for result in &results {
        assert_eq!(
            result.outcome(),
            Outcome::Passed,
            "{}",
            result.collection().rule.id
        );
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Complete
        );
        assert_eq!(result.collection().target.id, SUBSCRIPTION);
        assert_eq!(result.collection().target.name, "Northwind Production");
    }
}

#[tokio::test]
async fn every_request_is_a_read_of_resource_manager_in_the_subscription() {
    let recorded = compliant();
    results(&recorded, parameters()).await;
    let requested = recorded.requested.lock().unwrap().clone();
    assert!(!requested.is_empty());
    assert!(requested.iter().all(|url| {
        url.starts_with(&format!("{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}"))
    }));
}

#[tokio::test]
async fn a_free_defender_plan_fails_and_a_plan_not_offered_is_insufficient() {
    let mut recorded = compliant();
    let mut items = plans("Standard");
    items[4]["properties"]["pricingTier"] = json!("Free");
    recorded.list(PRICINGS, collect::PRICINGS_API, items);
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::DEFENDER_PLANS
        ),
        Outcome::Failed
    );

    let mut items = plans("Standard");
    items.as_array_mut().unwrap().pop();
    recorded.list(PRICINGS, collect::PRICINGS_API, items);
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::DEFENDER_PLANS
        ),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn a_deprecated_plan_is_checked_through_its_replacements() {
    let mut recorded = compliant();
    let mut items = plans("Standard");
    items[0]["properties"] =
        json!({ "pricingTier": "Free", "deprecated": true, "replacedBy": ["Containers"] });
    recorded.list(PRICINGS, collect::PRICINGS_API, items.clone());
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::DEFENDER_PLANS
        ),
        Outcome::Passed
    );
    items[8]["properties"]["pricingTier"] = json!("Free");
    recorded.list(PRICINGS, collect::PRICINGS_API, items);
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::DEFENDER_PLANS
        ),
        Outcome::Failed
    );
}

#[tokio::test]
async fn a_disabled_contact_fails_both_contact_tests_and_a_low_severity_fails_notifications() {
    let mut recorded = compliant();
    let mut disabled = contact();
    disabled["properties"]["isEnabled"] = json!(false);
    recorded.list(CONTACTS, collect::SECURITY_CONTACTS_API, json!([disabled]));
    let found = results(&recorded, parameters()).await;
    assert_eq!(outcome(&found, rules::SECURITY_CONTACT), Outcome::Failed);
    assert_eq!(outcome(&found, rules::ALERT_NOTIFICATIONS), Outcome::Failed);

    let mut low = contact();
    low["properties"]["notificationsSources"][0]["minimalSeverity"] = json!("Low");
    recorded.list(CONTACTS, collect::SECURITY_CONTACTS_API, json!([low]));
    let found = results(&recorded, parameters()).await;
    assert_eq!(outcome(&found, rules::SECURITY_CONTACT), Outcome::Passed);
    assert_eq!(outcome(&found, rules::ALERT_NOTIFICATIONS), Outcome::Failed);
    // The accepted severities are a parameter.
    let accepting = Parameters {
        alert_severities: vec!["High".into(), "Medium".into(), "Low".into()],
        ..parameters()
    };
    assert_eq!(
        outcome(
            &results(&recorded, accepting).await,
            rules::ALERT_NOTIFICATIONS
        ),
        Outcome::Passed
    );
    // A contact's email address is never recorded.
    let detail: Vec<&str> = of(&found, rules::SECURITY_CONTACT)
        .observations()
        .iter()
        .map(|fact| fact.detail.as_str())
        .collect();
    assert!(
        detail
            .iter()
            .all(|text| !text.contains("northwind.example"))
    );
}

#[tokio::test]
async fn unreadable_security_contacts_are_insufficient() {
    let mut recorded = compliant();
    recorded.fail(
        CONTACTS,
        collect::SECURITY_CONTACTS_API,
        SourceError::PermissionDenied,
    );
    let found = results(&recorded, parameters()).await;
    for rule in [rules::SECURITY_CONTACT, rules::ALERT_NOTIFICATIONS] {
        let result = of(&found, rule);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::MissingPermission]
        );
    }
}

#[tokio::test]
async fn storage_accounts_fail_each_property_on_its_own() {
    let mut recorded = compliant();
    recorded.list(
        STORAGE,
        collect::STORAGE_API,
        json!([
            account("northwindlogs", true, "TLS1_2", false),
            account("northwindexports", false, "TLS1_0", true)
        ]),
    );
    let found = results(&recorded, parameters()).await;
    assert_eq!(
        outcome(&found, rules::STORAGE_SECURE_TRANSFER),
        Outcome::Failed
    );
    assert_eq!(outcome(&found, rules::STORAGE_MIN_TLS), Outcome::Failed);
    assert_eq!(
        outcome(&found, rules::STORAGE_NO_PUBLIC_BLOB),
        Outcome::Failed
    );

    // An unset minimum TLS version means the oldest and fails; the version is a parameter.
    let mut unset = account("northwindlogs", true, "TLS1_2", false);
    unset["properties"]["minimumTlsVersion"] = Value::Null;
    recorded.list(STORAGE, collect::STORAGE_API, json!([unset]));
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::STORAGE_MIN_TLS
        ),
        Outcome::Failed
    );
    recorded.list(
        STORAGE,
        collect::STORAGE_API,
        json!([account("northwindlogs", true, "TLS1_1", false)]),
    );
    let older = Parameters {
        minimum_tls_version: "TLS1_1".into(),
        ..parameters()
    };
    assert_eq!(
        outcome(&results(&recorded, older).await, rules::STORAGE_MIN_TLS),
        Outcome::Passed
    );
}

#[tokio::test]
async fn a_subscription_without_storage_accounts_is_not_applicable() {
    let mut recorded = compliant();
    recorded.list(STORAGE, collect::STORAGE_API, json!([]));
    let found = results(&recorded, parameters()).await;
    assert_eq!(
        outcome(&found, rules::STORAGE_SECURE_TRANSFER),
        Outcome::NotApplicable
    );
}

#[tokio::test]
async fn a_storage_listing_refused_is_insufficient_and_never_passes() {
    let mut recorded = compliant();
    recorded.fail(STORAGE, collect::STORAGE_API, SourceError::PermissionDenied);
    let found = results(&recorded, parameters()).await;
    for rule in [
        rules::STORAGE_SECURE_TRANSFER,
        rules::STORAGE_MIN_TLS,
        rules::STORAGE_NO_PUBLIC_BLOB,
    ] {
        let result = of(&found, rule);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::MissingPermission]
        );
    }
}

#[tokio::test]
async fn a_second_page_is_read_and_a_repeated_next_link_is_a_gap() {
    let mut recorded = compliant();
    let second = format!("{}&$skiptoken=2", provider(STORAGE, collect::STORAGE_API));
    recorded.set(
        provider(STORAGE, collect::STORAGE_API),
        Ok(json!({ "value": [account("northwindlogs", true, "TLS1_2", false)], "nextLink": second })),
    );
    recorded.set(
        second.clone(),
        Ok(json!({ "value": [account("northwindexports", false, "TLS1_2", false)] })),
    );
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::STORAGE_SECURE_TRANSFER
        ),
        Outcome::Failed
    );

    recorded.set(
        second.clone(),
        Ok(json!({ "value": [account("northwindexports", true, "TLS1_2", false)], "nextLink": second })),
    );
    let found = results(&recorded, parameters()).await;
    let result = of(&found, rules::STORAGE_SECURE_TRANSFER);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(result.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        result.collection().coverage.reasons(),
        [CoverageReason::PaginationGap]
    );
}

#[tokio::test]
async fn a_failure_seen_before_a_later_page_fails_stays_a_failure() {
    let mut recorded = compliant();
    let second = format!("{}&$skiptoken=2", provider(STORAGE, collect::STORAGE_API));
    recorded.set(
        provider(STORAGE, collect::STORAGE_API),
        Ok(json!({ "value": [account("northwindexports", false, "TLS1_2", false)], "nextLink": second })),
    );
    recorded.set(second, Err(SourceError::RateLimited));
    let found = results(&recorded, parameters()).await;
    let result = of(&found, rules::STORAGE_SECURE_TRANSFER);
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(
        result.collection().coverage.reasons(),
        [CoverageReason::RateLimit]
    );
}

#[tokio::test]
async fn rdp_and_ssh_open_to_the_internet_fail() {
    let mut recorded = compliant();
    let mut ssh = nsg_rule("allow-ssh", "0.0.0.0/0", "");
    ssh["properties"]["destinationPortRange"] = Value::Null;
    ssh["properties"]["destinationPortRanges"] = json!(["80", "20-25"]);
    recorded.list(
        NSGS,
        collect::NETWORK_API,
        json!([nsg(json!([
            nsg_rule("allow-rdp", "Internet", "3380-3390"),
            ssh
        ]))]),
    );
    let found = results(&recorded, parameters()).await;
    assert_eq!(outcome(&found, rules::NSG_NO_RDP), Outcome::Failed);
    assert_eq!(outcome(&found, rules::NSG_NO_SSH), Outcome::Failed);
}

#[tokio::test]
async fn private_sources_and_deny_rules_do_not_fail_and_the_sources_are_a_parameter() {
    let mut recorded = compliant();
    let mut deny = nsg_rule("deny-rdp", "Internet", "3389");
    deny["properties"]["access"] = json!("Deny");
    recorded.list(
        NSGS,
        collect::NETWORK_API,
        json!([nsg(json!([
            nsg_rule("office-rdp", "203.0.113.0/24", "3389"),
            deny
        ]))]),
    );
    assert_eq!(
        outcome(&results(&recorded, parameters()).await, rules::NSG_NO_RDP),
        Outcome::Passed
    );
    let office_is_internet = Parameters {
        internet_sources: vec!["203.0.113.0/24".into()],
        ..parameters()
    };
    assert_eq!(
        outcome(
            &results(&recorded, office_is_internet).await,
            rules::NSG_NO_RDP
        ),
        Outcome::Failed
    );
}

#[tokio::test]
async fn the_default_parameters_decide_the_network_sql_and_activity_log_tests() {
    let mut recorded = compliant();
    let found = results(&recorded, Parameters::default()).await;
    // Only HTTPS is open to the Internet.
    assert_eq!(outcome(&found, rules::NSG_NO_RDP), Outcome::Passed);
    assert_eq!(outcome(&found, rules::NSG_NO_SSH), Outcome::Passed);
    // The setting exports Administrative and Security, not Alert and Policy.
    assert_eq!(
        outcome(&found, rules::ACTIVITY_LOG_EXPORTED),
        Outcome::Failed
    );
    recorded.list(
        NSGS,
        collect::NETWORK_API,
        json!([nsg(json!([
            nsg_rule("allow-rdp", "*", "3389"),
            nsg_rule("allow-ssh", "0.0.0.0/0", "22")
        ]))]),
    );
    // The allow-Azure-services rule fails while no exception is listed.
    recorded.set(
        firewall_url(),
        Ok(json!({ "value": [firewall_rule("AllowAllWindowsAzureIps", "0.0.0.0", "0.0.0.0")] })),
    );
    let found = results(&recorded, Parameters::default()).await;
    assert_eq!(outcome(&found, rules::NSG_NO_RDP), Outcome::Failed);
    assert_eq!(outcome(&found, rules::NSG_NO_SSH), Outcome::Failed);
    assert_eq!(outcome(&found, rules::SQL_PUBLIC_NETWORK), Outcome::Failed);
}

#[tokio::test]
async fn a_parameter_an_operator_emptied_leaves_its_test_undecided() {
    let emptied = Parameters {
        internet_sources: Vec::new(),
        ssh_ports: Vec::new(),
        activity_log_categories: Vec::new(),
        ..Parameters::default()
    };
    let found = results(&compliant(), emptied).await;
    for rule in [
        rules::NSG_NO_RDP,
        rules::NSG_NO_SSH,
        rules::ACTIVITY_LOG_EXPORTED,
    ] {
        assert_eq!(outcome(&found, rule), Outcome::InsufficientEvidence);
    }
    // Coverage is complete: the subscription was read, the operator has not decided.
    assert_eq!(
        of(&found, rules::NSG_NO_RDP).collection().coverage.state(),
        CoverageState::Complete
    );
}

#[tokio::test]
async fn sql_servers_open_to_every_address_or_azure_services_fail_unless_accepted() {
    let mut recorded = compliant();
    recorded.set(
        firewall_url(),
        Ok(json!({ "value": [firewall_rule("anyone", "0.0.0.0", "255.255.255.255")] })),
    );
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::SQL_PUBLIC_NETWORK
        ),
        Outcome::Failed
    );

    recorded.set(
        firewall_url(),
        Ok(json!({ "value": [firewall_rule("AllowAllWindowsAzureIps", "0.0.0.0", "0.0.0.0")] })),
    );
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::SQL_PUBLIC_NETWORK
        ),
        Outcome::Failed
    );
    let accepted = Parameters {
        azure_services_exceptions: vec!["northwind-orders".into()],
        ..parameters()
    };
    assert_eq!(
        outcome(
            &results(&recorded, accepted).await,
            rules::SQL_PUBLIC_NETWORK
        ),
        Outcome::Passed
    );

    // Public access off needs no firewall read.
    recorded.list(
        SQL,
        collect::SQL_API,
        json!([{ "id": SQL_SERVER_ID, "name": "northwind-orders", "properties": { "publicNetworkAccess": "Disabled" } }]),
    );
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::SQL_PUBLIC_NETWORK
        ),
        Outcome::Passed
    );
}

#[tokio::test]
async fn unreadable_sql_firewall_rules_are_insufficient() {
    let mut recorded = compliant();
    recorded.set(firewall_url(), Err(SourceError::PermissionDenied));
    let found = results(&recorded, parameters()).await;
    let result = of(&found, rules::SQL_PUBLIC_NETWORK);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
}

#[tokio::test]
async fn a_key_vault_without_purge_protection_fails() {
    let mut recorded = compliant();
    recorded.list(
        VAULTS,
        collect::KEY_VAULT_API,
        json!([{ "name": "northwind-keys", "properties": { "enableSoftDelete": true } }]),
    );
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::KEY_VAULT_RECOVERABLE
        ),
        Outcome::Failed
    );
    recorded.fail(VAULTS, collect::KEY_VAULT_API, SourceError::Unavailable);
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::KEY_VAULT_RECOVERABLE
        ),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn the_activity_log_fails_without_a_setting_that_exports_every_required_category() {
    let mut recorded = compliant();
    let needs_policy = Parameters {
        activity_log_categories: vec!["Administrative".into(), "Policy".into()],
        ..parameters()
    };
    assert_eq!(
        outcome(
            &results(&recorded, needs_policy).await,
            rules::ACTIVITY_LOG_EXPORTED
        ),
        Outcome::Failed
    );
    let to_storage = Parameters {
        activity_log_destinations: vec!["storage".into()],
        ..parameters()
    };
    assert_eq!(
        outcome(
            &results(&recorded, to_storage).await,
            rules::ACTIVITY_LOG_EXPORTED
        ),
        Outcome::Failed
    );
    recorded.list(
        DIAGNOSTICS,
        collect::DIAGNOSTIC_SETTINGS_API,
        json!([{ "name": "everything", "properties": {
            "storageAccountId": "/subscriptions/6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11/resourceGroups/northwind-ops/providers/Microsoft.Storage/storageAccounts/northwindarchive",
            "logs": [{ "categoryGroup": "allLogs", "enabled": true }]
        } }]),
    );
    let all = Parameters {
        activity_log_categories: vec!["Administrative".into(), "Policy".into()],
        activity_log_destinations: vec!["storage".into()],
        ..parameters()
    };
    assert_eq!(
        outcome(&results(&recorded, all).await, rules::ACTIVITY_LOG_EXPORTED),
        Outcome::Passed
    );
    recorded.list(DIAGNOSTICS, collect::DIAGNOSTIC_SETTINGS_API, json!([]));
    assert_eq!(
        outcome(
            &results(&recorded, parameters()).await,
            rules::ACTIVITY_LOG_EXPORTED
        ),
        Outcome::Failed
    );
}

#[tokio::test]
async fn a_subscription_of_another_tenant_is_refused_and_named() {
    let mut recorded = compliant();
    recorded.set(
        subscription_url(),
        Ok(json!({ "subscriptionId": SUBSCRIPTION, "displayName": "Contoso", "tenantId": OTHER_TENANT, "state": "Enabled" })),
    );
    let found = results(&recorded, parameters()).await;
    assert_eq!(found.len(), RULES.len());
    for result in &found {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
        assert_eq!(result.observations()[0].key, "subscription");
    }
    // Nothing of the other tenant's subscription is read past its identity.
    assert_eq!(recorded.requested.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn an_unreadable_or_disabled_subscription_leaves_every_test_unproven() {
    let mut recorded = compliant();
    recorded.set(subscription_url(), Err(SourceError::PermissionDenied));
    for result in results(&recorded, parameters()).await {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::MissingPermission]
        );
    }
    recorded.set(
        subscription_url(),
        Ok(json!({ "subscriptionId": SUBSCRIPTION, "displayName": "Northwind Production", "tenantId": TENANT, "state": "Disabled" })),
    );
    for result in results(&recorded, parameters()).await {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    }
}

#[test]
fn a_refused_credential_records_every_test_as_insufficient() {
    let config = config(parameters());
    let found = run::unread(&config, AuthError::Refused);
    assert_eq!(found.len(), RULES.len());
    assert!(found.iter().all(|result| {
        result.outcome() == Outcome::InsufficientEvidence
            && result.collection().coverage.reasons() == [CoverageReason::MissingPermission]
    }));
}

#[test]
fn action_patterns_match_like_azure_rbac() {
    assert!(action_matches(
        "*/read",
        "Microsoft.Storage/storageAccounts/read"
    ));
    assert!(action_matches(
        "*",
        "Microsoft.Sql/servers/firewallRules/read"
    ));
    assert!(action_matches(
        "Microsoft.Security/*/read",
        "microsoft.security/pricings/read"
    ));
    assert!(!action_matches(
        "Microsoft.Security/*/read",
        "Microsoft.Storage/storageAccounts/read"
    ));
    assert!(!action_matches(
        "*/write",
        "Microsoft.Storage/storageAccounts/read"
    ));
    assert!(action_matches(
        "Microsoft.Insights/DiagnosticSettings/Read",
        "Microsoft.Insights/diagnosticSettings/read"
    ));
}

#[test]
fn reader_grants_every_permission_and_not_actions_take_one_away() {
    let required = rules::permissions();
    let reader = json!({ "value": [{ "actions": ["*/read"], "notActions": [] }] });
    assert!(missing_permissions(&reader, &required).is_empty());
    let security_only =
        json!({ "value": [{ "actions": ["Microsoft.Security/*/read"], "notActions": [] }] });
    let missing = missing_permissions(&security_only, &required);
    assert!(missing.contains(&"Microsoft.Storage/storageAccounts/read".to_owned()));
    assert!(!missing.contains(&"Microsoft.Security/pricings/read".to_owned()));
    let excluded =
        json!({ "value": [{ "actions": ["*/read"], "notActions": ["Microsoft.Sql/*"] }] });
    assert_eq!(
        missing_permissions(&excluded, &required),
        [
            "Microsoft.Sql/servers/read",
            "Microsoft.Sql/servers/firewallRules/read"
        ]
    );
}

#[tokio::test]
async fn verify_names_each_missing_permission_and_a_foreign_tenant_per_subscription() {
    let mut recorded = compliant();
    let permissions = format!(
        "{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/permissions?api-version={PERMISSIONS_API}"
    );
    recorded.set(
        permissions.clone(),
        Ok(json!({ "value": [{ "actions": ["*/read"], "notActions": ["Microsoft.KeyVault/vaults/read"] }] })),
    );
    let checks = verify_with(&recorded, &config(parameters())).await;
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].access(), SubscriptionAccess::Readable);
    assert!(!checks[0].complete());
    let view = serde_json::to_value(&checks[0]).unwrap();
    assert_eq!(
        view["missingPermissions"],
        json!(["Microsoft.KeyVault/vaults/read"])
    );
    assert_eq!(view["subscriptionName"], "Northwind Production");

    recorded.set(
        subscription_url(),
        Ok(json!({ "subscriptionId": SUBSCRIPTION, "displayName": "Contoso", "tenantId": OTHER_TENANT, "state": "Enabled" })),
    );
    let checks = verify_with(&recorded, &config(parameters())).await;
    assert_eq!(checks[0].access(), SubscriptionAccess::OtherTenant);
    assert!(
        recorded
            .requested
            .lock()
            .unwrap()
            .iter()
            .filter(|url| **url == permissions)
            .nth(1)
            .is_none(),
        "the permissions of another tenant's subscription are not read"
    );
}

fn settings(
    values: &[(&str, &str)],
    shared_oidc: bool,
) -> std::io::Result<Option<std::sync::Arc<Config>>> {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let values: HashMap<String, String> = values
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    Config::from_settings(&policy, shared_oidc, |key| values.get(key).cloned())
}

#[test]
fn settings_choose_the_credential_source_and_refuse_what_is_unsafe() {
    let base = [
        ("WORKSPACE", "northwind"),
        ("TENANT_ID", TENANT),
        (
            "SUBSCRIPTIONS",
            "6F1C2A4E-8B1D-4C39-9A57-0D2E4B6C8A11, 6f1c2a4e-8b1d-4c39-9a57-0d2e4b6c8a11",
        ),
    ];
    assert!(settings(&[], true).unwrap().is_none());
    let cli = settings(&base, true).unwrap().unwrap();
    assert_eq!(cli.credentials, Credentials::AzureCli);
    assert_eq!(cli.subscriptions, [SUBSCRIPTION]);
    assert_eq!(
        cli.parameters.defender_plans.len(),
        super::DEFAULT_DEFENDER_PLANS.len()
    );

    let with = |extra: &[(&str, &str)], oidc: bool| {
        let mut all = base.to_vec();
        all.extend_from_slice(extra);
        settings(&all, oidc)
    };
    let client = ("CLIENT_ID", "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340");
    assert!(matches!(
        with(
            &[
                client,
                ("CLIENT_SECRET_FILE", "/run/secrets/azure-client-secret")
            ],
            true
        )
        .unwrap()
        .unwrap()
        .credentials,
        Credentials::ClientSecret { .. }
    ));
    assert!(matches!(
        with(
            &[
                client,
                ("CLIENT_CERTIFICATE_FILE", "/run/secrets/azure-client.pem")
            ],
            true
        )
        .unwrap()
        .unwrap()
        .credentials,
        Credentials::ClientCertificate { .. }
    ));
    // Exactly one credential file with a client ID, and no file without one.
    assert!(with(&[client], true).is_err());
    assert!(
        with(
            &[
                client,
                ("CLIENT_SECRET_FILE", "/a"),
                ("CLIENT_CERTIFICATE_FILE", "/b")
            ],
            true
        )
        .is_err()
    );
    assert!(
        with(
            &[("CLIENT_SECRET_FILE", "/run/secrets/azure-client-secret")],
            true
        )
        .is_err()
    );
    // Shared sign-in is required.
    assert!(with(&[], false).is_err());
    // Malformed IDs and parameters are refused.
    assert!(with(&[("RDP_PORTS", "remote-desktop")], true).is_err());
    assert!(with(&[("MIN_TLS_VERSION", "TLS2")], true).is_err());
    assert!(
        settings(
            &[
                ("WORKSPACE", "northwind"),
                ("TENANT_ID", "northwind.onmicrosoft.com"),
                ("SUBSCRIPTIONS", SUBSCRIPTION)
            ],
            true
        )
        .is_err()
    );
    assert!(
        settings(
            &[
                ("WORKSPACE", "demo"),
                ("TENANT_ID", TENANT),
                ("SUBSCRIPTIONS", SUBSCRIPTION)
            ],
            true
        )
        .is_err()
    );
    let set = with(
        &[
            ("RDP_PORTS", "3389, 3390"),
            ("ACTIVITY_LOG_DESTINATIONS", "Storage"),
        ],
        true,
    )
    .unwrap()
    .unwrap();
    assert_eq!(set.parameters.rdp_ports, [3389, 3390]);
    assert_eq!(set.parameters.activity_log_destinations, ["storage"]);

    let public = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    assert!(
        Config::from_settings(&public, true, |key| base
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| (*v).to_owned()))
        .is_err()
    );
}

#[test]
fn a_certificate_signs_a_client_assertion_with_its_thumbprint() {
    // Some openssl builds (LibreSSL) treat `-` as a file name, so the key and certificate go to
    // files in a fresh directory.
    let dir = std::env::temp_dir().join(format!(
        "open-compliance-azure-{}",
        crate::access::random_token().unwrap()
    ));
    std::fs::create_dir(&dir).unwrap();
    let (key, certificate) = (dir.join("key.pem"), dir.join("certificate.pem"));
    let generated = std::process::Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout"])
        .arg(&key)
        .arg("-out")
        .arg(&certificate)
        .args(["-subj", "/CN=open-compliance-test", "-days", "1"])
        .output()
        .unwrap();
    assert!(generated.status.success());
    let pem =
        std::fs::read_to_string(&key).unwrap() + &std::fs::read_to_string(&certificate).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let audience = auth::token_endpoint(TENANT);
    let client = "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340";
    let assertion = auth::client_assertion(&pem, client, &audience).unwrap();
    let header = jsonwebtoken::decode_header(&assertion).unwrap();
    assert_eq!(header.alg, jsonwebtoken::Algorithm::PS256);
    assert_eq!(header.x5t_s256, auth::thumbprint(&pem));
    assert_eq!(header.x5t_s256.as_deref().map(str::len), Some(43));
    let payload = assertion.split('.').nth(1).unwrap();
    use base64::Engine;
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["aud"], audience.as_str());
    assert_eq!(claims["iss"], client);
    assert_eq!(claims["sub"], client);
    assert!(claims["exp"].as_i64().unwrap() > Utc::now().timestamp());
    // A file with no private key signs nothing.
    let certificate_only: String = pem
        .split_inclusive('\n')
        .skip_while(|line| !line.starts_with("-----BEGIN CERTIFICATE"))
        .collect();
    assert!(auth::client_assertion(&certificate_only, client, &audience).is_none());
}

mod routes {
    use std::sync::Arc;

    use axum::{
        Extension,
        extract::State,
        http::{HeaderMap, StatusCode, header},
    };
    use sqlx::PgPool;

    use super::{SUBSCRIPTION, compliant, config, parameters};
    use crate::{
        AppState,
        access::{self, AccessPolicy, Role},
        azure::{
            Credentials,
            routes::{configure_schedule, read, run_now, verify},
            rules::RULES,
            run, schedule,
        },
        connector_contract::Provider,
    };

    const DATABASE: &str = "OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL";
    const ORIGIN: &str = "http://localhost:3000";

    async fn session(pool: &PgPool, workspace: &str, member: &str, role: Role) -> HeaderMap {
        let mut tx = pool.begin().await.unwrap();
        access::grant(&mut tx, workspace, member, role, None)
            .await
            .unwrap();
        let token = access::random_token().unwrap();
        let digest = access::digest_token(&token).unwrap();
        sqlx::query("INSERT INTO sessions(digest, workspace_id, member_id) VALUES ($1, $2, $3)")
            .bind(digest.as_slice())
            .bind(workspace)
            .bind(member)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("oc_loopback_session={token}").parse().unwrap(),
        );
        headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());
        headers
    }

    fn without_origin(headers: &HeaderMap) -> HeaderMap {
        let mut headers = headers.clone();
        headers.remove(header::ORIGIN);
        headers
    }

    fn status<T>(
        result: Result<T, (StatusCode, axum::Json<crate::ApiError>)>,
    ) -> Option<StatusCode> {
        result.err().map(|(status, _)| status)
    }

    fn every(
        hours: i32,
        enabled: bool,
    ) -> Result<
        axum::Json<crate::azure::routes::ScheduleRequest>,
        axum::extract::rejection::JsonRejection,
    > {
        Ok(axum::Json(
            serde_json::from_value(
                serde_json::json!({ "intervalHours": hours, "enabled": enabled }),
            )
            .unwrap(),
        ))
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn only_the_workspace_operator_reads_verifies_and_runs_and_results_show_per_subscription()
    {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        crate::MIGRATIONS.run(&pool).await.unwrap();
        let state = AppState {
            pool: pool.clone(),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            github: None,
            oidc: None,
            evidence_store: None,
        };
        let workspace = access::random_token().unwrap();
        let other = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let reviewer = session(&pool, &workspace, "omar", Role::Reviewer).await;
        let tester = session(&pool, &workspace, "lena", Role::Tester).await;
        let participant = session(&pool, &workspace, "ines", Role::Participant).await;
        let foreign = session(&pool, &other, "sam", Role::Operator).await;
        let mut settings = config(parameters());
        settings.workspace = workspace.clone();
        settings.credentials = Credentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".into(),
            file: "/nonexistent/open-compliance-azure-secret".into(),
        };
        let settings = Arc::new(settings);
        let with = || Some(Extension(settings.clone()));

        for refused in [&reviewer, &tester, &participant] {
            assert_eq!(
                status(read(State(state.clone()), with(), refused.clone()).await),
                Some(StatusCode::NOT_FOUND)
            );
            assert_eq!(
                status(verify(State(state.clone()), with(), refused.clone()).await),
                Some(StatusCode::NOT_FOUND)
            );
            assert_eq!(
                status(run_now(State(state.clone()), with(), refused.clone()).await),
                Some(StatusCode::NOT_FOUND)
            );
            assert_eq!(
                status(
                    configure_schedule(
                        State(state.clone()),
                        with(),
                        refused.clone(),
                        every(6, true)
                    )
                    .await
                ),
                Some(StatusCode::NOT_FOUND)
            );
        }
        // Another workspace's operator sees no connection and cannot act on it.
        let seen = serde_json::to_value(
            read(State(state.clone()), with(), foreign.clone())
                .await
                .map_err(|(status, _)| status)
                .unwrap()
                .0,
        )
        .unwrap();
        assert_eq!(seen["configured"], false);
        assert_eq!(
            status(verify(State(state.clone()), with(), foreign.clone()).await),
            Some(StatusCode::NOT_FOUND)
        );
        assert_eq!(
            status(run_now(State(state.clone()), with(), foreign.clone()).await),
            Some(StatusCode::NOT_FOUND)
        );
        assert_eq!(
            status(
                configure_schedule(
                    State(state.clone()),
                    with(),
                    foreign.clone(),
                    every(6, true)
                )
                .await
            ),
            Some(StatusCode::NOT_FOUND)
        );
        // Writes need the application origin.
        assert_eq!(
            status(verify(State(state.clone()), with(), without_origin(&operator)).await),
            Some(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            status(run_now(State(state.clone()), with(), without_origin(&operator)).await),
            Some(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            status(
                configure_schedule(
                    State(state.clone()),
                    with(),
                    without_origin(&operator),
                    every(6, true)
                )
                .await
            ),
            Some(StatusCode::FORBIDDEN)
        );
        let unconfigured = serde_json::to_value(
            read(State(state.clone()), None, operator.clone())
                .await
                .map_err(|(status, _)| status)
                .unwrap()
                .0,
        )
        .unwrap();
        assert_eq!(unconfigured["configured"], false);
        assert_eq!(unconfigured["tests"].as_array().unwrap().len(), RULES.len());

        // No scheduled run starts before an operator saves a schedule.
        assert_eq!(schedule::claim_due(&pool, &settings).await.unwrap(), None);
        assert_eq!(
            status(
                configure_schedule(
                    State(state.clone()),
                    with(),
                    operator.clone(),
                    every(0, true)
                )
                .await
            ),
            Some(StatusCode::BAD_REQUEST)
        );
        let saved = serde_json::to_value(
            configure_schedule(
                State(state.clone()),
                with(),
                operator.clone(),
                every(6, true),
            )
            .await
            .map_err(|(status, _)| status)
            .unwrap()
            .0,
        )
        .unwrap();
        assert_eq!(saved["schedule"]["enabled"], true);
        assert_eq!(saved["schedule"]["intervalHours"], 6);
        assert!(!saved["nextRunAt"].is_null());

        // A scheduled run records one check per test for the subscription.
        let id = schedule::claim_due(&pool, &settings)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(schedule::claim_due(&pool, &settings).await.unwrap(), None);
        let results = run::collect(&compliant(), &settings).await;
        let summary = run::record_run(&pool, &settings, id, &results, false)
            .await
            .unwrap();
        assert!(summary.complete());
        let view = serde_json::to_value(
            read(State(state.clone()), with(), operator.clone())
                .await
                .map_err(|(status, _)| status)
                .unwrap()
                .0,
        )
        .unwrap();
        assert_eq!(view["configured"], true);
        assert_eq!(view["health"], "verified");
        assert_eq!(view["credentialSource"], "client_secret");
        assert_eq!(view["lastRun"]["complete"], true);
        assert_eq!(view["results"][0]["subscriptionId"], SUBSCRIPTION);
        assert_eq!(
            view["results"][0]["subscriptionName"],
            "Northwind Production"
        );
        let tests = view["results"][0]["tests"].as_array().unwrap();
        assert_eq!(tests.len(), RULES.len());
        assert!(tests.iter().all(|test| test["result"] == "passed"));

        // A credential that cannot be read leaves every test unproven and revokes health.
        let mut tx = pool.begin().await.unwrap();
        let id = schedule::claim_requested(&mut tx, &settings, "priya")
            .await
            .unwrap()
            .unwrap();
        tx.commit().await.unwrap();
        let client = schedule::client().unwrap();
        let summary = run::execute(&pool, &settings, &client, id).await.unwrap();
        assert!(summary.refused);
        let view = serde_json::to_value(
            read(State(state.clone()), with(), operator.clone())
                .await
                .map_err(|(status, _)| status)
                .unwrap()
                .0,
        )
        .unwrap();
        assert_eq!(view["health"], "revoked");
        assert_eq!(view["lastRun"]["requested"], true);
        let tests = view["results"][0]["tests"].as_array().unwrap();
        assert!(
            tests
                .iter()
                .all(|test| test["result"] == "insufficient_evidence")
        );
        assert!(
            tests
                .iter()
                .all(|test| test["coverageReasons"] == serde_json::json!(["missing_permission"]))
        );

        // Run now refuses while a run is in progress.
        sqlx::query("INSERT INTO azure_runs (workspace_id) VALUES ($1)")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            status(run_now(State(state.clone()), with(), operator.clone()).await),
            Some(StatusCode::CONFLICT)
        );

        // An operator turning the schedule off stops scheduled runs, however old the last run.
        sqlx::query("UPDATE azure_runs SET started_at = started_at - interval '1000 hours' WHERE workspace_id = $1")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
        let off = serde_json::to_value(
            configure_schedule(
                State(state.clone()),
                with(),
                operator.clone(),
                every(6, false),
            )
            .await
            .map_err(|(status, _)| status)
            .unwrap()
            .0,
        )
        .unwrap();
        assert!(off["nextRunAt"].is_null());
        assert_eq!(schedule::claim_due(&pool, &settings).await.unwrap(), None);
        let on = serde_json::to_value(
            configure_schedule(
                State(state.clone()),
                with(),
                operator.clone(),
                every(6, true),
            )
            .await
            .map_err(|(status, _)| status)
            .unwrap()
            .0,
        )
        .unwrap();
        assert_eq!(
            on["schedule"],
            serde_json::json!({ "enabled": true, "intervalHours": 6 })
        );

        // A disconnected connector starts no scheduled run and refuses Run now.
        sqlx::query(
            "INSERT INTO connector_inventory
                 (workspace_id, provider, resources, disconnected_at, disconnected_by_member_id,
                  updated_by_member_id)
             VALUES ($1, $2, $3, statement_timestamp(), 'priya', 'priya')",
        )
        .bind(&workspace)
        .bind(Provider::Azure.as_str())
        .bind(vec![SUBSCRIPTION.to_owned()])
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE azure_runs SET started_at = started_at - interval '1000 hours' WHERE workspace_id = $1")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(schedule::claim_due(&pool, &settings).await.unwrap(), None);
        sqlx::query("UPDATE azure_runs SET finished_at = statement_timestamp(), subscriptions = 1, complete = false WHERE workspace_id = $1 AND finished_at IS NULL")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            status(run_now(State(state.clone()), with(), operator.clone()).await),
            Some(StatusCode::CONFLICT)
        );
        let view = serde_json::to_value(
            read(State(state.clone()), with(), operator.clone())
                .await
                .map_err(|(status, _)| status)
                .unwrap()
                .0,
        )
        .unwrap();
        assert_eq!(view["disconnected"], true);
        assert!(view["nextRunAt"].is_null());
        assert_eq!(
            status(
                configure_schedule(
                    State(state.clone()),
                    with(),
                    operator.clone(),
                    every(6, true)
                )
                .await
            ),
            Some(StatusCode::CONFLICT)
        );
    }
}
