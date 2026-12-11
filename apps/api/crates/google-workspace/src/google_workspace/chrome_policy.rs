//! Managed Chrome browser and ChromeOS policies read through the Google Admin SDK Directory
//! OrgUnits API and Chrome Policy API v1, and the Essential Eight E8-UH rule (`ISM-1412`,
//! `ISM-1485`, `ISM-1486`, `ISM-1585`).
//!
//! Only read-only calls are issued (`GET .../orgunits` and read-only `POST .../policies:resolve`).
//! Missing OAuth scopes return [`SourceError::ScopeDenied`] without calling Google, and any
//! unfinished pagination returns an error so no partial OU policy set can ever pass.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use reqwest::{Client, header::HeaderValue};
use serde::Deserialize;
use serde_json::json;
use tokio::{sync::Semaphore, task::JoinSet, time::Instant};
use url::Url;

use super::{
    BACKOFF_DOUBLINGS, Directory, MAX_BODY, MAX_ID_LENGTH, MAX_TOKEN_LENGTH, Outcome, SourceError,
    constants::{
        CHROME_EXTENSION_ID_LEN, CHROME_POLICY_CORE_SCHEMA_FILTERS,
        CHROME_POLICY_CORE_SECURITY_SCHEMAS, CHROME_POLICY_PAGE_SIZE,
        CHROME_USERS_RECOMMENDED_PREFIX, CHROME_USERS_SCHEMA_PREFIX, SCHEMA_ADS_INTRUSIVE,
        SCHEMA_ALLOW_OUTDATED_PLUGINS, SCHEMA_ALWAYS_AUTHORIZE_PLUGINS, SCHEMA_APPS_INSTALL_TYPE,
        SCHEMA_DEFAULT_PLUGINS_SETTING, SCHEMA_EXTENSION_BLOCKLIST, SCHEMA_EXTENSION_FORCELIST,
        SCHEMA_EXTENSION_SETTINGS, SCHEMA_SAFE_BROWSING_ENABLED,
        SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL, SCHEMA_SITE_PER_PROCESS,
    },
    post_json_with, valid_directory_id,
};

/// Maximum response body size for OrgUnits and Chrome Policy pages.
const MAX_PAGE_BYTES: usize = 200 * MAX_BODY;

/// Partial-response field selector for Admin SDK `orgunits.list`:
/// <https://developers.google.com/workspace/admin/directory/reference/rest/v1/orgunits/list>.
const ORGUNITS_FIELDS: &str = "organizationUnits(orgUnitId,orgUnitPath,name)";

/// Bounded in-flight `policies:resolve` requests per collection, reusing [`BACKOFF_DOUBLINGS`]
/// (matching the four concurrent Essential Eight reads) without capping organizational unit count.
const RESOLVE_CONCURRENCY: usize = BACKOFF_DOUBLINGS as usize;

/// One Google Workspace organizational unit returned by `orgunits.list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrgUnit {
    /// Permanent organizational unit ID with any leading `id:` prefix stripped.
    pub org_unit_id: String,
    pub org_unit_path: String,
    pub name: Option<String>,
}

/// One resolved Chrome policy returned by `customers.policies.resolve`.
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedPolicy {
    pub target_resource: String,
    pub additional_target_keys: BTreeMap<String, String>,
    pub policy_schema: String,
    pub value: serde_json::Value,
    pub source_resource: Option<String>,
}

/// All resolved Chrome policies for one organizational unit.
#[derive(Clone, Debug, PartialEq)]
pub struct OuPolicies {
    pub org_unit: OrgUnit,
    pub policies: Vec<ResolvedPolicy>,
}

/// Complete Chrome browser policy snapshot across all organizational units of a tenant.
#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub org_units: Vec<OuPolicies>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgUnitsResponse {
    #[serde(default)]
    organization_units: Vec<RawOrgUnit>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOrgUnit {
    org_unit_id: String,
    org_unit_path: String,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolveResponse {
    #[serde(default)]
    resolved_policies: Vec<RawResolvedPolicy>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawResolvedPolicy {
    target_key: RawTargetKey,
    value: RawPolicyValue,
    #[serde(default)]
    source_key: Option<RawTargetKey>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawTargetKey {
    target_resource: String,
    #[serde(default)]
    additional_target_keys: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPolicyValue {
    policy_schema: String,
    #[serde(default)]
    value: serde_json::Value,
}

/// Whether `id` is a valid 32-character Chrome Web Store extension ID (`[a-pA-P]{32}`).
pub fn valid_extension_id(id: &str) -> bool {
    let trimmed = id.trim();
    trimmed.len() == CHROME_EXTENSION_ID_LEN
        && trimmed
            .bytes()
            .all(|byte| matches!(byte.to_ascii_lowercase(), b'a'..=b'p'))
}

/// Extracts and normalizes a lowercase Chrome extension ID from raw values such as
/// `<id>`, `<id>;<update_url>`, or `chrome:<id>`.
pub(crate) fn normalize_extension_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let without_prefix = trimmed
        .strip_prefix("chrome:")
        .or_else(|| trimmed.strip_prefix("CHROME:"))
        .unwrap_or(trimmed);
    let candidate = without_prefix.split(';').next().unwrap_or_default().trim();
    if valid_extension_id(candidate) {
        Some(candidate.to_ascii_lowercase())
    } else {
        None
    }
}

/// Whether `schema` names a valid mandatory Chrome user/browser policy schema (`chrome.users.*`,
/// never `chrome.users.recommended.*`).
pub fn valid_policy_schema(schema: &str) -> bool {
    let trimmed = schema.trim();
    if trimmed.len() > MAX_ID_LENGTH
        || !trimmed.starts_with(CHROME_USERS_SCHEMA_PREFIX)
        || trimmed.starts_with(CHROME_USERS_RECOMMENDED_PREFIX)
    {
        return false;
    }
    let suffix = &trimmed[CHROME_USERS_SCHEMA_PREFIX.len()..];
    !suffix.is_empty()
        && !suffix.starts_with('.')
        && !suffix.ends_with('.')
        && !suffix.contains("..")
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Returns the deduplicated leaf-only `policySchemaFilter` expressions needed to resolve every
/// evaluated Chrome policy namespace (`chrome.users.*`, `chrome.users.apps.*`,
/// `chrome.users.recommended.*`, plus any distinct sub-namespace present in
/// `extra_policy_schemas`).
///
/// Chrome Policy API v1 `customers.policies:resolve` treats `*` strictly as a leaf wildcard and
/// never matches sub-namespaces:
/// <https://developers.google.com/chrome/policy/guides/view-policy-values>.
pub(crate) fn schema_filters_for(extra_policy_schemas: &[String]) -> Vec<String> {
    let mut filters: Vec<String> = CHROME_POLICY_CORE_SCHEMA_FILTERS
        .iter()
        .map(|filter| (*filter).to_owned())
        .collect();
    let mut extra = BTreeSet::new();
    for schema in extra_policy_schemas {
        let trimmed = schema.trim();
        if !valid_policy_schema(trimmed) {
            continue;
        }
        if let Some((namespace, _leaf)) = trimmed.rsplit_once('.') {
            let filter = format!("{namespace}.*");
            if !CHROME_POLICY_CORE_SCHEMA_FILTERS.contains(&filter.as_str()) {
                extra.insert(filter);
            }
        }
    }
    filters.extend(extra);
    filters
}

fn normalize_org_unit_id(raw: &str) -> Option<String> {
    let id = raw.trim().strip_prefix("id:").unwrap_or(raw.trim());
    if valid_directory_id(id) {
        Some(id.to_owned())
    } else {
        None
    }
}

impl Directory {
    /// Lists every organizational unit of `customer_id` including the root OU (`/`), ordered by
    /// path then ID. Passes `orgUnitPath=/` alongside `type=all_including_parent` so single-OU
    /// tenants with zero sub-OUs still return root, and restricts fields to reduce payload size:
    /// <https://developers.google.com/workspace/admin/directory/reference/rest/v1/orgunits/list>.
    pub(super) async fn list_org_units(
        &self,
        customer_id: &str,
        authorization: &HeaderValue,
        deadline: Instant,
    ) -> Result<Vec<OrgUnit>, SourceError> {
        let bytes = self
            .get(
                &["customer", customer_id, "orgunits"],
                &[
                    ("orgUnitPath", "/"),
                    ("type", "all_including_parent"),
                    ("fields", ORGUNITS_FIELDS),
                ],
                authorization,
                MAX_PAGE_BYTES,
                deadline,
            )
            .await?
            .ok_or(SourceError::Unavailable)?;
        let parsed: OrgUnitsResponse =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        let mut by_id: BTreeMap<String, OrgUnit> = BTreeMap::new();
        for raw in parsed.organization_units {
            let Some(org_unit_id) = normalize_org_unit_id(&raw.org_unit_id) else {
                return Err(SourceError::InvalidResponse);
            };
            let org_unit_path = raw.org_unit_path.trim().to_owned();
            if org_unit_path.is_empty() || org_unit_path.chars().any(char::is_control) {
                return Err(SourceError::InvalidResponse);
            }
            let unit = OrgUnit {
                org_unit_id: org_unit_id.clone(),
                org_unit_path,
                name: raw
                    .name
                    .map(|n| n.trim().to_owned())
                    .filter(|n| !n.is_empty()),
            };
            match by_id.get(&org_unit_id) {
                Some(existing) if existing != &unit => return Err(SourceError::InvalidResponse),
                Some(_) => {}
                None => {
                    by_id.insert(org_unit_id, unit);
                }
            }
        }
        let mut units: Vec<OrgUnit> = by_id.into_values().collect();
        units.sort_by(|a, b| {
            (&a.org_unit_path, &a.org_unit_id).cmp(&(&b.org_unit_path, &b.org_unit_id))
        });
        Ok(units)
    }

    /// Collects all organizational units and resolves every evaluated Chrome browser policy
    /// namespace (`chrome.users.*`, `chrome.users.apps.*`, `chrome.users.recommended.*`, plus any
    /// distinct sub-namespace in `extra_policy_schemas`) for each OU with bounded concurrency.
    pub(super) async fn collect_chrome_policies(
        &self,
        customer_id: &str,
        extra_policy_schemas: &[String],
        authorization: &HeaderValue,
        deadline: Instant,
    ) -> Result<Snapshot, SourceError> {
        let units = self
            .list_org_units(customer_id, authorization, deadline)
            .await?;
        let filters = schema_filters_for(extra_policy_schemas);
        let resolve_client = ResolveClient {
            client: self.client.clone(),
            backoff_unit: self.backoff_unit,
            url: self.chrome_policy_resolve_url(customer_id),
            authorization: authorization.clone(),
            response_limit: open_compliance_core::connector_response_limit::effective_limit(Some(
                MAX_PAGE_BYTES,
            )),
            deadline,
        };
        let semaphore = Arc::new(Semaphore::new(RESOLVE_CONCURRENCY));
        let mut per_ou: Vec<BTreeMap<PolicyKey, ResolvedPolicy>> =
            vec![BTreeMap::new(); units.len()];
        let mut join_set = JoinSet::new();

        for (ou_idx, org_unit) in units.iter().enumerate() {
            for filter in &filters {
                let permit_sem = semaphore.clone();
                let resolve_client = resolve_client.clone();
                let org_unit_id = org_unit.org_unit_id.clone();
                let filter = filter.clone();
                join_set.spawn(async move {
                    let _permit = permit_sem
                        .acquire_owned()
                        .await
                        .map_err(|_| SourceError::Unavailable)?;
                    let resolved =
                        resolve_chrome_policies_filter(&resolve_client, &org_unit_id, &filter)
                            .await?;
                    Ok::<(usize, Vec<ResolvedPolicy>), SourceError>((ou_idx, resolved))
                });
            }
        }

        while let Some(joined) = join_set.join_next().await {
            let (ou_idx, batch) = match joined {
                Ok(Ok(item)) => item,
                Ok(Err(error)) => {
                    join_set.abort_all();
                    return Err(error);
                }
                Err(_) => {
                    join_set.abort_all();
                    return Err(SourceError::Unavailable);
                }
            };
            let slot = &mut per_ou[ou_idx];
            for policy in batch {
                let key = PolicyKey {
                    target_resource: policy.target_resource.clone(),
                    additional_target_keys: policy.additional_target_keys.clone(),
                    policy_schema: policy.policy_schema.clone(),
                };
                match slot.get(&key) {
                    Some(existing) if existing != &policy => {
                        join_set.abort_all();
                        return Err(SourceError::InvalidResponse);
                    }
                    Some(_) => {}
                    None => {
                        slot.insert(key, policy);
                    }
                }
            }
        }

        let org_units = units
            .into_iter()
            .zip(per_ou)
            .map(|(org_unit, policies)| OuPolicies {
                org_unit,
                policies: policies.into_values().collect(),
            })
            .collect();
        Ok(Snapshot { org_units })
    }
}

#[derive(Clone)]
struct ResolveClient {
    client: Client,
    backoff_unit: Duration,
    url: Url,
    authorization: HeaderValue,
    response_limit: Option<usize>,
    deadline: Instant,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct PolicyKey {
    target_resource: String,
    additional_target_keys: BTreeMap<String, String>,
    policy_schema: String,
}

/// Resolves every Chrome policy matching a single leaf-only `schema_filter` for one organizational
/// unit, paginating until no `nextPageToken` remains.
async fn resolve_chrome_policies_filter(
    resolve_client: &ResolveClient,
    org_unit_id: &str,
    schema_filter: &str,
) -> Result<Vec<ResolvedPolicy>, SourceError> {
    let expected_target = format!("orgunits/{org_unit_id}");
    let mut policies = Vec::new();
    let mut page_token: Option<String> = None;
    let mut seen_tokens = BTreeSet::new();
    loop {
        let mut request_body = json!({
            "policyTargetKey": {
                "targetResource": expected_target
            },
            "policySchemaFilter": schema_filter,
            "pageSize": CHROME_POLICY_PAGE_SIZE
        });
        if let Some(token) = &page_token {
            request_body["pageToken"] = json!(token);
        }
        let bytes = post_json_with(
            &resolve_client.client,
            resolve_client.backoff_unit,
            resolve_client.url.clone(),
            &request_body,
            &resolve_client.authorization,
            resolve_client.response_limit,
            resolve_client.deadline,
        )
        .await?;
        let page: ResolveResponse =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        for raw in page.resolved_policies {
            if raw.target_key.target_resource != expected_target
                || raw.value.policy_schema.trim().is_empty()
            {
                return Err(SourceError::InvalidResponse);
            }
            policies.push(ResolvedPolicy {
                target_resource: raw.target_key.target_resource,
                additional_target_keys: raw.target_key.additional_target_keys,
                policy_schema: raw.value.policy_schema.trim().to_owned(),
                value: raw.value.value,
                source_resource: raw.source_key.map(|k| k.target_resource),
            });
        }
        match page.next_page_token.filter(|next| !next.is_empty()) {
            None => return Ok(policies),
            Some(next) => {
                if next.len() > MAX_TOKEN_LENGTH
                    || !next.bytes().all(|byte| byte.is_ascii_graphic())
                    || !seen_tokens.insert(next.clone())
                {
                    return Err(SourceError::InvalidResponse);
                }
                page_token = Some(next);
            }
        }
    }
}

/// Operator-configured parameters for `google-workspace.chrome-browser-policies`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parameters {
    /// Approved Chrome Web Store ad-blocking extension IDs (`ISM-1485`). `None` while unset.
    pub ad_blocker_extension_ids: Option<BTreeSet<String>>,
    /// Additional mandatory `chrome.users.*` schemas required across every OU (`ISM-1412`,
    /// `ISM-1585`). `None` while unset; `Some(empty)` when confirmed none beyond built-ins.
    pub required_policy_schemas: Option<BTreeSet<String>>,
}

/// One browser-hardening violation found on an organizational unit.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Violation {
    SafeBrowsingNotEnforced,
    SiteIsolationNotEnforced,
    IntrusiveAdsNotBlocked,
    LegacyPluginsPermitted,
    ExtensionBlocklistNotEnforced,
    AdBlockerNotForceInstalled,
    RecommendedOnlyPolicy(String),
    MissingRequiredSchema(String),
}

/// Evaluation summary for one organizational unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OuAssessment {
    pub org_unit_id: String,
    pub org_unit_path: String,
    pub violations: Vec<Violation>,
    pub force_installed_extensions: Vec<String>,
    pub mandatory_schemas: Vec<String>,
}

/// Pure evaluation of the Chrome browser policies check across all organizational units.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    pub outcome: Outcome,
    pub org_units_evaluated: usize,
    pub resolved_policy_count: usize,
    pub non_compliant_ous: Vec<OuAssessment>,
    pub compliant_ous: Vec<String>,
    pub missing_ad_blocker_setting: bool,
    pub missing_required_schemas_setting: bool,
}

/// Whether a resolved Chrome policy is recommended (user-overridable) rather than mandatory:
/// either under `chrome.users.recommended.*`, carrying `recommended: true`, or carrying a Chrome
/// Policy API `*PolicyMode` / `policyMode` field set to `"RECOMMENDED"`.
pub fn is_recommended_policy(policy: &ResolvedPolicy) -> bool {
    policy
        .policy_schema
        .starts_with(CHROME_USERS_RECOMMENDED_PREFIX)
        || policy
            .value
            .get("recommended")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        || policy.value.as_object().is_some_and(|map| {
            map.iter().any(|(key, value)| {
                (key == "policyMode" || key.ends_with("PolicyMode"))
                    && value
                        .as_str()
                        .map(str::trim)
                        .is_some_and(|mode| mode.eq_ignore_ascii_case("RECOMMENDED"))
            })
        })
}

/// Maps a recommended policy back to its mandatory schema name (stripping the `.recommended.`
/// segment when present).
fn recommended_base_schema(policy: &ResolvedPolicy) -> String {
    if let Some(rest) = policy
        .policy_schema
        .strip_prefix(CHROME_USERS_RECOMMENDED_PREFIX)
    {
        format!("{CHROME_USERS_SCHEMA_PREFIX}{rest}")
    } else {
        policy.policy_schema.clone()
    }
}

/// Whether `base_schema` is a security policy enforced by this test (one of the core schemas or
/// an operator-configured `required_policy_schemas` entry).
fn is_enforced_security_schema(base_schema: &str, required: Option<&BTreeSet<String>>) -> bool {
    CHROME_POLICY_CORE_SECURITY_SCHEMAS.contains(&base_schema)
        || required.is_some_and(|set| set.iter().any(|schema| schema.trim() == base_schema))
}

fn is_safe_browsing_enforced(policies: &[&ResolvedPolicy]) -> bool {
    let mut has_protection_level = false;
    for policy in policies {
        if policy.policy_schema == SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL {
            has_protection_level = true;
            if let Some(level) = policy.value.get("safeBrowsingProtectionLevel") {
                let ok = match level {
                    serde_json::Value::String(s) => matches!(
                        s.trim().to_ascii_uppercase().as_str(),
                        "STANDARD_PROTECTION"
                            | "ENHANCED_PROTECTION"
                            | "STANDARD"
                            | "ENHANCED"
                            | "SAFE_BROWSING_STANDARD"
                            | "SAFE_BROWSING_ENHANCED"
                    ),
                    serde_json::Value::Number(n) => matches!(n.as_u64(), Some(1 | 2)),
                    _ => false,
                };
                if ok {
                    return true;
                }
            }
        }
    }
    if has_protection_level {
        // `SafeBrowsingProtectionLevel` supersedes deprecated `SafeBrowsingEnabled` in Chrome:
        // when present (for example `NO_PROTECTION` / `0`), it is authoritative and never falls
        // back to `SafeBrowsingEnabled = true`.
        return false;
    }
    policies.iter().any(|policy| {
        policy.policy_schema == SCHEMA_SAFE_BROWSING_ENABLED
            && policy
                .value
                .get("safeBrowsingEnabled")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
    })
}

fn is_site_isolation_enforced(policies: &[&ResolvedPolicy]) -> bool {
    policies.iter().any(|policy| {
        policy.policy_schema == SCHEMA_SITE_PER_PROCESS
            && policy
                .value
                .get("sitePerProcess")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
    })
}

fn is_intrusive_ads_blocked(policies: &[&ResolvedPolicy]) -> bool {
    policies.iter().any(|policy| {
        if policy.policy_schema != SCHEMA_ADS_INTRUSIVE {
            return false;
        }
        let Some(setting) = policy.value.get("adsSettingForIntrusiveAdsSites") else {
            return false;
        };
        match setting {
            serde_json::Value::String(s) => matches!(
                s.trim().to_ascii_uppercase().as_str(),
                "ADS_BLOCKED" | "BLOCK" | "BLOCK_ADS"
            ),
            serde_json::Value::Number(n) => n.as_u64() == Some(2),
            _ => false,
        }
    })
}

fn allows_legacy_plugins(policies: &[&ResolvedPolicy]) -> bool {
    for policy in policies {
        match policy.policy_schema.as_str() {
            SCHEMA_ALLOW_OUTDATED_PLUGINS
                if policy
                    .value
                    .get("allowOutdatedPlugins")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true) =>
            {
                return true;
            }
            SCHEMA_ALWAYS_AUTHORIZE_PLUGINS
                if policy
                    .value
                    .get("alwaysAuthorizePlugins")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true) =>
            {
                return true;
            }
            SCHEMA_DEFAULT_PLUGINS_SETTING => {
                if let Some(setting) = policy.value.get("defaultPluginsSetting") {
                    let allowed = match setting {
                        serde_json::Value::String(s) => matches!(
                            s.trim().to_ascii_uppercase().as_str(),
                            "ALLOW_PLUGINS" | "ALLOW" | "ALLOW_ALL_PLUGINS"
                        ),
                        serde_json::Value::Number(n) => n.as_u64() == Some(1),
                        _ => false,
                    };
                    if allowed {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn parse_extension_settings_object(
    policy: &ResolvedPolicy,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    let raw = policy.value.get("extensionSettings")?;
    match raw {
        serde_json::Value::Object(map) => Some(map.clone()),
        serde_json::Value::String(text) => serde_json::from_str::<serde_json::Value>(text)
            .ok()
            .and_then(|value| value.as_object().cloned()),
        _ => None,
    }
}

fn is_extension_blocklist_enforced(policies: &[&ResolvedPolicy]) -> bool {
    for policy in policies {
        if policy.policy_schema == SCHEMA_EXTENSION_BLOCKLIST
            && let Some(items) = policy
                .value
                .get("extensionInstallBlocklist")
                .and_then(serde_json::Value::as_array)
            && items
                .iter()
                .any(|item| item.as_str().map(str::trim) == Some("*"))
        {
            return true;
        }
        if policy.policy_schema == SCHEMA_EXTENSION_SETTINGS
            && let Some(map) = parse_extension_settings_object(policy)
            && let Some(mode) = map
                .get("*")
                .and_then(|entry| entry.get("installation_mode"))
                .and_then(serde_json::Value::as_str)
            && (mode.trim().eq_ignore_ascii_case("blocked")
                || mode.trim().eq_ignore_ascii_case("removed"))
        {
            return true;
        }
    }
    false
}

/// Collects all Chrome extension IDs force-installed as mandatory policies on an OU.
fn force_installed_extensions(policies: &[&ResolvedPolicy]) -> BTreeSet<String> {
    let mut forced = BTreeSet::new();
    for policy in policies {
        match policy.policy_schema.as_str() {
            SCHEMA_EXTENSION_FORCELIST => {
                if let Some(items) = policy
                    .value
                    .get("extensionInstallForcelist")
                    .and_then(serde_json::Value::as_array)
                {
                    for item in items {
                        if let Some(id) = item.as_str().and_then(normalize_extension_id) {
                            forced.insert(id);
                        }
                    }
                }
            }
            SCHEMA_EXTENSION_SETTINGS => {
                if let Some(map) = parse_extension_settings_object(policy) {
                    for (key, entry) in map {
                        let mode = entry
                            .get("installation_mode")
                            .and_then(serde_json::Value::as_str)
                            .map(str::trim);
                        if mode.is_some_and(|m| m.eq_ignore_ascii_case("force_installed"))
                            && let Some(id) = normalize_extension_id(&key)
                        {
                            forced.insert(id);
                        }
                    }
                }
            }
            SCHEMA_APPS_INSTALL_TYPE => {
                let install_type = policy
                    .value
                    .get("appInstallType")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim);
                if install_type.is_some_and(|t| {
                    t.eq_ignore_ascii_case("FORCED")
                        || t.eq_ignore_ascii_case("FORCED_AND_PIN_TO_TOOLBAR")
                }) && let Some(app_id) = policy.additional_target_keys.get("app_id")
                    && let Some(id) = normalize_extension_id(app_id)
                {
                    forced.insert(id);
                }
            }
            _ => {}
        }
    }
    forced
}

/// Collects all Chrome extension IDs force-installed as mandatory policies in `policies`.
pub fn forced_extensions(policies: &[ResolvedPolicy]) -> BTreeSet<String> {
    let mandatory: Vec<&ResolvedPolicy> = policies
        .iter()
        .filter(|policy| !is_recommended_policy(policy))
        .collect();
    force_installed_extensions(&mandatory)
}

/// Evaluates Chrome browser hardening, ad blocking, Java/plugin restriction, and mandatory
/// policy locking (`ISM-1412`, `ISM-1485`, `ISM-1486`, `ISM-1585`) across all organizational units.
pub fn evaluate(snapshot: &Snapshot, parameters: &Parameters) -> Evaluation {
    let org_units_evaluated = snapshot.org_units.len();
    let mut resolved_policy_count: usize = 0;
    for ou in &snapshot.org_units {
        resolved_policy_count = resolved_policy_count.saturating_add(ou.policies.len());
    }
    let ad_blockers: Option<BTreeSet<String>> =
        parameters.ad_blocker_extension_ids.as_ref().map(|ids| {
            ids.iter()
                .map(String::as_str)
                .filter_map(normalize_extension_id)
                .collect()
        });
    let missing_ad_blocker_setting = ad_blockers.as_ref().is_none_or(BTreeSet::is_empty);
    let missing_required_schemas_setting = parameters.required_policy_schemas.is_none();

    if org_units_evaluated == 0 || resolved_policy_count == 0 {
        return Evaluation {
            outcome: Outcome::InsufficientEvidence,
            org_units_evaluated,
            resolved_policy_count,
            non_compliant_ous: Vec::new(),
            compliant_ous: Vec::new(),
            missing_ad_blocker_setting,
            missing_required_schemas_setting,
        };
    }

    let mut non_compliant_ous = Vec::new();
    let mut compliant_ous = Vec::new();

    for ou in &snapshot.org_units {
        let mut mandatory = Vec::new();
        let mut recommended = Vec::new();
        for policy in &ou.policies {
            if is_recommended_policy(policy) {
                recommended.push(policy);
            } else {
                mandatory.push(policy);
            }
        }

        let mandatory_schema_set: BTreeSet<String> = mandatory
            .iter()
            .map(|policy| policy.policy_schema.clone())
            .collect();
        let forced = force_installed_extensions(&mandatory);

        let mut violations = BTreeSet::new();
        if !is_safe_browsing_enforced(&mandatory) {
            violations.insert(Violation::SafeBrowsingNotEnforced);
        }
        if !is_site_isolation_enforced(&mandatory) {
            violations.insert(Violation::SiteIsolationNotEnforced);
        }
        if !is_intrusive_ads_blocked(&mandatory) {
            violations.insert(Violation::IntrusiveAdsNotBlocked);
        }
        if allows_legacy_plugins(&mandatory) {
            violations.insert(Violation::LegacyPluginsPermitted);
        }
        if !is_extension_blocklist_enforced(&mandatory) {
            violations.insert(Violation::ExtensionBlocklistNotEnforced);
        }
        for rec in &recommended {
            let base = recommended_base_schema(rec);
            if is_enforced_security_schema(&base, parameters.required_policy_schemas.as_ref())
                && !mandatory_schema_set.contains(&base)
            {
                violations.insert(Violation::RecommendedOnlyPolicy(rec.policy_schema.clone()));
            }
        }
        if let Some(approved) = ad_blockers.as_ref().filter(|set| !set.is_empty())
            && !approved.iter().any(|id| forced.contains(id))
        {
            violations.insert(Violation::AdBlockerNotForceInstalled);
        }
        if let Some(required) = &parameters.required_policy_schemas {
            for schema in required {
                let normalized = schema.trim();
                if !mandatory_schema_set.contains(normalized) {
                    violations.insert(Violation::MissingRequiredSchema(normalized.to_owned()));
                }
            }
        }

        if violations.is_empty() {
            compliant_ous.push(ou.org_unit.org_unit_path.clone());
        } else {
            non_compliant_ous.push(OuAssessment {
                org_unit_id: ou.org_unit.org_unit_id.clone(),
                org_unit_path: ou.org_unit.org_unit_path.clone(),
                violations: violations.into_iter().collect(),
                force_installed_extensions: forced.into_iter().collect(),
                mandatory_schemas: mandatory_schema_set.into_iter().collect(),
            });
        }
    }

    let outcome = if !non_compliant_ous.is_empty() {
        Outcome::Failed
    } else if missing_ad_blocker_setting || missing_required_schemas_setting {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };

    Evaluation {
        outcome,
        org_units_evaluated,
        resolved_policy_count,
        non_compliant_ous,
        compliant_ous,
        missing_ad_blocker_setting,
        missing_required_schemas_setting,
    }
}

#[cfg(test)]
mod tests;
