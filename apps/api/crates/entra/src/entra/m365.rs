//! Microsoft 365 posture rules for the Microsoft Entra ID connector (`IAN-565`):
//! 1. `microsoft-entra-id-m365-sharepoint-external-sharing` (`SharePointTenantSettings.Read.All`)
//!
//! Every rule is a pure function over one collected [`Snapshot`] and the workspace's resolved
//! [`M365Settings`]. Each result records its settings and judged inputs so offline replay verifies
//! the exact recorded outcome against the recorded settings without calling Microsoft Graph.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::{
    Config,
    collect::{SharePointDomainRestrictionMode, SharePointSharingCapability, Snapshot},
    constants::{SHAREPOINT_ONLINE_LICENCE, SHAREPOINT_TENANT_SETTINGS},
    source::SourceError,
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome, Provider, RuleIdentity, Target,
        catalog::{CatalogRule, RuleVersion},
        portable::{self, Judge, Judged},
        settle,
    },
    test_settings::{
        self, Control, Kind, Parameter, ParameterInput, RuleParameterInput, RuleParameters,
        Settings, Value as SettingValue,
    },
};

const COLLECTOR_VERSION: &str = "microsoft-graph-collector@1";
const SOURCE: &str = "Microsoft Graph";
const SETTINGS_SOURCE: &str = "Open Compliance test settings";

const fn rule(
    id: &'static str,
    version: &'static str,
    permissions: &'static [&'static str],
    title: &'static str,
    statement: &'static str,
) -> RuleIdentity {
    RuleIdentity {
        id,
        version,
        provider: Provider::Entra,
        permissions,
        check_prefix: id,
        record_addressed: true,
        title,
        statement,
    }
}

pub const M365_SHAREPOINT_EXTERNAL_SHARING: RuleIdentity = rule(
    "microsoft-entra-id-m365-sharepoint-external-sharing",
    "microsoft-entra-id-m365-sharepoint-external-sharing@1",
    &[SHAREPOINT_TENANT_SETTINGS],
    "SharePoint and OneDrive external sharing restricted",
    "Tenant-wide SharePoint and OneDrive external sharing, domain restrictions, and legacy authentication protocol settings satisfy the workspace's configured requirements.",
);

pub const M365_RULES: [RuleIdentity; 1] = [M365_SHAREPOINT_EXTERNAL_SHARING];

pub const CATALOG_M365_SHAREPOINT_EXTERNAL_SHARING: CatalogRule = CatalogRule {
    rule: M365_SHAREPOINT_EXTERNAL_SHARING,
    resource_scope: "Tenant-wide SharePoint and OneDrive sharing settings reported by Microsoft Graph GET /v1.0/admin/sharepoint/settings (excluding OneDrive-only sharing capability, anonymous link expiry, and default link permissions, which are not exposed by Microsoft Graph v1.0 or beta).",
    how_to_fix: "Restrict SharePoint and OneDrive external sharing in the SharePoint admin center (Policies -> Sharing), configure domain allow-list or block-list restrictions if required, disable legacy authentication protocols if required, grant SharePointTenantSettings.Read.All, and configure all three policy settings in this test's Settings section.",
    versions: &[RuleVersion {
        version: M365_SHAREPOINT_EXTERNAL_SHARING.version,
        checks: "Reads GET /v1.0/admin/sharepoint/settings to inspect sharingCapability, sharingDomainRestrictionMode, allowed/blocked sharing domain lists, and isLegacyAuthProtocolsEnabled, along with informational external-resharing, invited-user matching, unmanaged sync restriction, and idle-session sign-out settings. Microsoft Graph v1.0 and beta do not expose OneDriveSharingCapability, anonymous link expiry, or default link permissions.",
        passes_when: "SharePoint tenant settings were read in full, all three operator policy settings are set, sharingCapability is at or stricter than the configured maximum, any required domain restriction mode has at least one configured domain (or external sharing is disabled), and legacy authentication protocols are disabled when required.",
        fails_when: "SharePoint tenant settings were read and all three operator policy settings are set, and sharingCapability is more permissive than the configured maximum (including anonymous guest links), required domain restrictions are absent or have an empty domain list while external sharing is enabled, or legacy authentication protocols are enabled when required disabled.",
        insufficient_when: "SharePointTenantSettings.Read.All was not granted or the tenant lacks a SharePoint Online licence (403/404), the access token was rejected (401), Microsoft Graph rate-limited the request or returned an unreadable payload, any of the three operator policy settings is not set, or Microsoft Graph omitted a required field (sharingDomainRestrictionMode or isLegacyAuthProtocolsEnabled).",
    }],
};

pub const M365_CATALOG: [CatalogRule; 1] = [CATALOG_M365_SHAREPOINT_EXTERNAL_SHARING];

pub const MAX_SHARING_CAPABILITY_OPTIONS: &[&str] = &[
    "disabled",
    "existing-guests-only",
    "authenticated-guests-only",
];

pub const REQUIRED_DOMAIN_RESTRICTION_MODE_OPTIONS: &[&str] =
    &["none", "allow-list", "block-list", "allow-or-block-list"];

/// Validates one `max_sharing_capability` operator choice (ASCII case-insensitive).
pub fn valid_max_sharing_capability(value: &str) -> bool {
    let trimmed = value.trim();
    MAX_SHARING_CAPABILITY_OPTIONS
        .iter()
        .any(|option| option.eq_ignore_ascii_case(trimmed))
}

/// Validates one `required_domain_restriction_mode` operator choice (ASCII case-insensitive).
pub fn valid_domain_restriction_mode(value: &str) -> bool {
    let trimmed = value.trim();
    REQUIRED_DOMAIN_RESTRICTION_MODE_OPTIONS
        .iter()
        .any(|option| option.eq_ignore_ascii_case(trimmed))
}

pub const MAX_SHARING_CAPABILITY: Parameter = Parameter {
    key: "max_sharing_capability",
    label: "Maximum external sharing level",
    description: "Most permissive SharePoint and OneDrive tenant external sharing level permitted (anonymous Anyone links fail under all options).",
    kind: Kind::Label,
    default: None,
    valid_name: valid_max_sharing_capability,
    name_hint: "disabled, existing-guests-only, or authenticated-guests-only",
    ignore_case: true,
};

pub const REQUIRED_DOMAIN_RESTRICTION_MODE: Parameter = Parameter {
    key: "required_domain_restriction_mode",
    label: "Required sharing domain restriction",
    description: "Domain restriction mode required for SharePoint external sharing when external sharing is enabled.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_domain_restriction_mode,
    name_hint: "none, allow-list, block-list, or allow-or-block-list",
    ignore_case: true,
};

pub const REQUIRE_LEGACY_AUTH_DISABLED: Parameter = Parameter {
    key: "require_legacy_auth_disabled",
    label: "Require legacy authentication disabled",
    description: "Whether SharePoint legacy authentication protocols (isLegacyAuthProtocolsEnabled) must be disabled.",
    kind: Kind::Label,
    default: None,
    valid_name: test_settings::valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

pub const M365_PARAMETERS: [RuleParameters; 1] = [RuleParameters {
    rule_id: M365_SHAREPOINT_EXTERNAL_SHARING.id,
    parameters: &[
        MAX_SHARING_CAPABILITY,
        REQUIRED_DOMAIN_RESTRICTION_MODE,
        REQUIRE_LEGACY_AUTH_DISABLED,
    ],
}];

pub const M365_PARAMETER_INPUTS: &[RuleParameterInput] = &[
    RuleParameterInput {
        rule_id: M365_SHAREPOINT_EXTERNAL_SHARING.id,
        key: MAX_SHARING_CAPABILITY.key,
        input: ParameterInput {
            control: Control::Choice,
            bounds: None,
            options: MAX_SHARING_CAPABILITY_OPTIONS,
        },
    },
    RuleParameterInput {
        rule_id: M365_SHAREPOINT_EXTERNAL_SHARING.id,
        key: REQUIRED_DOMAIN_RESTRICTION_MODE.key,
        input: ParameterInput {
            control: Control::Choice,
            bounds: None,
            options: REQUIRED_DOMAIN_RESTRICTION_MODE_OPTIONS,
        },
    },
    RuleParameterInput {
        rule_id: M365_SHAREPOINT_EXTERNAL_SHARING.id,
        key: REQUIRE_LEGACY_AUTH_DISABLED.key,
        input: ParameterInput {
            control: Control::Boolean,
            bounds: None,
            options: &[],
        },
    },
];

pub const M365_JUDGES: [Judge; 1] = [Judge {
    rule_id: M365_SHAREPOINT_EXTERNAL_SHARING.id,
    rule_version: M365_SHAREPOINT_EXTERNAL_SHARING.version,
    judge: judge_sharepoint_sharing,
}];

/// Resolved operator settings for Microsoft 365 rules during one Microsoft Entra ID run.
#[derive(Clone, Debug)]
pub struct M365Settings {
    pub sharepoint_external_sharing: Settings,
}

fn with_normalized(settings: Settings, parameter: &Parameter, value: SettingValue) -> Settings {
    let normalized = parameter.normalized(value);
    settings.with(parameter.key, normalized)
}

impl M365Settings {
    /// All parameters unset, as in a workspace that has not configured Microsoft 365 settings yet.
    pub fn defaults() -> Self {
        Self {
            sharepoint_external_sharing: Settings::defaults(M365_PARAMETERS[0].parameters),
        }
    }

    /// Loads current stored test settings for all Microsoft 365 rules.
    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            sharepoint_external_sharing: test_settings::resolve(
                connection,
                workspace,
                &M365_PARAMETERS[0],
            )
            .await?,
        })
    }

    pub fn with_sharepoint_sharing(
        mut self,
        max_sharing_capability: &str,
        required_domain_restriction_mode: &str,
        require_legacy_auth_disabled: bool,
    ) -> Self {
        self.sharepoint_external_sharing = with_normalized(
            self.sharepoint_external_sharing,
            &MAX_SHARING_CAPABILITY,
            SettingValue::Label {
                label: max_sharing_capability.to_owned(),
            },
        );
        self.sharepoint_external_sharing = with_normalized(
            self.sharepoint_external_sharing,
            &REQUIRED_DOMAIN_RESTRICTION_MODE,
            SettingValue::Label {
                label: required_domain_restriction_mode.to_owned(),
            },
        );
        self.sharepoint_external_sharing = with_normalized(
            self.sharepoint_external_sharing,
            &REQUIRE_LEGACY_AUTH_DISABLED,
            SettingValue::Label {
                label: require_legacy_auth_disabled.to_string(),
            },
        );
        self
    }

    pub fn with_max_sharing_capability(mut self, max_sharing_capability: &str) -> Self {
        self.sharepoint_external_sharing = with_normalized(
            self.sharepoint_external_sharing,
            &MAX_SHARING_CAPABILITY,
            SettingValue::Label {
                label: max_sharing_capability.to_owned(),
            },
        );
        self
    }

    pub fn with_required_domain_restriction_mode(
        mut self,
        required_domain_restriction_mode: &str,
    ) -> Self {
        self.sharepoint_external_sharing = with_normalized(
            self.sharepoint_external_sharing,
            &REQUIRED_DOMAIN_RESTRICTION_MODE,
            SettingValue::Label {
                label: required_domain_restriction_mode.to_owned(),
            },
        );
        self
    }

    pub fn with_require_legacy_auth_disabled(mut self, required: bool) -> Self {
        self.sharepoint_external_sharing = with_normalized(
            self.sharepoint_external_sharing,
            &REQUIRE_LEGACY_AUTH_DISABLED,
            SettingValue::Label {
                label: required.to_string(),
            },
        );
        self
    }
}

pub(crate) fn add_m365_gap(coverage: Coverage, observed: bool, error: SourceError) -> Coverage {
    match error {
        SourceError::Refused => coverage
            .and(observed, CoverageReason::MissingPermission)
            .and(observed, CoverageReason::OutOfLicence),
        SourceError::NotFound => coverage.and(observed, CoverageReason::OutOfLicence),
        SourceError::Unauthorized | SourceError::NoToken | SourceError::Unavailable => {
            coverage.and(observed, CoverageReason::SourceUnavailable)
        }
        SourceError::RateLimited => coverage.and(observed, CoverageReason::RateLimit),
        SourceError::PaginationGap => coverage.and(observed, CoverageReason::PaginationGap),
    }
}

pub(crate) fn read_m365_error_text(error: SourceError, permission: &str, licence: &str) -> String {
    match error {
        SourceError::Refused => format!(
            "Not observed: Microsoft Graph refused the request (403 or licence refusal). Requires {permission} and {licence}."
        ),
        SourceError::NotFound => format!(
            "Not observed: Microsoft Graph returned 404 Not Found. The Microsoft 365 workload ({licence}) is not provisioned or not licensed for this tenant."
        ),
        SourceError::Unauthorized => {
            "Not observed: Microsoft Graph rejected the access token as expired or invalid (401)."
                .to_owned()
        }
        SourceError::NoToken => {
            "Not observed: the app registration had no token, so Microsoft Graph was not asked."
                .to_owned()
        }
        SourceError::RateLimited => {
            "Not observed: Microsoft Graph rate-limited the request (429).".to_owned()
        }
        SourceError::PaginationGap => {
            "Not observed in full: Microsoft Graph pagination stopped before the last page."
                .to_owned()
        }
        SourceError::Unavailable => {
            "Not observed: Microsoft Graph could not be read in full or returned an unexpected payload."
                .to_owned()
        }
    }
}

fn obs(
    key: impl Into<String>,
    label: &str,
    detail: impl Into<String>,
    observed_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Observation {
    Observation {
        key: key.into(),
        label: label.to_owned(),
        detail: detail.into(),
        source: SOURCE.to_owned(),
        observed_at: observed_at.min(finished_at),
    }
}

fn setting_missing_obs(parameter: &Parameter, finished_at: DateTime<Utc>) -> Observation {
    Observation {
        key: format!("setting-missing:{}", parameter.key),
        label: "Setting not set".to_owned(),
        detail: test_settings::missing_setting_detail(parameter),
        source: SETTINGS_SOURCE.to_owned(),
        observed_at: finished_at,
    }
}

fn collection(
    rule: RuleIdentity,
    config: &Config,
    coverage: Coverage,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Collection {
    Collection {
        rule,
        target: Target {
            id: config.tenant_id.clone(),
            name: config.tenant_id.clone(),
        },
        run: CollectionRun {
            requested_scope: vec![config.tenant_id.clone()],
            window_from: None,
            as_of: finished_at,
            collector_version: COLLECTOR_VERSION,
            started_at,
            finished_at,
        },
        coverage,
    }
}

struct OmittedNotice {
    key: &'static str,
    singular: &'static str,
    plural: &'static str,
}

/// Builds a `CheckResult` containing `fixed_facts` plus the longest prefix of `item_facts` whose
/// exported bundle fits within `portable::MAX_BYTES`, appending a summary observation when any
/// per-item observations are omitted.
fn fit_observations(
    workspace: &str,
    build: impl Fn(Vec<Observation>) -> CheckResult,
    fixed_facts: Vec<Observation>,
    item_facts: Vec<Observation>,
    notice: OmittedNotice,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let keeping = |kept: usize| {
        let mut facts = fixed_facts.clone();
        facts.extend(item_facts.iter().take(kept).cloned());
        let omitted = item_facts.len().saturating_sub(kept);
        if omitted > 0 {
            let noun = if omitted == 1 {
                notice.singular
            } else {
                notice.plural
            };
            facts.push(Observation {
                key: notice.key.to_owned(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{omitted} additional {noun} omitted so the record fits in one export."
                ),
                source: SOURCE.to_owned(),
                observed_at: finished_at,
            });
        }
        build(facts)
    };
    let whole = keeping(item_facts.len());
    if item_facts.is_empty() || portable::fits(workspace, &whole) {
        return whole;
    }
    let mut low = 0usize;
    let mut high = item_facts.len();
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if portable::fits(workspace, &keeping(mid)) {
            low = mid;
        } else {
            high = mid;
        }
    }
    keeping(low)
}

// ===========================================================================
// Rule 1: microsoft-entra-id-m365-sharepoint-external-sharing
// ===========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequiredDomainRestrictionMode {
    None,
    AllowList,
    BlockList,
    AllowOrBlockList,
}

impl RequiredDomainRestrictionMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AllowList => "allow-list",
            Self::BlockList => "block-list",
            Self::AllowOrBlockList => "allow-or-block-list",
        }
    }
}

fn parse_max_sharing_capability(settings: &Settings) -> Option<SharePointSharingCapability> {
    let label = settings.label(MAX_SHARING_CAPABILITY.key)?;
    let trimmed = label.trim();
    if trimmed.eq_ignore_ascii_case("disabled") {
        Some(SharePointSharingCapability::Disabled)
    } else if trimmed.eq_ignore_ascii_case("existing-guests-only") {
        Some(SharePointSharingCapability::ExistingExternalUserSharingOnly)
    } else if trimmed.eq_ignore_ascii_case("authenticated-guests-only") {
        Some(SharePointSharingCapability::ExternalUserSharingOnly)
    } else {
        None
    }
}

fn max_sharing_capability_label(capability: SharePointSharingCapability) -> &'static str {
    match capability {
        SharePointSharingCapability::Disabled => "disabled",
        SharePointSharingCapability::ExistingExternalUserSharingOnly => "existing-guests-only",
        SharePointSharingCapability::ExternalUserSharingOnly => "authenticated-guests-only",
        SharePointSharingCapability::ExternalUserAndGuestSharing => "externalUserAndGuestSharing",
    }
}

fn parse_required_domain_restriction_mode(
    settings: &Settings,
) -> Option<RequiredDomainRestrictionMode> {
    let label = settings.label(REQUIRED_DOMAIN_RESTRICTION_MODE.key)?;
    let trimmed = label.trim();
    if trimmed.eq_ignore_ascii_case("none") {
        Some(RequiredDomainRestrictionMode::None)
    } else if trimmed.eq_ignore_ascii_case("allow-list") {
        Some(RequiredDomainRestrictionMode::AllowList)
    } else if trimmed.eq_ignore_ascii_case("block-list") {
        Some(RequiredDomainRestrictionMode::BlockList)
    } else if trimmed.eq_ignore_ascii_case("allow-or-block-list") {
        Some(RequiredDomainRestrictionMode::AllowOrBlockList)
    } else {
        None
    }
}

fn domain_restriction_satisfied(
    required: RequiredDomainRestrictionMode,
    observed: SharePointDomainRestrictionMode,
    allowed_domain_count: usize,
    blocked_domain_count: usize,
) -> bool {
    match required {
        RequiredDomainRestrictionMode::None => true,
        RequiredDomainRestrictionMode::AllowList => {
            observed == SharePointDomainRestrictionMode::AllowList && allowed_domain_count > 0
        }
        RequiredDomainRestrictionMode::BlockList => {
            observed == SharePointDomainRestrictionMode::BlockList && blocked_domain_count > 0
        }
        RequiredDomainRestrictionMode::AllowOrBlockList => {
            (observed == SharePointDomainRestrictionMode::AllowList && allowed_domain_count > 0)
                || (observed == SharePointDomainRestrictionMode::BlockList
                    && blocked_domain_count > 0)
        }
    }
}

fn format_optional_bool(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "true",
        Some(false) => "false",
        None => "not returned by Microsoft Graph",
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SharePointSharingInputs {
    settings_read: bool,
    sharing_capability: Option<SharePointSharingCapability>,
    domain_restriction_mode: Option<SharePointDomainRestrictionMode>,
    allowed_domain_count: usize,
    blocked_domain_count: usize,
    legacy_auth_protocols_enabled: Option<bool>,
}

impl SharePointSharingInputs {
    fn consistent(&self) -> bool {
        if self.settings_read {
            self.sharing_capability.is_some()
        } else {
            self.sharing_capability.is_none()
                && self.domain_restriction_mode.is_none()
                && self.allowed_domain_count == 0
                && self.blocked_domain_count == 0
                && self.legacy_auth_protocols_enabled.is_none()
        }
    }
}

fn sharepoint_sharing_outcome(inputs: &SharePointSharingInputs, settings: &Settings) -> Outcome {
    let (Some(max_capability), Some(required_mode), Some(require_legacy_disabled)) = (
        parse_max_sharing_capability(settings),
        parse_required_domain_restriction_mode(settings),
        test_settings::parse_bool_setting(settings, REQUIRE_LEGACY_AUTH_DISABLED.key),
    ) else {
        return Outcome::InsufficientEvidence;
    };
    if !inputs.settings_read {
        return Outcome::InsufficientEvidence;
    }
    let Some(observed_capability) = inputs.sharing_capability else {
        return Outcome::InsufficientEvidence;
    };

    let mut any_failed = false;
    let mut any_indeterminate = false;

    if observed_capability.rank() > max_capability.rank() {
        any_failed = true;
    }

    if observed_capability != SharePointSharingCapability::Disabled
        && required_mode != RequiredDomainRestrictionMode::None
    {
        match inputs.domain_restriction_mode {
            None => {
                any_indeterminate = true;
            }
            Some(observed_mode) => {
                if !domain_restriction_satisfied(
                    required_mode,
                    observed_mode,
                    inputs.allowed_domain_count,
                    inputs.blocked_domain_count,
                ) {
                    any_failed = true;
                }
            }
        }
    }

    if require_legacy_disabled {
        match inputs.legacy_auth_protocols_enabled {
            Some(true) => any_failed = true,
            None => any_indeterminate = true,
            Some(false) => {}
        }
    }

    if any_failed {
        Outcome::Failed
    } else if any_indeterminate {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

fn judge_sharepoint_sharing(judged: &Judged<'_>) -> Option<Outcome> {
    if !judged.settings.conforms(M365_PARAMETERS[0].parameters) {
        return None;
    }
    let inputs = serde_json::from_value::<SharePointSharingInputs>(judged.judged.clone())
        .ok()
        .filter(SharePointSharingInputs::consistent)?;
    Some(sharepoint_sharing_outcome(&inputs, &judged.settings))
}

fn evaluate_sharepoint_external_sharing(
    snapshot: &Snapshot,
    config: &Config,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let observed_at = snapshot.sharepoint_settings.observed_at;
    let (mut coverage, inputs) = match &snapshot.sharepoint_settings.value {
        Ok(sp) => (
            Coverage::complete(),
            SharePointSharingInputs {
                settings_read: true,
                sharing_capability: Some(sp.sharing_capability),
                domain_restriction_mode: sp.sharing_domain_restriction_mode,
                allowed_domain_count: sp.sharing_allowed_domain_list.len(),
                blocked_domain_count: sp.sharing_blocked_domain_list.len(),
                legacy_auth_protocols_enabled: sp.is_legacy_auth_protocols_enabled,
            },
        ),
        Err(error) => (
            add_m365_gap(Coverage::complete(), false, *error),
            SharePointSharingInputs {
                settings_read: false,
                sharing_capability: None,
                domain_restriction_mode: None,
                allowed_domain_count: 0,
                blocked_domain_count: 0,
                legacy_auth_protocols_enabled: None,
            },
        ),
    };

    let evaluated = sharepoint_sharing_outcome(&inputs, settings);
    let settled = settle(&coverage, evaluated);

    let max_capability = parse_max_sharing_capability(settings);
    let required_mode = parse_required_domain_restriction_mode(settings);
    let require_legacy_disabled =
        test_settings::parse_bool_setting(settings, REQUIRE_LEGACY_AUTH_DISABLED.key);

    let mut fixed_facts = vec![
        obs(
            "endpoint:sharepoint-settings",
            "SharePoint tenant settings endpoint",
            match &snapshot.sharepoint_settings.value {
                Ok(_) => format!(
                    "Read GET /v1.0/admin/sharepoint/settings for tenant {} using {SHAREPOINT_TENANT_SETTINGS}.",
                    config.tenant_id
                ),
                Err(error) => format!(
                    "Tenant {}: {}",
                    config.tenant_id,
                    read_m365_error_text(*error, SHAREPOINT_TENANT_SETTINGS, SHAREPOINT_ONLINE_LICENCE)
                ),
            },
            observed_at,
            finished_at,
        ),
        obs(
            "summary:api-scope-boundary",
            "Microsoft Graph API scope",
            "Microsoft Graph GET /v1.0/admin/sharepoint/settings (and beta) does not expose OneDriveSharingCapability, anonymous link expiry (RequireAnonymousLinksExpireInDays), or default link permissions; this check covers tenant-wide SharePoint and OneDrive settings exposed by that endpoint.",
            observed_at,
            finished_at,
        ),
    ];

    let mut item_facts = Vec::new();
    let mut blocking_settings: Vec<&'static str> = Vec::new();

    if let Ok(sp) = &snapshot.sharepoint_settings.value {
        fixed_facts.push(obs(
            "summary:sharing-capability",
            "External sharing capability",
            format!(
                "sharingCapability: {} (strictness rank {}).",
                sp.sharing_capability.as_graph_str(),
                sp.sharing_capability.rank()
            ),
            observed_at,
            finished_at,
        ));
        fixed_facts.push(obs(
            "summary:domain-restriction-mode",
            "Sharing domain restriction mode",
            format!(
                "sharingDomainRestrictionMode: {}; allowed domains: {}; blocked domains: {}.",
                sp.sharing_domain_restriction_mode.map_or(
                    "not returned by Microsoft Graph",
                    SharePointDomainRestrictionMode::as_graph_str
                ),
                sp.sharing_allowed_domain_list.len(),
                sp.sharing_blocked_domain_list.len()
            ),
            observed_at,
            finished_at,
        ));
        fixed_facts.push(obs(
            "summary:legacy-auth-protocols",
            "Legacy authentication protocols",
            format!(
                "isLegacyAuthProtocolsEnabled: {}.",
                format_optional_bool(sp.is_legacy_auth_protocols_enabled)
            ),
            observed_at,
            finished_at,
        ));
        fixed_facts.push(obs(
            "summary:informational-settings",
            "Additional SharePoint sharing controls",
            format!(
                "isResharingByExternalUsersEnabled: {}; isRequireAcceptingUserToMatchInvitedUserEnabled: {}; isUnmanagedSyncAppForTenantRestricted: {}; idleSessionSignOut.isEnabled: {}.",
                format_optional_bool(sp.is_resharing_by_external_users_enabled),
                format_optional_bool(sp.is_require_accepting_user_to_match_invited_user_enabled),
                format_optional_bool(sp.is_unmanaged_sync_app_for_tenant_restricted),
                format_optional_bool(sp.idle_session_sign_out_enabled)
            ),
            observed_at,
            finished_at,
        ));

        for domain in &sp.sharing_allowed_domain_list {
            item_facts.push(obs(
                format!("allowed-domain:{domain}"),
                "Allowed sharing domain",
                format!("Domain {domain} is listed in sharingAllowedDomainList."),
                observed_at,
                finished_at,
            ));
        }
        for domain in &sp.sharing_blocked_domain_list {
            item_facts.push(obs(
                format!("blocked-domain:{domain}"),
                "Blocked sharing domain",
                format!("Domain {domain} is listed in sharingBlockedDomainList."),
                observed_at,
                finished_at,
            ));
        }

        if coverage.state() != CoverageState::Unknown && settled == Outcome::InsufficientEvidence {
            let mut missing_params: Vec<&Parameter> = Vec::new();
            if max_capability.is_none() {
                missing_params.push(&MAX_SHARING_CAPABILITY);
            }
            if required_mode.is_none() {
                missing_params.push(&REQUIRED_DOMAIN_RESTRICTION_MODE);
            }
            if require_legacy_disabled.is_none() {
                missing_params.push(&REQUIRE_LEGACY_AUTH_DISABLED);
            }
            if !missing_params.is_empty() {
                coverage = coverage.and(true, CoverageReason::SettingNotSet);
                for parameter in missing_params {
                    blocking_settings.push(parameter.key);
                    fixed_facts.push(setting_missing_obs(parameter, finished_at));
                }
            }
        }

        let summary_detail = match (max_capability, required_mode, require_legacy_disabled) {
            (Some(max_cap), Some(req_mode), Some(req_legacy)) => {
                let mut failed_reasons = Vec::new();
                let mut indeterminate_reasons = Vec::new();

                if sp.sharing_capability.rank() > max_cap.rank() {
                    failed_reasons.push(format!(
                        "sharingCapability ({}) is more permissive than configured maximum ({})",
                        sp.sharing_capability.as_graph_str(),
                        max_sharing_capability_label(max_cap)
                    ));
                }

                if sp.sharing_capability != SharePointSharingCapability::Disabled
                    && req_mode != RequiredDomainRestrictionMode::None
                {
                    match sp.sharing_domain_restriction_mode {
                        None => indeterminate_reasons.push(
                            "sharingDomainRestrictionMode was omitted by Microsoft Graph"
                                .to_owned(),
                        ),
                        Some(mode)
                            if !domain_restriction_satisfied(
                                req_mode,
                                mode,
                                sp.sharing_allowed_domain_list.len(),
                                sp.sharing_blocked_domain_list.len(),
                            ) =>
                        {
                            failed_reasons.push(format!(
                                "sharingDomainRestrictionMode ({}) with {} allowed and {} blocked domains does not satisfy required mode ({})",
                                mode.as_graph_str(),
                                sp.sharing_allowed_domain_list.len(),
                                sp.sharing_blocked_domain_list.len(),
                                req_mode.as_str()
                            ));
                        }
                        Some(_) => {}
                    }
                }

                if req_legacy {
                    match sp.is_legacy_auth_protocols_enabled {
                        Some(true) => failed_reasons.push(
                            "isLegacyAuthProtocolsEnabled is true while legacy authentication must be disabled"
                                .to_owned(),
                        ),
                        None => indeterminate_reasons.push(
                            "isLegacyAuthProtocolsEnabled was omitted by Microsoft Graph"
                                .to_owned(),
                        ),
                        Some(false) => {}
                    }
                }

                if !failed_reasons.is_empty() {
                    format!("Failed: {}.", failed_reasons.join("; "))
                } else if !indeterminate_reasons.is_empty() {
                    format!(
                        "Insufficient evidence: {}.",
                        indeterminate_reasons.join("; ")
                    )
                } else {
                    "Passed: SharePoint and OneDrive external sharing capability, domain restrictions, and legacy authentication protocol settings satisfy all configured workspace requirements.".to_owned()
                }
            }
            _ => "Waiting on required operator settings before evaluating SharePoint and OneDrive external sharing.".to_owned(),
        };
        fixed_facts.push(obs(
            "summary:evaluation",
            "Evaluation summary",
            summary_detail,
            observed_at,
            finished_at,
        ));
    }

    let description = match settled {
        Outcome::Passed => {
            "SharePoint and OneDrive external sharing, domain restrictions, and legacy authentication protocol settings satisfy the workspace's requirements."
        }
        Outcome::Failed => {
            "SharePoint and OneDrive external sharing, domain restrictions, or legacy authentication protocol settings violate the workspace's requirements."
        }
        _ => "SharePoint and OneDrive external sharing settings could not be verified in full.",
    };
    let judged_value = serde_json::to_value(&inputs).unwrap_or_default();

    fit_observations(
        &config.workspace,
        |facts| {
            CheckResult::new(
                collection(
                    M365_SHAREPOINT_EXTERNAL_SHARING,
                    config,
                    coverage.clone(),
                    started_at,
                    finished_at,
                ),
                evaluated,
                facts,
                description.to_owned(),
            )
            .with_judged(judged_value.clone())
            .with_settings(settings.clone())
            .with_blocking_settings(blocking_settings.iter().copied())
        },
        fixed_facts,
        item_facts,
        OmittedNotice {
            key: "domains-not-listed",
            singular: "sharing domain entry",
            plural: "sharing domain entries",
        },
        finished_at,
    )
}

/// Evaluates all shipped Microsoft 365 Entra ID rules over one collected tenant snapshot.
pub fn results(
    snapshot: &Snapshot,
    config: &Config,
    settings: &M365Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> [CheckResult; 1] {
    [evaluate_sharepoint_external_sharing(
        snapshot,
        config,
        &settings.sharepoint_external_sharing,
        started_at,
        finished_at,
    )]
}
