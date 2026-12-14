//! Unit, parser, error-classification, observation-trimming, and offline-replay tests for
//! Microsoft 365 checks on the Microsoft Entra ID connector (`IAN-565`). No test calls Microsoft.

use chrono::{Duration, TimeZone, Utc};
use open_compliance_core::canonical_json::hex_lower;
use open_compliance_core::limits::ID_MAX;
use open_compliance_google_workspace::portable::digest as content_digest;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{PRIYA, Recorded, TENANT, config, single_admin_tenant, tenant};
use crate::{
    connector_contract::{CheckResult, CoverageReason, CoverageState, Outcome, portable},
    entra::{
        auth::AuthError,
        collect::{
            self, EffectiveControlState, SecureScoreControlOverride,
            SharePointDomainRestrictionMode, SharePointSharingCapability, float_to_score_millis,
            parse_audit_log_queries, parse_secure_score_profiles, parse_secure_score_response,
            parse_security_alerts, parse_sharepoint_settings,
        },
        constants::{
            SECURITY_ALERT_READ, SECURITY_EVENTS_READ, SHAREPOINT_TENANT_SETTINGS,
            normalize_audit_log_service,
        },
        m365::{
            ALERT_SEVERITIES, AUDIT_ACTIVITY_WINDOW_DAYS, M365_AUDIT_LOG_ACTIVITY, M365_JUDGES,
            M365_PARAMETER_INPUTS, M365_PARAMETERS, M365_RULES, M365_SECURE_SCORE_CONTROLS,
            M365_SECURITY_ALERTS_TRIAGE, M365_SHAREPOINT_EXTERNAL_SHARING, M365Settings,
            MAX_OPEN_ALERT_AGE_HOURS, MAX_SHARING_CAPABILITY, MAX_SNAPSHOT_AGE_DAYS,
            REQUIRE_LEGACY_AUTH_DISABLED, REQUIRED_AUDIT_WORKLOADS, REQUIRED_CONTROL_NAMES,
            REQUIRED_DOMAIN_RESTRICTION_MODE,
        },
        rules::{self, EssentialEightSettings},
        run,
        source::{GRAPH, SourceError},
    },
    test_settings::{self, Bounds, Control, Value as SettingValue},
};

fn fixed_time() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap()
}

fn replay_m365(check: &CheckResult) -> std::io::Result<portable::Verification> {
    replay_m365_in_workspace("northwind", check)
}

fn replay_m365_in_workspace(
    workspace_id: &str,
    check: &CheckResult,
) -> std::io::Result<portable::Verification> {
    let bundle = portable::export(workspace_id, check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let digest = content_digest(&bytes);
    let verified = portable::verify_judged(&bytes[..], &digest, M365_RULES, &M365_JUDGES)?;
    let direct = bundle.replay_judged(M365_RULES, &M365_JUDGES)?;
    assert_eq!(verified, direct);
    Ok(verified)
}

/// Recomputes `bundle.check_id` after mutating `bundle.record` so tamper tests exercise the rule's
/// own `Judge` and invariant checks rather than stopping at the outer SHA-256 check ID.
fn readdress(mut bundle: portable::Bundle, check_prefix: &str) -> portable::Bundle {
    bundle.record.sort_all_objects();
    let hash = Sha256::digest(serde_json::to_vec(&bundle.record).unwrap());
    bundle.check_id = format!("{check_prefix}-{}", hex_lower(hash));
    bundle
}

fn sharepoint_json(
    capability: &str,
    restriction_mode: Option<&str>,
    allowed: &[&str],
    blocked: &[&str],
    legacy_auth: Option<bool>,
) -> Value {
    json!({
        "sharingCapability": capability,
        "sharingDomainRestrictionMode": restriction_mode,
        "sharingAllowedDomainList": allowed,
        "sharingBlockedDomainList": blocked,
        "isLegacyAuthProtocolsEnabled": legacy_auth,
        "isResharingByExternalUsersEnabled": false,
        "isRequireAcceptingUserToMatchInvitedUserEnabled": true,
        "isUnmanagedSyncAppForTenantRestricted": true,
        "idleSessionSignOut": {
            "isEnabled": true,
            "warnAfterInSeconds": 300,
            "signOutAfterInSeconds": 3600
        }
    })
}

async fn run_all_m365(fetch: &Recorded, settings: &M365Settings) -> [CheckResult; 4] {
    let cfg = config(&[PRIYA]);
    let snapshot = collect::snapshot(fetch, &cfg).await;
    let now = fixed_time();
    rules::m365_results(&snapshot, &cfg, settings, now, now)
}

async fn run_sharepoint(fetch: &Recorded, settings: &M365Settings) -> CheckResult {
    let [check, _, _, _] = run_all_m365(fetch, settings).await;
    check
}

async fn run_security_alerts(fetch: &Recorded, settings: &M365Settings) -> CheckResult {
    let [_, check, _, _] = run_all_m365(fetch, settings).await;
    check
}

async fn run_secure_score(fetch: &Recorded, settings: &M365Settings) -> CheckResult {
    let [_, _, check, _] = run_all_m365(fetch, settings).await;
    check
}

async fn run_secure_score_in_workspace(
    fetch: &Recorded,
    workspace_id: &str,
    settings: &M365Settings,
) -> CheckResult {
    let mut cfg = config(&[PRIYA]);
    cfg.workspace = workspace_id.to_owned();
    let snapshot = collect::snapshot(fetch, &cfg).await;
    let now = fixed_time();
    let [_, _, check, _] = rules::m365_results(&snapshot, &cfg, settings, now, now);
    check
}

async fn run_audit_log(fetch: &Recorded, settings: &M365Settings) -> CheckResult {
    let [_, _, _, check] = run_all_m365(fetch, settings).await;
    check
}

#[tokio::test]
async fn restricted_sharepoint_configurations_pass_and_replay_offline() {
    // 1. Completely disabled external sharing passes even when allow-list is required.
    let mut fetch = tenant();
    fetch.set(
        collect::sharepoint_settings_url(),
        Ok(sharepoint_json(
            "disabled",
            Some("none"),
            &[],
            &[],
            Some(false),
        )),
    );
    let strict_settings =
        M365Settings::defaults().with_sharepoint_sharing("disabled", "allow-list", true);
    let check = run_sharepoint(&fetch, &strict_settings).await;
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert!(check.collection().coverage.reasons().is_empty());
    assert!(check.blocking_settings().is_empty());
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Passed);

    // Observations record tenant ID, permission, API scope boundary, and observed fields.
    let endpoint_obs = check
        .observations()
        .iter()
        .find(|item| item.key == "endpoint:sharepoint-settings")
        .expect("missing endpoint observation");
    assert!(endpoint_obs.detail.contains(TENANT));
    assert!(endpoint_obs.detail.contains(SHAREPOINT_TENANT_SETTINGS));
    let scope_obs = check
        .observations()
        .iter()
        .find(|item| item.key == "summary:api-scope-boundary")
        .expect("missing API scope boundary observation");
    assert!(scope_obs.detail.contains("OneDriveSharingCapability"));
    assert!(
        scope_obs
            .detail
            .contains("RequireAnonymousLinksExpireInDays")
    );

    // 2. Existing guests + allow-list with normalized, deduplicated domains passes.
    let mut fetch = tenant();
    fetch.set(
        collect::sharepoint_settings_url(),
        Ok(sharepoint_json(
            "existingExternalUserSharingOnly",
            Some("allowList"),
            &["  Partner.Example  ", "partner.example", "Beta.Example"],
            &[],
            Some(false),
        )),
    );
    let settings = M365Settings::defaults().with_sharepoint_sharing(
        "existing-guests-only",
        "allow-list",
        true,
    );
    let check = run_sharepoint(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::Passed);
    assert!(
        check
            .observations()
            .iter()
            .any(|item| item.key == "allowed-domain:partner.example")
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|item| item.key == "allowed-domain:beta.example")
    );
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Passed);

    // 3. Authenticated guests + block-list with legacy auth check disabled passes even when
    //    isLegacyAuthProtocolsEnabled is true.
    let mut fetch = tenant();
    fetch.set(
        collect::sharepoint_settings_url(),
        Ok(sharepoint_json(
            "externalUserSharingOnly",
            Some("blockList"),
            &[],
            &["competitor.example"],
            Some(true),
        )),
    );
    let block_settings = M365Settings::defaults().with_sharepoint_sharing(
        "authenticated-guests-only",
        "block-list",
        false,
    );
    let check = run_sharepoint(&fetch, &block_settings).await;
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Passed);

    // 4. allow-or-block-list passes with a non-empty blockList.
    let either_settings = M365Settings::defaults().with_sharepoint_sharing(
        "authenticated-guests-only",
        "allow-or-block-list",
        false,
    );
    let check = run_sharepoint(&fetch, &either_settings).await;
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Passed);
}

#[tokio::test]
async fn open_sharepoint_configurations_fail_and_replay_offline() {
    // 1. Anonymous Anyone links fail under ALL three max_sharing_capability options, even if
    //    optional fields are absent.
    let mut fetch = tenant();
    fetch.set(
        collect::sharepoint_settings_url(),
        Ok(json!({ "sharingCapability": "externalUserAndGuestSharing" })),
    );
    for max_option in [
        "disabled",
        "existing-guests-only",
        "authenticated-guests-only",
    ] {
        let settings =
            M365Settings::defaults().with_sharepoint_sharing(max_option, "allow-list", true);
        let check = run_sharepoint(&fetch, &settings).await;
        assert_eq!(check.outcome(), Outcome::Failed, "max={max_option}");
        assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
        assert!(check.blocking_settings().is_empty());
        assert_eq!(
            replay_m365(&check).unwrap().outcome,
            Outcome::Failed,
            "max={max_option}"
        );
    }

    // 2. Domain restriction mode "none" with stale allowed domains fails allow-list / block-list /
    //    allow-or-block-list.
    let mut fetch = tenant();
    fetch.set(
        collect::sharepoint_settings_url(),
        Ok(sharepoint_json(
            "externalUserSharingOnly",
            Some("none"),
            &["stale.example"],
            &[],
            Some(false),
        )),
    );
    for mode in ["allow-list", "block-list", "allow-or-block-list"] {
        let settings = M365Settings::defaults().with_sharepoint_sharing(
            "authenticated-guests-only",
            mode,
            true,
        );
        let check = run_sharepoint(&fetch, &settings).await;
        assert_eq!(check.outcome(), Outcome::Failed, "mode={mode}");
        assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Failed);
    }

    // 3. allowList mode with an empty allowed domain list fails.
    let mut fetch = tenant();
    fetch.set(
        collect::sharepoint_settings_url(),
        Ok(sharepoint_json(
            "externalUserSharingOnly",
            Some("allowList"),
            &[],
            &[],
            Some(false),
        )),
    );
    let settings = M365Settings::defaults().with_sharepoint_sharing(
        "authenticated-guests-only",
        "allow-list",
        true,
    );
    let check = run_sharepoint(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::Failed);
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Failed);

    // 4. Legacy authentication protocols enabled fails when require_legacy_auth_disabled is true.
    let mut fetch = tenant();
    fetch.set(
        collect::sharepoint_settings_url(),
        Ok(sharepoint_json(
            "disabled",
            Some("none"),
            &[],
            &[],
            Some(true),
        )),
    );
    let settings = M365Settings::defaults().with_sharepoint_sharing("disabled", "none", true);
    let check = run_sharepoint(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::Failed);
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Failed);
}

#[tokio::test]
async fn unlicensed_refused_expired_rate_limited_and_unreadable_cases_are_insufficient_evidence() {
    let configured_settings = M365Settings::defaults().with_sharepoint_sharing(
        "authenticated-guests-only",
        "allow-list",
        true,
    );
    let unset_settings = M365Settings::defaults();

    // 1. 404 NotFound (unlicensed/unprovisioned workload): ALWAYS InsufficientEvidence with
    //    OutOfLicence only, NEVER Passed, NEVER SettingNotSet (even when settings are unset).
    for settings in [&configured_settings, &unset_settings] {
        let mut fetch = tenant();
        fetch.set(
            collect::sharepoint_settings_url(),
            Err(SourceError::NotFound),
        );
        let check = run_sharepoint(&fetch, settings).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::OutOfLicence]
        );
        assert!(check.blocking_settings().is_empty());
        assert!(
            check
                .observations()
                .iter()
                .all(|item| !item.key.starts_with("setting-missing:"))
        );
        assert_eq!(
            replay_m365(&check).unwrap().outcome,
            Outcome::InsufficientEvidence
        );
    }

    // 2. 403 Refused (missing permission or licence): MissingPermission + OutOfLicence, NEVER
    //    SettingNotSet, and does NOT affect primary Entra Admin MFA health/coverage.
    let mut fetch = tenant();
    fetch.refuse(collect::sharepoint_settings_url());
    let check = run_sharepoint(&fetch, &unset_settings).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[
            CoverageReason::MissingPermission,
            CoverageReason::OutOfLicence
        ]
    );
    assert!(check.blocking_settings().is_empty());
    let endpoint_detail = &check
        .observations()
        .iter()
        .find(|item| item.key == "endpoint:sharepoint-settings")
        .unwrap()
        .detail;
    assert!(endpoint_detail.contains("SharePointTenantSettings.Read.All"));
    assert!(endpoint_detail.contains("Microsoft 365 plan with SharePoint Online"));
    assert_eq!(
        replay_m365(&check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // Verify isolation: Admin MFA primary check stays Passed and Complete when SharePoint 403s or 404s.
    let cfg = config(&[PRIYA]);
    for sp_err in [SourceError::Refused, SourceError::NotFound] {
        let mut isolated = single_admin_tenant();
        isolated.set(collect::sharepoint_settings_url(), Err(sp_err));
        let all = run::collect_all_with_m365(
            &isolated,
            &cfg,
            &EssentialEightSettings::defaults(),
            &configured_settings,
            None,
        )
        .await
        .unwrap();
        assert_eq!(all.primary.0.outcome(), Outcome::Passed, "{sp_err:?}");
        assert_eq!(
            all.primary.0.collection().coverage.state(),
            CoverageState::Complete,
            "{sp_err:?}"
        );
        assert_eq!(all.additional.len(), 9);
        assert_eq!(
            all.additional[5].collection().rule.id,
            M365_SHAREPOINT_EXTERNAL_SHARING.id
        );
        assert_eq!(all.additional[5].outcome(), Outcome::InsufficientEvidence);
    }

    // 3. 401 Unauthorized (expired/invalid token): SourceUnavailable ONLY, NEVER MissingPermission.
    let mut fetch = tenant();
    fetch.set(
        collect::sharepoint_settings_url(),
        Err(SourceError::Unauthorized),
    );
    let check = run_sharepoint(&fetch, &configured_settings).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        !check
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    assert_eq!(
        replay_m365(&check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // 4. 429 RateLimited: RateLimit.
    let mut fetch = tenant();
    fetch.set(
        collect::sharepoint_settings_url(),
        Err(SourceError::RateLimited),
    );
    let check = run_sharepoint(&fetch, &configured_settings).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::RateLimit]
    );
    assert_eq!(
        replay_m365(&check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // 5. 5xx / transport Unavailable: SourceUnavailable.
    let mut fetch = tenant();
    fetch.set(
        collect::sharepoint_settings_url(),
        Err(SourceError::Unavailable),
    );
    let check = run_sharepoint(&fetch, &configured_settings).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert_eq!(
        replay_m365(&check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn malformed_sharepoint_payloads_reject_strictly_as_unavailable() {
    let invalid_payloads = [
        ("non-object array", json!([])),
        ("non-object string", json!("ok")),
        ("missing sharingCapability", json!({})),
        (
            "null sharingCapability",
            json!({ "sharingCapability": null }),
        ),
        (
            "non-string sharingCapability",
            json!({ "sharingCapability": 1 }),
        ),
        (
            "unknown sharingCapability",
            json!({ "sharingCapability": "unknownFutureValue" }),
        ),
        (
            "unrecognized domain mode",
            json!({
                "sharingCapability": "disabled",
                "sharingDomainRestrictionMode": "unknownFutureValue"
            }),
        ),
        (
            "non-string domain mode",
            json!({
                "sharingCapability": "disabled",
                "sharingDomainRestrictionMode": true
            }),
        ),
        (
            "non-array allowed domains",
            json!({
                "sharingCapability": "externalUserSharingOnly",
                "sharingAllowedDomainList": "partner.example"
            }),
        ),
        (
            "blank allowed domain",
            json!({
                "sharingCapability": "externalUserSharingOnly",
                "sharingDomainRestrictionMode": "allowList",
                "sharingAllowedDomainList": [""]
            }),
        ),
        (
            "whitespace-only allowed domain",
            json!({
                "sharingCapability": "externalUserSharingOnly",
                "sharingDomainRestrictionMode": "allowList",
                "sharingAllowedDomainList": ["partner.example", "   "]
            }),
        ),
        (
            "non-string blocked domain",
            json!({
                "sharingCapability": "externalUserSharingOnly",
                "sharingBlockedDomainList": [42]
            }),
        ),
        (
            "blank blocked domain",
            json!({
                "sharingCapability": "externalUserSharingOnly",
                "sharingBlockedDomainList": ["\t"]
            }),
        ),
        (
            "non-bool legacy auth",
            json!({
                "sharingCapability": "disabled",
                "isLegacyAuthProtocolsEnabled": "false"
            }),
        ),
        (
            "non-bool resharing",
            json!({
                "sharingCapability": "disabled",
                "isResharingByExternalUsersEnabled": 0
            }),
        ),
        (
            "non-bool match invited user",
            json!({
                "sharingCapability": "disabled",
                "isRequireAcceptingUserToMatchInvitedUserEnabled": "true"
            }),
        ),
        (
            "non-bool unmanaged sync",
            json!({
                "sharingCapability": "disabled",
                "isUnmanagedSyncAppForTenantRestricted": []
            }),
        ),
        (
            "non-object idleSessionSignOut",
            json!({
                "sharingCapability": "disabled",
                "idleSessionSignOut": true
            }),
        ),
        (
            "idleSessionSignOut non-bool isEnabled",
            json!({
                "sharingCapability": "disabled",
                "idleSessionSignOut": { "isEnabled": "true" }
            }),
        ),
    ];

    let settings = M365Settings::defaults().with_sharepoint_sharing(
        "authenticated-guests-only",
        "allow-list",
        true,
    );
    for (label, payload) in invalid_payloads {
        assert_eq!(
            parse_sharepoint_settings(&payload),
            Err(SourceError::Unavailable),
            "parser must reject {label}"
        );
        let mut fetch = tenant();
        fetch.set(collect::sharepoint_settings_url(), Ok(payload));
        let check = run_sharepoint(&fetch, &settings).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{label}");
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Unknown,
            "{label}"
        );
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable],
            "{label}"
        );
        assert_eq!(
            replay_m365(&check).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
    }

    // Valid minimal payload with optional fields absent/null parses cleanly and normalizes.
    let parsed = parse_sharepoint_settings(&json!({
        "sharingCapability": "existingExternalUserSharingOnly",
        "sharingDomainRestrictionMode": null,
        "sharingAllowedDomainList": null,
        "sharingBlockedDomainList": null,
        "isLegacyAuthProtocolsEnabled": null,
        "idleSessionSignOut": null
    }))
    .unwrap();
    assert_eq!(
        parsed.sharing_capability,
        SharePointSharingCapability::ExistingExternalUserSharingOnly
    );
    assert_eq!(parsed.sharing_domain_restriction_mode, None);
    assert!(parsed.sharing_allowed_domain_list.is_empty());
    assert!(parsed.sharing_blocked_domain_list.is_empty());
    assert_eq!(parsed.is_legacy_auth_protocols_enabled, None);
    assert_eq!(parsed.idle_session_sign_out_enabled, None);

    // Unconfigured tenants return `idleSessionSignOut` with omitted or `null` `isEnabled`; both
    // parse cleanly as `None` and never break Check #1 evaluation.
    let pass_settings = M365Settings::defaults().with_sharepoint_sharing("disabled", "none", true);
    for (label, idle_obj) in [
        ("empty object", json!({})),
        (
            "null isEnabled",
            json!({
                "isEnabled": null,
                "warnAfterInSeconds": null,
                "signOutAfterInSeconds": null
            }),
        ),
    ] {
        let payload = json!({
            "sharingCapability": "disabled",
            "sharingDomainRestrictionMode": "none",
            "isLegacyAuthProtocolsEnabled": false,
            "idleSessionSignOut": idle_obj
        });
        let parsed = parse_sharepoint_settings(&payload).unwrap();
        assert_eq!(parsed.idle_session_sign_out_enabled, None, "{label}");
        let mut fetch = tenant();
        fetch.set(collect::sharepoint_settings_url(), Ok(payload));
        let check = run_sharepoint(&fetch, &pass_settings).await;
        assert_eq!(check.outcome(), Outcome::Passed, "{label}");
        assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
        assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Passed);
    }

    // When a required field (domain_restriction_mode or legacy_auth) is omitted by Graph and no
    // other field failed, evaluation returns InsufficientEvidence and replays cleanly.
    let mut fetch = tenant();
    fetch.set(
        collect::sharepoint_settings_url(),
        Ok(json!({
            "sharingCapability": "existingExternalUserSharingOnly",
            "sharingDomainRestrictionMode": null,
            "isLegacyAuthProtocolsEnabled": false
        })),
    );
    let check = run_sharepoint(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert!(check.blocking_settings().is_empty());
    assert_eq!(
        replay_m365(&check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    let mut fetch = tenant();
    fetch.set(
        collect::sharepoint_settings_url(),
        Ok(json!({
            "sharingCapability": "disabled",
            "isLegacyAuthProtocolsEnabled": null
        })),
    );
    let check = run_sharepoint(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_m365(&check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn unset_settings_emit_setting_not_set_and_blocking_settings_only_when_readable() {
    let mut fetch = tenant();
    fetch.set(
        collect::sharepoint_settings_url(),
        Ok(sharepoint_json(
            "disabled",
            Some("none"),
            &[],
            &[],
            Some(false),
        )),
    );

    // All three settings unset.
    let all_unset = run_sharepoint(&fetch, &M365Settings::defaults()).await;
    assert_eq!(all_unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        all_unset.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        all_unset.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(
        all_unset.blocking_settings(),
        &[
            "max_sharing_capability",
            "required_domain_restriction_mode",
            "require_legacy_auth_disabled"
        ]
    );
    for key in [
        "setting-missing:max_sharing_capability",
        "setting-missing:required_domain_restriction_mode",
        "setting-missing:require_legacy_auth_disabled",
    ] {
        assert!(
            all_unset.observations().iter().any(|item| item.key == key),
            "missing observation {key}"
        );
    }
    assert_eq!(
        replay_m365(&all_unset).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // Partially configured (only require_legacy_auth_disabled unset).
    let partial_settings = M365Settings::defaults()
        .with_max_sharing_capability("disabled")
        .with_required_domain_restriction_mode("none");
    let one_unset = run_sharepoint(&fetch, &partial_settings).await;
    assert_eq!(one_unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        one_unset.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        one_unset.blocking_settings(),
        &["require_legacy_auth_disabled"]
    );
    assert!(
        one_unset
            .observations()
            .iter()
            .any(|item| item.key == "setting-missing:require_legacy_auth_disabled")
    );
    assert!(
        one_unset
            .observations()
            .iter()
            .all(|item| item.key != "setting-missing:max_sharing_capability")
    );
    assert_eq!(
        replay_m365(&one_unset).unwrap().outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn offline_replay_rejects_tampered_inputs_outcome_settings_and_blocking_settings() {
    let mut fetch = tenant();
    fetch.set(
        collect::sharepoint_settings_url(),
        Ok(sharepoint_json(
            "existingExternalUserSharingOnly",
            Some("allowList"),
            &["partner.example"],
            &[],
            Some(false),
        )),
    );
    let settings = M365Settings::defaults().with_sharepoint_sharing(
        "authenticated-guests-only",
        "allow-list",
        true,
    );
    let passed = run_sharepoint(&fetch, &settings).await;
    assert_eq!(passed.outcome(), Outcome::Passed);
    let base = portable::export("northwind", &passed).unwrap();

    // 1. Raw byte tampering fails SHA-256 digest verification.
    let bytes = serde_json::to_vec(&base).unwrap();
    let digest = content_digest(&bytes);
    let mut corrupted = bytes.clone();
    corrupted.push(b' ');
    assert!(portable::verify_judged(&corrupted[..], &digest, M365_RULES, &M365_JUDGES).is_err());

    // 2. Tampered judged inputs (flip sharingCapability to anonymous) rejected even when readdressed.
    let mut tampered = portable::export("northwind", &passed).unwrap();
    tampered.record["judged"]["sharingCapability"] = json!("externalUserAndGuestSharing");
    let tampered = readdress(tampered, M365_SHAREPOINT_EXTERNAL_SHARING.check_prefix);
    assert!(tampered.replay_judged(M365_RULES, &M365_JUDGES).is_err());

    // 3. Tampered judged consistency (settingsRead=false with populated capability) rejected.
    let mut inconsistent = portable::export("northwind", &passed).unwrap();
    inconsistent.record["judged"]["settingsRead"] = json!(false);
    let inconsistent = readdress(inconsistent, M365_SHAREPOINT_EXTERNAL_SHARING.check_prefix);
    assert!(
        inconsistent
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );

    // 4. Tampered judged unknown field rejected by deny_unknown_fields.
    let mut extra_field = portable::export("northwind", &passed).unwrap();
    extra_field.record["judged"]["extra"] = json!(true);
    let extra_field = readdress(extra_field, M365_SHAREPOINT_EXTERNAL_SHARING.check_prefix);
    assert!(extra_field.replay_judged(M365_RULES, &M365_JUDGES).is_err());

    // 5. Tampered outcome (passed -> failed) rejected.
    let mut flipped_outcome = portable::export("northwind", &passed).unwrap();
    flipped_outcome.record["outcome"] = json!("failed");
    let flipped_outcome = readdress(
        flipped_outcome,
        M365_SHAREPOINT_EXTERNAL_SHARING.check_prefix,
    );
    assert!(
        flipped_outcome
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );

    // 6. Tampered setting value (stricter max_sharing_capability = "disabled" on a passed record)
    //    rejected.
    let mut tampered_setting = portable::export("northwind", &passed).unwrap();
    assert_eq!(
        tampered_setting.record["settings"][0]["key"],
        "max_sharing_capability"
    );
    tampered_setting.record["settings"][0]["value"]["label"] = json!("disabled");
    let tampered_setting = readdress(
        tampered_setting,
        M365_SHAREPOINT_EXTERNAL_SHARING.check_prefix,
    );
    assert!(
        tampered_setting
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );

    // 7. Tampered setting to invalid choice rejected by conforms().
    let mut invalid_setting = portable::export("northwind", &passed).unwrap();
    invalid_setting.record["settings"][0]["value"]["label"] = json!("anyone");
    let invalid_setting = readdress(
        invalid_setting,
        M365_SHAREPOINT_EXTERNAL_SHARING.check_prefix,
    );
    assert!(
        invalid_setting
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );

    // 8. Tampered blockingSettings on a Passed record rejected.
    let mut bogus_blocking = portable::export("northwind", &passed).unwrap();
    bogus_blocking.record["blockingSettings"] = json!(["max_sharing_capability"]);
    let bogus_blocking = readdress(
        bogus_blocking,
        M365_SHAREPOINT_EXTERNAL_SHARING.check_prefix,
    );
    assert!(
        bogus_blocking
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );

    // 9. Tampered blockingSettings on an Unset record (unknown key or empty array) rejected.
    let unset = run_sharepoint(&fetch, &M365Settings::defaults()).await;
    let mut unknown_blocking = portable::export("northwind", &unset).unwrap();
    unknown_blocking.record["blockingSettings"] = json!(["not_a_real_setting"]);
    let unknown_blocking = readdress(
        unknown_blocking,
        M365_SHAREPOINT_EXTERNAL_SHARING.check_prefix,
    );
    assert!(
        unknown_blocking
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );

    let mut empty_blocking = portable::export("northwind", &unset).unwrap();
    empty_blocking.record["blockingSettings"] = json!([]);
    let empty_blocking = readdress(
        empty_blocking,
        M365_SHAREPOINT_EXTERNAL_SHARING.check_prefix,
    );
    assert!(
        empty_blocking
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );

    let mut missing_reason_blocking = portable::export("northwind", &unset).unwrap();
    missing_reason_blocking.record["coverage"] = json!({ "state": "complete", "reasons": [] });
    let missing_reason_blocking = readdress(
        missing_reason_blocking,
        M365_SHAREPOINT_EXTERNAL_SHARING.check_prefix,
    );
    assert!(
        missing_reason_blocking
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );
}

#[tokio::test]
async fn large_domain_lists_trim_within_portable_max_bytes_preserving_fixed_facts() {
    let allowed: Vec<String> = (0..450)
        .map(|index| format!("allowed-partner-organization-{index:04}.example.com"))
        .collect();
    let blocked: Vec<String> = (0..150)
        .map(|index| format!("blocked-external-organization-{index:04}.example.com"))
        .collect();
    let mut fetch = tenant();
    fetch.set(
        collect::sharepoint_settings_url(),
        Ok(json!({
            "sharingCapability": "existingExternalUserSharingOnly",
            "sharingDomainRestrictionMode": "allowList",
            "sharingAllowedDomainList": allowed,
            "sharingBlockedDomainList": blocked,
            "isLegacyAuthProtocolsEnabled": false
        })),
    );
    let settings = M365Settings::defaults().with_sharepoint_sharing(
        "authenticated-guests-only",
        "allow-list",
        true,
    );
    let check = run_sharepoint(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::Passed);

    let bundle = portable::export("northwind", &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    assert!(
        bytes.len() <= portable::MAX_BYTES,
        "exported bundle ({} bytes) exceeded portable::MAX_BYTES ({})",
        bytes.len(),
        portable::MAX_BYTES
    );

    // Every mandatory fixed fact stays intact, and omitted notice records trimmed domains.
    for key in [
        "endpoint:sharepoint-settings",
        "summary:api-scope-boundary",
        "summary:sharing-capability",
        "summary:domain-restriction-mode",
        "summary:legacy-auth-protocols",
        "summary:informational-settings",
        "summary:evaluation",
        "domains-not-listed",
    ] {
        assert!(
            check.observations().iter().any(|item| item.key == key),
            "fixed or omitted-notice observation {key} missing after trimming"
        );
    }
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Passed);

    // Zero credentials or secrets appear in the exported record.
    let serialized = String::from_utf8(bytes).unwrap();
    for secret in [
        "open-compliance-entra-secret",
        "PRIVATE KEY",
        "Bearer ",
        "client_secret",
    ] {
        assert!(
            !serialized.contains(secret),
            "exported record leaked sensitive marker {secret}"
        );
    }
}

#[test]
fn m365_parameter_validators_and_inputs_match_contract() {
    assert_eq!(M365_PARAMETERS.len(), 4);
    assert_eq!(M365_PARAMETER_INPUTS.len(), 8);
    assert_eq!(M365_PARAMETER_INPUTS[0].input.control, Control::Choice);
    assert_eq!(M365_PARAMETER_INPUTS[1].input.control, Control::Choice);
    assert_eq!(M365_PARAMETER_INPUTS[2].input.control, Control::Boolean);
    assert_eq!(M365_PARAMETER_INPUTS[3].input.control, Control::MultiChoice);
    assert_eq!(M365_PARAMETER_INPUTS[4].input.control, Control::Hours);
    assert_eq!(
        M365_PARAMETER_INPUTS[4].input.bounds,
        Some(Bounds {
            min: 1,
            max: Some(u32::MAX),
        })
    );
    assert_eq!(M365_PARAMETER_INPUTS[5].input.control, Control::Days);
    assert_eq!(
        M365_PARAMETER_INPUTS[5].input.bounds,
        Some(Bounds {
            min: 1,
            max: Some(u32::from(test_settings::MAX_DAYS)),
        })
    );
    assert_eq!(M365_PARAMETER_INPUTS[6].input.control, Control::MultiChoice);
    assert_eq!(M365_PARAMETER_INPUTS[7].input.control, Control::Days);
    assert_eq!(
        M365_PARAMETER_INPUTS[7].input.bounds,
        Some(Bounds {
            min: 1,
            max: Some(u32::from(test_settings::MAX_DAYS)),
        })
    );

    for valid in [
        "disabled",
        "DISABLED",
        "existing-guests-only",
        "authenticated-guests-only",
    ] {
        assert!(MAX_SHARING_CAPABILITY.accepts(&SettingValue::Label {
            label: valid.to_owned(),
        }));
    }
    for invalid in ["", "invalid", "externalUserAndGuestSharing", "anyone"] {
        assert!(!MAX_SHARING_CAPABILITY.accepts(&SettingValue::Label {
            label: invalid.to_owned(),
        }));
    }

    for valid in [
        "none",
        "allow-list",
        "Allow-List",
        "block-list",
        "allow-or-block-list",
    ] {
        assert!(
            REQUIRED_DOMAIN_RESTRICTION_MODE.accepts(&SettingValue::Label {
                label: valid.to_owned(),
            })
        );
    }
    for invalid in ["", "invalid", "allowList", "blockList"] {
        assert!(
            !REQUIRED_DOMAIN_RESTRICTION_MODE.accepts(&SettingValue::Label {
                label: invalid.to_owned(),
            })
        );
    }

    for valid in ["true", "TRUE", "false", "False"] {
        assert!(REQUIRE_LEGACY_AUTH_DISABLED.accepts(&SettingValue::Label {
            label: valid.to_owned(),
        }));
    }
    for invalid in ["", "maybe", "1", "0"] {
        assert!(!REQUIRE_LEGACY_AUTH_DISABLED.accepts(&SettingValue::Label {
            label: invalid.to_owned(),
        }));
    }

    // Rule 2 parameters
    for valid in ["high", "HIGH", "medium", "low", "informational"] {
        assert!(ALERT_SEVERITIES.accepts(&SettingValue::Names {
            names: vec![valid.to_owned()],
        }));
    }
    for invalid in ["", "invalid", "critical", "unknown"] {
        assert!(!ALERT_SEVERITIES.accepts(&SettingValue::Names {
            names: vec![invalid.to_owned()],
        }));
    }
    let max_hours_str = u32::MAX.to_string();
    for valid in ["1", "24", max_hours_str.as_str()] {
        assert!(MAX_OPEN_ALERT_AGE_HOURS.accepts(&SettingValue::Label {
            label: valid.to_owned(),
        }));
    }
    for invalid in ["", "0", "01", "-1", "1.5", "4294967296"] {
        assert!(!MAX_OPEN_ALERT_AGE_HOURS.accepts(&SettingValue::Label {
            label: invalid.to_owned(),
        }));
    }

    // Rule 3 parameters (including >128-char control ID proving no invented cap)
    let long_control_id = "c".repeat(200);
    for valid in ["mfa_admin", "AAD.MFA-v2", long_control_id.as_str()] {
        assert!(REQUIRED_CONTROL_NAMES.accepts(&SettingValue::Names {
            names: vec![valid.to_owned()],
        }));
    }
    for invalid in ["", "mfa admin", "mfa/admin", "mfa\nadmin", "mfa@1"] {
        assert!(!REQUIRED_CONTROL_NAMES.accepts(&SettingValue::Names {
            names: vec![invalid.to_owned()],
        }));
    }
    assert!(MAX_SNAPSHOT_AGE_DAYS.accepts(&SettingValue::Days { days: 1 }));
    assert!(MAX_SNAPSHOT_AGE_DAYS.accepts(&SettingValue::Days {
        days: test_settings::MAX_DAYS,
    }));
    assert!(!MAX_SNAPSHOT_AGE_DAYS.accepts(&SettingValue::Days { days: 0 }));

    // Rule 4 parameters
    for valid in ["exchange", "SHAREPOINT", "OneDrive", "entra"] {
        assert!(REQUIRED_AUDIT_WORKLOADS.accepts(&SettingValue::Names {
            names: vec![valid.to_owned()],
        }));
    }
    for invalid in ["", "invalid", "teams", "exchangeonline"] {
        assert!(!REQUIRED_AUDIT_WORKLOADS.accepts(&SettingValue::Names {
            names: vec![invalid.to_owned()],
        }));
    }
    assert!(AUDIT_ACTIVITY_WINDOW_DAYS.accepts(&SettingValue::Days { days: 1 }));
    assert!(AUDIT_ACTIVITY_WINDOW_DAYS.accepts(&SettingValue::Days {
        days: test_settings::MAX_DAYS,
    }));
    assert!(!AUDIT_ACTIVITY_WINDOW_DAYS.accepts(&SettingValue::Days { days: 0 }));
}

#[test]
fn run_unread_all_with_m365_preserves_legacy_count_and_isolates_auth_refusal() {
    let cfg = config(&[PRIYA]);
    let e8 = EssentialEightSettings::defaults();
    let m365 = M365Settings::defaults();

    // Legacy unread_all stays strictly 5 additional (6 total).
    let legacy = run::unread_all(&cfg, &e8, AuthError::Refused);
    assert_eq!(legacy.additional.len(), 5);

    // M365-inclusive unread_all_with_m365 returns 9 additional (10 total: 1 primary + 5 E8 + 4 M365).
    let with_m365 = run::unread_all_with_m365(&cfg, &e8, &m365, AuthError::Refused);
    assert_eq!(with_m365.additional.len(), 9);
    for (offset, rule) in M365_RULES.iter().enumerate() {
        let check = &with_m365.additional[5 + offset];
        assert_eq!(check.collection().rule.id, rule.id);
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable]
        );
        assert!(check.blocking_settings().is_empty());
        assert_eq!(
            replay_m365(check).unwrap().outcome,
            Outcome::InsufficientEvidence
        );
    }

    // Verify SharePointDomainRestrictionMode serde round-trip matches Graph camelCase names.
    assert_eq!(
        serde_json::to_string(&SharePointDomainRestrictionMode::AllowList).unwrap(),
        "\"allowList\""
    );
    assert_eq!(
        serde_json::to_string(&SharePointSharingCapability::ExternalUserAndGuestSharing).unwrap(),
        "\"externalUserAndGuestSharing\""
    );
}

// ===========================================================================
// Rule 2 Tests: microsoft-entra-id-m365-security-alerts-triage
// ===========================================================================

fn alert_json(id: &str, severity: &str, status: &str, created_at: &str) -> Value {
    json!({
        "id": id,
        "title": format!("Alert {id}"),
        "severity": severity,
        "status": status,
        "serviceSource": "microsoftDefenderForIdentity",
        "createdDateTime": created_at,
        "lastUpdateDateTime": created_at,
        "assignedTo": "secops@northwind.example"
    })
}

#[tokio::test]
async fn security_alerts_pass_fail_u32_max_hours_and_partial_pagination_semantics() {
    let now = fixed_time();
    let settings = M365Settings::defaults().with_security_alerts_triage(&["high", "medium"], 24);

    // 1. Zero open alerts passes and replays offline.
    let mut fetch = tenant();
    fetch.set(
        collect::security_alerts_v2_url(),
        Ok(json!({ "value": [] })),
    );
    let check = run_security_alerts(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert!(check.blocking_settings().is_empty());
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Passed);

    // 2. Active in-scope alert at exact 24h0m0s0ns boundary passes; overdue out-of-scope (`low`)
    //    alert and old `resolved` alert do not fail; duplicate lowercase IDs dedup cleanly across
    //    pages.
    let exact_24h = (now - Duration::hours(24)).to_rfc3339();
    let very_old = (now - Duration::days(30)).to_rfc3339();
    let page2_url = format!("{GRAPH}/security/alerts_v2?$skiptoken=page2");
    let mut fetch = tenant();
    fetch.set(
        collect::security_alerts_v2_url(),
        Ok(json!({
            "value": [
                alert_json("Alert-Exact", "high", "inProgress", &exact_24h),
                alert_json("alert-low-old", "low", "new", &very_old)
            ],
            "@odata.nextLink": page2_url
        })),
    );
    fetch.set(
        page2_url,
        Ok(json!({
            "value": [
                // Duplicate ID (different case) deduplicated; resolved alert with unknown severity
                // enters resolved bucket, not unclassified.
                alert_json("alert-exact", "high", "inProgress", &exact_24h),
                alert_json("alert-resolved", "unknown", "resolved", &very_old)
            ]
        })),
    );
    let check = run_security_alerts(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Passed);

    // 3. Active in-scope alert older than 24h by 1 nanosecond fails (even alongside unclassified
    //    and corrupt alerts — overdue in-scope alerts checked FIRST).
    let overdue_1ns = (now - Duration::hours(24) - Duration::nanoseconds(1)).to_rfc3339();
    let mut fetch = tenant();
    fetch.set(
        collect::security_alerts_v2_url(),
        Ok(json!({
            "value": [
                alert_json("alert-overdue-1ns", "high", "new", &overdue_1ns),
                alert_json("alert-unclass", "unknownFutureValue", "new", &exact_24h),
                alert_json("alert-corrupt-ts", "medium", "new", "not-a-timestamp")
            ]
        })),
    );
    let check = run_security_alerts(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::Failed);
    assert!(check.blocking_settings().is_empty());
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Failed);

    // 4. Overflow-safe u32::MAX hours SLA: 50-year-old alert does NOT panic and passes cleanly.
    let ancient = Utc
        .with_ymd_and_hms(1976, 1, 1, 0, 0, 0)
        .unwrap()
        .to_rfc3339();
    let max_hours_settings =
        M365Settings::defaults().with_security_alerts_triage(&["high"], u32::MAX);
    let mut fetch = tenant();
    fetch.set(
        collect::security_alerts_v2_url(),
        Ok(json!({ "value": [alert_json("alert-ancient", "high", "new", &ancient)] })),
    );
    let check = run_security_alerts(&fetch, &max_hours_settings).await;
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Passed);

    // 5. Partial pagination with an observed overdue in-scope alert STILL fails (`Failed` over
    //    `Partial([PaginationGap])`), whereas partial pagination with only fresh alerts stays
    //    `InsufficientEvidence`.
    let mut fetch = tenant();
    fetch.set(
        collect::security_alerts_v2_url(),
        Ok(json!({
            "value": [alert_json("alert-partial-overdue", "high", "new", &very_old)],
            "@odata.nextLink": "https://evil.example/v1.0/security/alerts_v2"
        })),
    );
    let check = run_security_alerts(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::Failed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::PaginationGap]
    );
    assert!(check.blocking_settings().is_empty());
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Failed);

    let mut fetch = tenant();
    fetch.set(
        collect::security_alerts_v2_url(),
        Ok(json!({
            "value": [alert_json("alert-partial-fresh", "high", "new", &exact_24h)],
            "@odata.nextLink": "https://evil.example/v1.0/security/alerts_v2"
        })),
    );
    let check = run_security_alerts(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::PaginationGap]
    );
    assert_eq!(
        replay_m365(&check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn security_alerts_unclassified_corrupt_unlicensed_unset_state_none_and_tamper_cases() {
    let now = fixed_time();
    let fresh = (now - Duration::hours(1)).to_rfc3339();
    let future = (now + Duration::hours(2)).to_rfc3339();
    let settings = M365Settings::defaults().with_security_alerts_triage(&["high"], 24);

    // 1. All 5 Graph alertStatus values + unclassified / corrupt-timestamp fail-closed cases.
    for (label, item) in [
        (
            "status unknown",
            alert_json("a1", "high", "unknown", &fresh),
        ),
        (
            "status unknownFutureValue",
            alert_json("a2", "high", "unknownFutureValue", &fresh),
        ),
        (
            "severity unknown",
            alert_json("a3", "unknown", "new", &fresh),
        ),
        (
            "severity unknownFutureValue",
            alert_json("a4", "unknownFutureValue", "inProgress", &fresh),
        ),
        (
            "future createdDateTime",
            alert_json("a5", "high", "new", &future),
        ),
        (
            "missing createdDateTime",
            json!({ "id": "a6", "severity": "high", "status": "new" }),
        ),
        (
            "unparseable createdDateTime",
            alert_json("a7", "high", "new", "invalid-date"),
        ),
    ] {
        let mut fetch = tenant();
        fetch.set(
            collect::security_alerts_v2_url(),
            Ok(json!({ "value": [item] })),
        );
        let check = run_security_alerts(&fetch, &settings).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{label}");
        assert_eq!(
            replay_m365(&check).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
    }

    // Non-string status/severity/id rejected by parser as Unavailable.
    for bad in [
        json!({ "id": 123, "severity": "high", "status": "new" }),
        json!({ "id": "a1", "severity": 4, "status": "new" }),
        json!({ "id": "a1", "severity": "high", "status": true }),
    ] {
        assert_eq!(parse_security_alerts(&[bad]), Err(SourceError::Unavailable));
    }

    // 2. Unlicensed (404), refused (403), expired (401): Unknown suppresses SettingNotSet even when
    //    settings are unset.
    for (err, expected_reasons) in [
        (SourceError::NotFound, &[CoverageReason::OutOfLicence][..]),
        (
            SourceError::Refused,
            &[
                CoverageReason::MissingPermission,
                CoverageReason::OutOfLicence,
            ][..],
        ),
        (
            SourceError::Unauthorized,
            &[CoverageReason::SourceUnavailable][..],
        ),
    ] {
        let mut fetch = tenant();
        fetch.set(collect::security_alerts_v2_url(), Err(err));
        let check = run_security_alerts(&fetch, &M365Settings::defaults()).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{err:?}");
        assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
        assert_eq!(check.collection().coverage.reasons(), expected_reasons);
        assert!(check.blocking_settings().is_empty());
        assert!(
            check
                .observations()
                .iter()
                .all(|obs| !obs.key.starts_with("setting-missing:"))
        );
        if err == SourceError::Refused {
            let detail = &check
                .observations()
                .iter()
                .find(|obs| obs.key == "endpoint:security-alerts-v2")
                .unwrap()
                .detail;
            assert!(detail.contains(SECURITY_ALERT_READ));
        }
        assert_eq!(
            replay_m365(&check).unwrap().outcome,
            Outcome::InsufficientEvidence
        );
    }

    // 3. Both State::Unset and confirmed-empty State::None emit SettingNotSet + blocking_settings
    //    when readable.
    let mut fetch = tenant();
    fetch.set(
        collect::security_alerts_v2_url(),
        Ok(json!({ "value": [] })),
    );
    let state_none = M365Settings::defaults().with_security_alerts_triage(&[], 24);
    let check = run_security_alerts(&fetch, &state_none).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(check.blocking_settings(), &["alert_severities"]);
    assert_eq!(
        replay_m365(&check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // 4. Bundle trimming for 450 alerts stays <= portable::MAX_BYTES preserving fixed_facts.
    let many_alerts: Vec<Value> = (0..450)
        .map(|idx| {
            alert_json(
                &format!("alert-bulk-{idx:04}"),
                "high",
                "inProgress",
                &fresh,
            )
        })
        .collect();
    let mut fetch = tenant();
    fetch.set(
        collect::security_alerts_v2_url(),
        Ok(json!({ "value": many_alerts })),
    );
    let trimmed = run_security_alerts(&fetch, &settings).await;
    assert_eq!(trimmed.outcome(), Outcome::Passed);
    let bundle = portable::export("northwind", &trimmed).unwrap();
    assert!(serde_json::to_vec(&bundle).unwrap().len() <= portable::MAX_BYTES);
    for key in [
        "endpoint:security-alerts-v2",
        "summary:alerts-counts",
        "summary:evaluation",
        "alerts-not-listed",
    ] {
        assert!(
            trimmed.observations().iter().any(|item| item.key == key),
            "missing fixed or omitted notice {key}"
        );
    }
    assert_eq!(replay_m365(&trimmed).unwrap().outcome, Outcome::Passed);

    // 5. Offline tamper rejection: inconsistent totalAlerts, flipped outcome, tampered settings.
    let mut bad_total = portable::export("northwind", &trimmed).unwrap();
    bad_total.record["judged"]["totalAlerts"] = json!(999);
    let bad_total = readdress(bad_total, M365_SECURITY_ALERTS_TRIAGE.check_prefix);
    assert!(bad_total.replay_judged(M365_RULES, &M365_JUDGES).is_err());

    let mut flipped = portable::export("northwind", &trimmed).unwrap();
    flipped.record["outcome"] = json!("failed");
    let flipped = readdress(flipped, M365_SECURITY_ALERTS_TRIAGE.check_prefix);
    assert!(flipped.replay_judged(M365_RULES, &M365_JUDGES).is_err());

    // Single-alert bucket (`openCount == 1`) with distinct oldest != newest timestamps rejected.
    let mut single_fetch = tenant();
    single_fetch.set(
        collect::security_alerts_v2_url(),
        Ok(json!({ "value": [alert_json("alert-single", "high", "new", &fresh)] })),
    );
    let single_passed = run_security_alerts(&single_fetch, &settings).await;
    assert_eq!(single_passed.outcome(), Outcome::Passed);
    let mut split_single = portable::export("northwind", &single_passed).unwrap();
    split_single.record["judged"]["activeBySeverity"][0]["oldestOpenCreatedAt"] =
        json!((now - Duration::hours(48)).to_rfc3339());
    split_single.record["outcome"] = json!("failed");
    let split_single = readdress(split_single, M365_SECURITY_ALERTS_TRIAGE.check_prefix);
    assert!(
        split_single
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );
}

// ===========================================================================
// Rule 3 Tests: microsoft-entra-id-m365-secure-score-controls
// ===========================================================================

fn secure_score_json(created_at: &str, control_scores: Value) -> Value {
    json!({
        "value": [{
            "createdDateTime": created_at,
            "enabledServices": ["HasExchange", "HasSharePoint"],
            "controlScores": control_scores
        }]
    })
}

#[tokio::test]
async fn secure_score_ieee754_rounding_pass_fail_unlicensed_stale_and_edge_cases() {
    // 1. IEEE-754 thousandths conversion never truncates 0.29 * 1000.0 -> 289 and rejects invalid.
    assert_eq!(float_to_score_millis(0.29), Some(290));
    assert_eq!(float_to_score_millis(0.0), Some(0));
    assert_eq!(float_to_score_millis(10.0), Some(10_000));
    assert_eq!(
        float_to_score_millis(1_000_000_000.0),
        Some(1_000_000_000_000)
    );
    assert_eq!(float_to_score_millis(-0.001), None);
    assert_eq!(float_to_score_millis(1_000_000_000.001), None);
    assert_eq!(float_to_score_millis(f64::NAN), None);
    assert_eq!(float_to_score_millis(f64::INFINITY), None);
    assert_eq!(float_to_score_millis(f64::NEG_INFINITY), None);

    let now = fixed_time();
    let exact_7d = (now - Duration::days(7)).to_rfc3339();
    let stale_7d_1ns = (now - Duration::days(7) - Duration::nanoseconds(1)).to_rfc3339();
    let future = (now + Duration::hours(1)).to_rfc3339();
    let settings =
        M365Settings::defaults().with_secure_score_controls(&["MFA_Admin", "Spf_Record"], 7);

    // 2. Pass case: case-insensitive matching, IEEE-754 0.29 == 0.29, exact 7-day boundary.
    let mut fetch = tenant();
    fetch.set(
        collect::secure_scores_latest_url(),
        Ok(secure_score_json(
            &exact_7d,
            json!([
                { "controlName": "mfa_admin", "score": 10.0, "controlCategory": "Identity" },
                { "controlName": "SPF_RECORD", "score": 0.29, "controlCategory": "Apps" }
            ]),
        )),
    );
    fetch.set(
        collect::secure_score_control_profiles_url(),
        Ok(json!({
            "value": [
                { "id": "MFA_ADMIN", "title": "Admin MFA", "service": "AzureAD", "maxScore": 10.0, "deprecated": false },
                { "id": "spf_record", "title": "SPF policy", "service": "EXO", "maxScore": 0.29, "deprecated": false }
            ]
        })),
    );
    let check = run_secure_score(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Passed);

    // 3. Fail case: score_millis < max_score_millis (0.28 < 0.29).
    let mut fetch = tenant();
    fetch.set(
        collect::secure_scores_latest_url(),
        Ok(secure_score_json(
            &exact_7d,
            json!([
                { "controlName": "mfa_admin", "score": 10.0 },
                { "controlName": "spf_record", "score": 0.28 }
            ]),
        )),
    );
    fetch.set(
        collect::secure_score_control_profiles_url(),
        Ok(json!({
            "value": [
                { "id": "mfa_admin", "maxScore": 10.0, "deprecated": false },
                { "id": "spf_record", "maxScore": 0.29, "deprecated": false }
            ]
        })),
    );
    let check = run_secure_score(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::Failed);
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Failed);

    // 4. Empty secureScores (`200 OK { "value": [] }`) maps deterministically to OutOfLicence and
    //    NEVER passes.
    let mut fetch = tenant();
    fetch.set(
        collect::secure_scores_latest_url(),
        Ok(json!({ "value": [] })),
    );
    fetch.set(
        collect::secure_score_control_profiles_url(),
        Ok(json!({ "value": [] })),
    );
    let check = run_secure_score(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert!(
        check
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    assert_eq!(
        replay_m365(&check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // 5. Stale snapshot (7d + 1ns) and future snapshot -> InsufficientEvidence (never Passed/Failed).
    for (label, ts) in [("stale", &stale_7d_1ns), ("future", &future)] {
        let mut fetch = tenant();
        fetch.set(
            collect::secure_scores_latest_url(),
            Ok(secure_score_json(
                ts,
                json!([
                    { "controlName": "mfa_admin", "score": 0.0 },
                    { "controlName": "spf_record", "score": 0.0 }
                ]),
            )),
        );
        fetch.set(
            collect::secure_score_control_profiles_url(),
            Ok(json!({
                "value": [
                    { "id": "mfa_admin", "maxScore": 10.0, "deprecated": false },
                    { "id": "spf_record", "maxScore": 0.29, "deprecated": false }
                ]
            })),
        );
        let check = run_secure_score(&fetch, &settings).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{label}");
        assert_eq!(
            replay_m365(&check).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
    }

    // 6. Missing, deprecated, maxScore == 0, negative score, and duplicate conflicting controls ->
    //    InsufficientEvidence (NEVER Passed).
    let edge_cases = [
        (
            "missing required control",
            json!([{ "controlName": "mfa_admin", "score": 10.0 }]),
            json!([{ "id": "mfa_admin", "maxScore": 10.0, "deprecated": false }]),
        ),
        (
            "deprecated control",
            json!([
                { "controlName": "mfa_admin", "score": 10.0 },
                { "controlName": "spf_record", "score": 5.0 }
            ]),
            json!([
                { "id": "mfa_admin", "maxScore": 10.0, "deprecated": false },
                { "id": "spf_record", "maxScore": 5.0, "deprecated": true }
            ]),
        ),
        (
            "zero maxScore",
            json!([
                { "controlName": "mfa_admin", "score": 10.0 },
                { "controlName": "spf_record", "score": 0.0 }
            ]),
            json!([
                { "id": "mfa_admin", "maxScore": 10.0, "deprecated": false },
                { "id": "spf_record", "maxScore": 0.0, "deprecated": false }
            ]),
        ),
        (
            "negative corrupt score",
            json!([
                { "controlName": "mfa_admin", "score": 10.0 },
                { "controlName": "spf_record", "score": -1.0 }
            ]),
            json!([
                { "id": "mfa_admin", "maxScore": 10.0, "deprecated": false },
                { "id": "spf_record", "maxScore": 5.0, "deprecated": false }
            ]),
        ),
        (
            "duplicate conflicting controlName",
            json!([
                { "controlName": "mfa_admin", "score": 10.0 },
                { "controlName": "MFA_ADMIN", "score": 5.0 },
                { "controlName": "spf_record", "score": 5.0 }
            ]),
            json!([
                { "id": "mfa_admin", "maxScore": 10.0, "deprecated": false },
                { "id": "spf_record", "maxScore": 5.0, "deprecated": false }
            ]),
        ),
        (
            "duplicate conflicting profile id",
            json!([
                { "controlName": "mfa_admin", "score": 10.0 },
                { "controlName": "spf_record", "score": 5.0 }
            ]),
            json!([
                { "id": "mfa_admin", "maxScore": 10.0, "deprecated": false },
                { "id": "MFA_ADMIN", "maxScore": 8.0, "deprecated": false },
                { "id": "spf_record", "maxScore": 5.0, "deprecated": false }
            ]),
        ),
    ];
    for (label, scores, profiles) in edge_cases {
        let mut fetch = tenant();
        fetch.set(
            collect::secure_scores_latest_url(),
            Ok(secure_score_json(&exact_7d, scores)),
        );
        fetch.set(
            collect::secure_score_control_profiles_url(),
            Ok(json!({ "value": profiles })),
        );
        let check = run_secure_score(&fetch, &settings).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{label}");
        assert_eq!(
            replay_m365(&check).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
    }

    // Parser rejects malformed responses.
    assert_eq!(
        parse_secure_score_response(&json!({})),
        Err(SourceError::Unavailable)
    );
    assert_eq!(
        parse_secure_score_profiles(&[json!({ "id": "" })]),
        Err(SourceError::Unavailable)
    );
}

#[tokio::test]
async fn secure_score_unlicensed_state_none_trimming_and_tamper_rejection() {
    let now = fixed_time();
    let fresh = (now - Duration::hours(2)).to_rfc3339();

    // 1. Both endpoints 403/404 -> CoverageState::Unknown suppresses SettingNotSet even when unset.
    for (err, expected) in [
        (SourceError::NotFound, &[CoverageReason::OutOfLicence][..]),
        (
            SourceError::Refused,
            &[
                CoverageReason::MissingPermission,
                CoverageReason::OutOfLicence,
            ][..],
        ),
    ] {
        let mut fetch = tenant();
        fetch.set(collect::secure_scores_latest_url(), Err(err));
        fetch.set(collect::secure_score_control_profiles_url(), Err(err));
        let check = run_secure_score(&fetch, &M365Settings::defaults()).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
        assert_eq!(check.collection().coverage.reasons(), expected);
        assert!(check.blocking_settings().is_empty());
        if err == SourceError::Refused {
            let detail = &check
                .observations()
                .iter()
                .find(|item| item.key == "endpoint:secure-scores")
                .unwrap()
                .detail;
            assert!(detail.contains(SECURITY_EVENTS_READ));
        }
        assert_eq!(
            replay_m365(&check).unwrap().outcome,
            Outcome::InsufficientEvidence
        );
    }

    // 2. State::None on required_control_names emits SettingNotSet + blocking_settings.
    let mut fetch = tenant();
    fetch.set(
        collect::secure_scores_latest_url(),
        Ok(secure_score_json(
            &fresh,
            json!([{ "controlName": "mfa_admin", "score": 10.0 }]),
        )),
    );
    fetch.set(
        collect::secure_score_control_profiles_url(),
        Ok(json!({ "value": [{ "id": "mfa_admin", "maxScore": 10.0, "deprecated": false }] })),
    );
    let state_none = M365Settings::defaults().with_secure_score_controls(&[], 7);
    let check = run_secure_score(&fetch, &state_none).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(check.blocking_settings(), &["required_control_names"]);
    assert_eq!(
        replay_m365(&check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // 3. Trimming with 450 profiles stays <= portable::MAX_BYTES and keeps required control first.
    let mut scores = vec![json!({ "controlName": "mfa_admin", "score": 10.0 })];
    let mut profiles = vec![json!({
        "id": "mfa_admin",
        "title": "Admin MFA",
        "service": "AzureAD",
        "maxScore": 10.0,
        "deprecated": false
    })];
    for idx in 0..450 {
        let name = format!("extra_control_profile_{idx:04}");
        scores.push(json!({ "controlName": name, "score": 5.0 }));
        profiles.push(json!({
            "id": name,
            "title": format!("Extra control {idx:04}"),
            "service": "EXO",
            "maxScore": 5.0,
            "deprecated": false
        }));
    }
    let mut fetch = tenant();
    fetch.set(
        collect::secure_scores_latest_url(),
        Ok(secure_score_json(&fresh, Value::Array(scores))),
    );
    fetch.set(
        collect::secure_score_control_profiles_url(),
        Ok(json!({ "value": profiles })),
    );
    let settings = M365Settings::defaults().with_secure_score_controls(&["mfa_admin"], 7);
    let passed = run_secure_score(&fetch, &settings).await;
    assert_eq!(passed.outcome(), Outcome::Passed);
    let bundle = portable::export("northwind", &passed).unwrap();
    assert!(serde_json::to_vec(&bundle).unwrap().len() <= portable::MAX_BYTES);
    assert!(
        passed
            .observations()
            .iter()
            .any(|item| item.key == "control:mfa_admin")
    );
    assert!(
        passed
            .observations()
            .iter()
            .any(|item| item.key == "controls-not-listed")
    );
    assert_eq!(replay_m365(&passed).unwrap().outcome, Outcome::Passed);

    // 4. Offline tamper rejection on compact Secure Score judged inputs and outcome.
    let mut moved_to_failed = portable::export("northwind", &passed).unwrap();
    moved_to_failed.record["judged"]["passed"] = json!([]);
    moved_to_failed.record["judged"]["failed"] = json!(["mfa_admin"]);
    let moved_to_failed = readdress(moved_to_failed, M365_SECURE_SCORE_CONTROLS.check_prefix);
    assert!(
        moved_to_failed
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );

    let mut future_snap = portable::export("northwind", &passed).unwrap();
    future_snap.record["judged"]["snapshotCreatedAt"] =
        json!((now + Duration::days(1)).to_rfc3339());
    let future_snap = readdress(future_snap, M365_SECURE_SCORE_CONTROLS.check_prefix);
    assert!(future_snap.replay_judged(M365_RULES, &M365_JUDGES).is_err());

    // Impossible cross-field Secure Score states rejected on replay:
    // (a) scoreRead: false with populated passed bucket
    let mut no_score_with_passed = portable::export("northwind", &passed).unwrap();
    no_score_with_passed.record["judged"]["scoreRead"] = json!(false);
    no_score_with_passed.record["judged"]["snapshotCreatedAt"] = Value::Null;
    no_score_with_passed.record["outcome"] = json!("insufficient_evidence");
    let no_score_with_passed = readdress(
        no_score_with_passed,
        M365_SECURE_SCORE_CONTROLS.check_prefix,
    );
    assert!(
        no_score_with_passed
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );

    // (b) profilesListed: false with populated passed bucket
    let mut no_profiles_with_passed = portable::export("northwind", &passed).unwrap();
    no_profiles_with_passed.record["judged"]["profilesListed"] = json!(false);
    no_profiles_with_passed.record["outcome"] = json!("insufficient_evidence");
    let no_profiles_with_passed = readdress(
        no_profiles_with_passed,
        M365_SECURE_SCORE_CONTROLS.check_prefix,
    );
    assert!(
        no_profiles_with_passed
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );

    // (c) corruptSnapshotTimestamp: true with snapshotCreatedAt: Some(...)
    let mut corrupt_ts_with_value = portable::export("northwind", &passed).unwrap();
    corrupt_ts_with_value.record["judged"]["corruptSnapshotTimestamp"] = json!(true);
    corrupt_ts_with_value.record["outcome"] = json!("insufficient_evidence");
    let corrupt_ts_with_value = readdress(
        corrupt_ts_with_value,
        M365_SECURE_SCORE_CONTROLS.check_prefix,
    );
    assert!(
        corrupt_ts_with_value
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );

    // (d) overridden control re-addressed to outcome: "passed" rejected
    let mut override_fetch = tenant();
    override_fetch.set(
        collect::secure_scores_latest_url(),
        Ok(secure_score_json(
            &fresh,
            json!([{ "controlName": "mfa_admin", "score": 10.0 }]),
        )),
    );
    override_fetch.set(
        collect::secure_score_control_profiles_url(),
        Ok(json!({
            "value": [{
                "id": "mfa_admin",
                "maxScore": 10.0,
                "deprecated": false,
                "controlStateUpdates": [
                    { "state": "ThirdParty", "updatedDateTime": fresh }
                ]
            }]
        })),
    );
    let overridden = run_secure_score(&override_fetch, &settings).await;
    assert_eq!(overridden.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_m365(&overridden).unwrap().outcome,
        Outcome::InsufficientEvidence
    );
    let mut forged_override_pass = portable::export("northwind", &overridden).unwrap();
    forged_override_pass.record["outcome"] = json!("passed");
    let forged_override_pass = readdress(
        forged_override_pass,
        M365_SECURE_SCORE_CONTROLS.check_prefix,
    );
    assert!(
        forged_override_pass
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );

    // (e) overlapping control in both passed and overridden rejected by consistent()
    let mut overlap = portable::export("northwind", &overridden).unwrap();
    overlap.record["judged"]["passed"] = json!(["mfa_admin"]);
    let overlap = readdress(overlap, M365_SECURE_SCORE_CONTROLS.check_prefix);
    assert!(overlap.replay_judged(M365_RULES, &M365_JUDGES).is_err());

    // (f) blank, uppercase, and unsorted control names rejected by consistent()
    for bad_names in [
        json!(["   "]),
        json!(["MFA_ADMIN"]),
        json!(["spf_record", "mfa_admin"]),
    ] {
        let mut bad = portable::export("northwind", &passed).unwrap();
        bad.record["judged"]["passed"] = bad_names;
        bad.record["outcome"] = json!("insufficient_evidence");
        let bad = readdress(bad, M365_SECURE_SCORE_CONTROLS.check_prefix);
        assert!(bad.replay_judged(M365_RULES, &M365_JUDGES).is_err());
    }

    // (g) empty overridden bucket rejected by consistent()
    let mut empty_override_vec = portable::export("northwind", &passed).unwrap();
    empty_override_vec.record["judged"]["overridden"] = json!({ "third_party": [] });
    let empty_override_vec = readdress(empty_override_vec, M365_SECURE_SCORE_CONTROLS.check_prefix);
    assert!(
        empty_override_vec
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );

    // (h) !score_read && !profiles_listed && duplicate_control_conflict rejected by consistent()
    let mut impossible_conflict = portable::export("northwind", &passed).unwrap();
    impossible_conflict.record["judged"]["scoreRead"] = json!(false);
    impossible_conflict.record["judged"]["profilesListed"] = json!(false);
    impossible_conflict.record["judged"]["snapshotCreatedAt"] = Value::Null;
    impossible_conflict.record["judged"]["passed"] = json!([]);
    impossible_conflict.record["judged"]["duplicateControlConflict"] = json!(true);
    impossible_conflict.record["outcome"] = json!("insufficient_evidence");
    let impossible_conflict =
        readdress(impossible_conflict, M365_SECURE_SCORE_CONTROLS.check_prefix);
    assert!(
        impossible_conflict
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );
}

#[tokio::test]
async fn secure_score_control_state_updates_prevent_portal_overrides_from_passing() {
    let now = fixed_time();
    let older = (now - Duration::days(3)).to_rfc3339();
    let newer = (now - Duration::hours(4)).to_rfc3339();
    let fresh = (now - Duration::hours(2)).to_rfc3339();
    let settings = M365Settings::defaults().with_secure_score_controls(&["mfa_admin"], 7);

    // 1. Every non-default portal override state prevents passing even when score == maxScore > 0.
    for state in [
        "ThirdParty",
        "Alternate",
        "Alternative",
        "Ignored",
        "RiskAccepted",
        "CustomPortalState",
    ] {
        let mut fetch = tenant();
        fetch.set(
            collect::secure_scores_latest_url(),
            Ok(secure_score_json(
                &fresh,
                json!([{ "controlName": "mfa_admin", "score": 10.0 }]),
            )),
        );
        fetch.set(
            collect::secure_score_control_profiles_url(),
            Ok(json!({
                "value": [{
                    "id": "mfa_admin",
                    "maxScore": 10.0,
                    "deprecated": false,
                    "controlStateUpdates": [{ "state": state, "updatedDateTime": newer }]
                }]
            })),
        );
        let check = run_secure_score(&fetch, &settings).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{state}");
        assert_eq!(
            replay_m365(&check).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "{state}"
        );
    }

    // 2. Chronological ordering by updatedDateTime: older ThirdParty + newer Default passes;
    //    older Default + newer ThirdParty stays InsufficientEvidence.
    for (label, updates, expected) in [
        (
            "returned to Default",
            json!([
                { "state": "ThirdParty", "updatedDateTime": older },
                { "state": "Default", "updatedDateTime": newer }
            ]),
            Outcome::Passed,
        ),
        (
            "overridden after Default",
            json!([
                { "state": "Default", "updatedDateTime": older },
                { "state": "ThirdParty", "updatedDateTime": newer }
            ]),
            Outcome::InsufficientEvidence,
        ),
        (
            "tied conflicting max timestamp",
            json!([
                { "state": "Default", "updatedDateTime": newer },
                { "state": "ThirdParty", "updatedDateTime": newer }
            ]),
            Outcome::InsufficientEvidence,
        ),
        (
            "unparseable updatedDateTime",
            json!([{ "state": "Default", "updatedDateTime": "not-rfc3339" }]),
            Outcome::InsufficientEvidence,
        ),
        (
            "blank state",
            json!([{ "state": "   ", "updatedDateTime": newer }]),
            Outcome::InsufficientEvidence,
        ),
        (
            "ambiguous null timestamp across disagreeing states",
            json!([
                { "state": "Default", "updatedDateTime": null },
                { "state": "ThirdParty", "updatedDateTime": newer }
            ]),
            Outcome::InsufficientEvidence,
        ),
    ] {
        let mut fetch = tenant();
        fetch.set(
            collect::secure_scores_latest_url(),
            Ok(secure_score_json(
                &fresh,
                json!([{ "controlName": "mfa_admin", "score": 10.0 }]),
            )),
        );
        fetch.set(
            collect::secure_score_control_profiles_url(),
            Ok(json!({
                "value": [{
                    "id": "mfa_admin",
                    "maxScore": 10.0,
                    "deprecated": false,
                    "controlStateUpdates": updates
                }]
            })),
        );
        let check = run_secure_score(&fetch, &settings).await;
        assert_eq!(check.outcome(), expected, "{label}");
        assert_eq!(replay_m365(&check).unwrap().outcome, expected, "{label}");
    }

    // 3. Tied alias states ("Alternate" + "Alternative") resolve cleanly to Alternate (not Corrupt),
    //    and duplicate profiles with equivalent states do not false-conflict while disagreeing
    //    duplicate profiles do trigger duplicate_profile_conflict.
    let tied_alias = parse_secure_score_profiles(&[json!({
        "id": "mfa_admin",
        "maxScore": 10.0,
        "deprecated": false,
        "controlStateUpdates": [
            { "state": "Alternate", "updatedDateTime": newer },
            { "state": "Alternative", "updatedDateTime": newer }
        ]
    })])
    .unwrap();
    assert_eq!(
        tied_alias.profiles[0].control_state,
        EffectiveControlState::Override {
            kind: SecureScoreControlOverride::Alternate,
            raw: "Alternate".to_owned(),
        }
    );

    let equivalent_dups = parse_secure_score_profiles(&[
        json!({
            "id": "mfa_admin",
            "maxScore": 10.0,
            "deprecated": false,
            "controlStateUpdates": [{ "state": "ThirdParty", "updatedDateTime": newer }]
        }),
        json!({
            "id": "MFA_ADMIN",
            "maxScore": 10.0,
            "deprecated": false,
            "controlStateUpdates": [{ "state": "third_party", "updatedDateTime": newer }]
        }),
    ])
    .unwrap();
    assert!(!equivalent_dups.duplicate_profile_conflict);

    let conflicting_dups = parse_secure_score_profiles(&[
        json!({
            "id": "mfa_admin",
            "maxScore": 10.0,
            "deprecated": false,
            "controlStateUpdates": [{ "state": "Default", "updatedDateTime": newer }]
        }),
        json!({
            "id": "MFA_ADMIN",
            "maxScore": 10.0,
            "deprecated": false,
            "controlStateUpdates": [{ "state": "ThirdParty", "updatedDateTime": newer }]
        }),
    ])
    .unwrap();
    assert!(conflicting_dups.duplicate_profile_conflict);

    // 4. Ignored control with score < maxScore still fails (not masked as InsufficientEvidence).
    let mut fetch = tenant();
    fetch.set(
        collect::secure_scores_latest_url(),
        Ok(secure_score_json(
            &fresh,
            json!([{ "controlName": "mfa_admin", "score": 0.0 }]),
        )),
    );
    fetch.set(
        collect::secure_score_control_profiles_url(),
        Ok(json!({
            "value": [{
                "id": "mfa_admin",
                "maxScore": 10.0,
                "deprecated": false,
                "controlStateUpdates": [{ "state": "Ignored", "updatedDateTime": newer }]
            }]
        })),
    );
    let failed = run_secure_score(&fetch, &settings).await;
    assert_eq!(failed.outcome(), Outcome::Failed);
    assert_eq!(replay_m365(&failed).unwrap().outcome, Outcome::Failed);

    // 5. Hard schema violations in controlStateUpdates fail closed as Unavailable.
    for bad_updates in [
        json!("ThirdParty"),
        json!([123]),
        json!([{ "state": 42, "updatedDateTime": newer }]),
        json!([{ "state": "ThirdParty", "updatedDateTime": 42 }]),
    ] {
        assert_eq!(
            parse_secure_score_profiles(&[json!({
                "id": "mfa_admin",
                "maxScore": 10.0,
                "controlStateUpdates": bad_updates
            })]),
            Err(SourceError::Unavailable)
        );
    }
}

fn assert_secure_score_fits_and_replays(
    workspace_id: &str,
    check: &CheckResult,
    expected: Outcome,
    label: &str,
) -> portable::Bundle {
    assert_eq!(check.outcome(), expected, "{label}");
    let bundle = portable::export(workspace_id, check).unwrap();
    let exported_bytes = serde_json::to_vec(&bundle).unwrap().len();
    assert!(
        portable::fits(workspace_id, check),
        "{label}: {exported_bytes} B exceeded portable::MAX_BYTES ({} B)",
        portable::MAX_BYTES
    );
    let replayed = replay_m365_in_workspace(workspace_id, check).unwrap();
    assert_eq!(replayed.outcome, expected, "{label}");
    bundle
}

#[tokio::test]
async fn secure_score_near_limit_required_control_names_fits_and_replays_offline() {
    let now = fixed_time();
    let fresh = (now - Duration::hours(1)).to_rfc3339();
    let max_workspace = "w".repeat(ID_MAX);
    assert!(crate::valid_id(&max_workspace));

    // `TestParameterValue::Names` serializes as `{"kind":"names","names":[...]}` (27 B empty;
    // `26 + sum(L_i) + 3N` B for `N >= 1` ASCII control IDs) up to `test_settings::BODY_LIMIT`
    // (16,384 B). Derive the real largest accepted list dynamically with `partition_point`
    // (at 16,384 B: 527 28-char IDs = 16,363 B; 528 IDs = 16,394 B is refused).
    let realistic_ids = |count: usize| -> Vec<String> {
        (0..count)
            .map(|idx| format!("m365_secure_ctrl_item_{idx:06}"))
            .collect()
    };
    let ids = |count: usize| SettingValue::Names {
        names: realistic_ids(count),
    };
    let id_len = "m365_secure_ctrl_item_000000".len();
    let max_ids = test_settings::BODY_LIMIT / (id_len + 2) + 2;
    let counts: Vec<usize> = (1..=max_ids).collect();
    let most = counts.partition_point(|&n| REQUIRED_CONTROL_NAMES.accepts(&ids(n)));
    assert!(most > 0);
    let realistic_value = ids(most);
    let realistic_one_more = ids(most + 1);
    assert!(REQUIRED_CONTROL_NAMES.accepts(&realistic_value));
    assert!(!REQUIRED_CONTROL_NAMES.accepts(&realistic_one_more));
    let realistic_len = serde_json::to_vec(&realistic_value).unwrap().len();
    let one_more_len = serde_json::to_vec(&realistic_one_more).unwrap().len();
    assert!(realistic_len <= test_settings::BODY_LIMIT);
    assert!(one_more_len > test_settings::BODY_LIMIT);

    let control_ids = realistic_ids(most);
    let refs: Vec<&str> = control_ids.iter().map(String::as_str).collect();
    let settings = M365Settings::defaults().with_secure_score_controls(&refs, 7);

    // 1. Largest accepted list of realistic 28-char IDs: mixed failing/overridden/indeterminate
    //    and all-passed must both trim cleanly, fit `portable::MAX_BYTES`, and replay offline.
    for (label, all_pass, expected) in [
        ("mixed failing and overridden", false, Outcome::Failed),
        ("all passed", true, Outcome::Passed),
    ] {
        let mut scores = Vec::with_capacity(control_ids.len());
        let mut profiles = Vec::with_capacity(control_ids.len());
        for (idx, name) in control_ids.iter().enumerate() {
            if !all_pass && idx % 4 == 3 {
                // Leave 25% missing/indeterminate.
                continue;
            }
            let score = if !all_pass && idx % 4 == 0 { 5.0 } else { 10.0 };
            let updates = if !all_pass && idx % 4 == 1 {
                json!([{ "state": "ThirdParty", "updatedDateTime": fresh }])
            } else {
                json!([])
            };
            scores.push(json!({ "controlName": name, "score": score }));
            profiles.push(json!({
                "id": name,
                "title": format!("Control {idx}"),
                "service": "AzureAD",
                "maxScore": 10.0,
                "deprecated": false,
                "controlStateUpdates": updates
            }));
        }
        let mut fetch = tenant();
        fetch.set(
            collect::secure_scores_latest_url(),
            Ok(secure_score_json(&fresh, Value::Array(scores))),
        );
        fetch.set(
            collect::secure_score_control_profiles_url(),
            Ok(json!({ "value": profiles })),
        );
        let check = run_secure_score_in_workspace(&fetch, &max_workspace, &settings).await;
        assert_secure_score_fits_and_replays(&max_workspace, &check, expected, label);
        let trimmed = check
            .observations()
            .iter()
            .any(|item| item.key == "controls-not-listed");
        assert!(
            trimmed,
            "{label}: expected per-control observations to trim"
        );
    }

    // 2. Worst-case small-N maximum-length control names: each name is recorded in `settings`,
    //    `setting-required_control_names`, and pairwise-disjoint `judged` buckets, so total name
    //    bytes (`3 * sum(L_i) + 8N = 3 * (sum(L_i) + 3N) - N`) are maximized as `N` shrinks.
    //    (2a) Single maximum-length control name hitting `BODY_LIMIT` to the exact byte.
    let one = |len: usize| SettingValue::Names {
        names: vec!["c".repeat(len)],
    };
    let lengths: Vec<usize> = (1..=test_settings::BODY_LIMIT).collect();
    let max_len = lengths.partition_point(|&len| REQUIRED_CONTROL_NAMES.accepts(&one(len)));
    assert!(max_len > 0);
    let max_single = one(max_len);
    let max_single_len = serde_json::to_vec(&max_single).unwrap().len();
    assert_eq!(max_single_len, test_settings::BODY_LIMIT);
    assert!(REQUIRED_CONTROL_NAMES.accepts(&max_single));
    assert!(!REQUIRED_CONTROL_NAMES.accepts(&one(max_len + 1)));
    let two_names = SettingValue::Names {
        names: vec!["c".repeat(max_len), "x".to_owned()],
    };
    assert!(!REQUIRED_CONTROL_NAMES.accepts(&two_names));

    let single_id = "c".repeat(max_len);
    let single_settings =
        M365Settings::defaults().with_secure_score_controls(&[single_id.as_str()], 7);
    for (label, updates, expected) in [
        ("single max-length passed", json!([]), Outcome::Passed),
        (
            "single max-length risk_accepted override",
            json!([{ "state": "RiskAccepted", "updatedDateTime": fresh }]),
            Outcome::InsufficientEvidence,
        ),
    ] {
        let mut fetch = tenant();
        fetch.set(
            collect::secure_scores_latest_url(),
            Ok(secure_score_json(
                &fresh,
                json!([{ "controlName": single_id, "score": 10.0 }]),
            )),
        );
        fetch.set(
            collect::secure_score_control_profiles_url(),
            Ok(json!({
                "value": [{
                    "id": single_id,
                    "title": "Max-length control",
                    "service": "AzureAD",
                    "maxScore": 10.0,
                    "deprecated": false,
                    "controlStateUpdates": updates
                }]
            })),
        );
        let check = run_secure_score_in_workspace(&fetch, &max_workspace, &single_settings).await;
        assert_secure_score_fits_and_replays(&max_workspace, &check, expected, label);
    }

    //    (2b) Few maximum-length control names spanning all 9 `SecureScoreInputs` buckets
    //         (`passed`, `failed`, plus all 7 portal override kinds), tested with both set and
    //         unset `max_snapshot_age_days` (`blockingSettings` + `setting-missing` overhead).
    let override_labels = [
        "ThirdParty",
        "Alternate",
        "Ignored",
        "RiskAccepted",
        "Planned",
        "Reviewed",
        "FuturePortalState",
    ];
    let buckets = 2 + override_labels.len();
    let long_ids = |count: usize, len: usize| -> Vec<String> {
        (0..count)
            .map(|idx| {
                let prefix = format!("c{idx:02}_");
                let pad = "x".repeat(len.saturating_sub(prefix.len()));
                format!("{prefix}{pad}")
            })
            .collect()
    };
    let many = |count: usize, len: usize| SettingValue::Names {
        names: long_ids(count, len),
    };
    let lens: Vec<usize> = ("c00_".len()..=max_len).collect();
    let len_idx = lens.partition_point(|&l| REQUIRED_CONTROL_NAMES.accepts(&many(buckets, l)));
    assert!(len_idx > 0);
    let long_len = lens[len_idx - 1];
    let max_few = test_settings::BODY_LIMIT / (long_len + 2) + 2;
    let few: Vec<usize> = (1..=max_few).collect();
    let most_few = few.partition_point(|&n| REQUIRED_CONTROL_NAMES.accepts(&many(n, long_len)));
    assert_eq!(most_few, buckets);
    let few_value = many(most_few, long_len);
    let few_one_more = many(most_few + 1, long_len);
    assert!(REQUIRED_CONTROL_NAMES.accepts(&few_value));
    assert!(!REQUIRED_CONTROL_NAMES.accepts(&few_one_more));
    assert!(!REQUIRED_CONTROL_NAMES.accepts(&many(most_few, long_len + 1)));
    let few_len = serde_json::to_vec(&few_value).unwrap().len();
    let few_one_more_len = serde_json::to_vec(&few_one_more).unwrap().len();
    assert!(few_len <= test_settings::BODY_LIMIT);
    assert!(few_one_more_len > test_settings::BODY_LIMIT);

    let few_ids = long_ids(most_few, long_len);
    let few_refs: Vec<&str> = few_ids.iter().map(String::as_str).collect();
    let mut nine_scores = Vec::with_capacity(few_ids.len());
    let mut nine_profiles = Vec::with_capacity(few_ids.len());
    for (idx, name) in few_ids.iter().enumerate() {
        let score = if idx == 1 { 5.0 } else { 10.0 };
        let updates = if idx >= 2 {
            json!([{ "state": override_labels[idx - 2], "updatedDateTime": fresh }])
        } else {
            json!([])
        };
        nine_scores.push(json!({ "controlName": name, "score": score }));
        nine_profiles.push(json!({
            "id": name,
            "title": format!("Long control {idx}"),
            "service": "AzureAD",
            "maxScore": 10.0,
            "deprecated": false,
            "controlStateUpdates": updates
        }));
    }
    let mut nine_fetch = tenant();
    nine_fetch.set(
        collect::secure_scores_latest_url(),
        Ok(secure_score_json(&fresh, Value::Array(nine_scores))),
    );
    nine_fetch.set(
        collect::secure_score_control_profiles_url(),
        Ok(json!({ "value": nine_profiles })),
    );

    let few_settings = M365Settings::defaults().with_secure_score_controls(&few_refs, 7);
    let failed = run_secure_score_in_workspace(&nine_fetch, &max_workspace, &few_settings).await;
    let nine_bundle = assert_secure_score_fits_and_replays(
        &max_workspace,
        &failed,
        Outcome::Failed,
        "few max-length names: all 9 buckets (failed)",
    );
    let judged = &nine_bundle.record["judged"];
    assert_eq!(judged["passed"].as_array().unwrap().len(), 1);
    assert_eq!(judged["failed"].as_array().unwrap().len(), 1);
    let overridden_buckets = judged["overridden"].as_object().unwrap().len();
    assert_eq!(overridden_buckets, override_labels.len());

    let unset_age = M365Settings::defaults().with_required_control_names(&few_refs);
    let undecided = run_secure_score_in_workspace(&nine_fetch, &max_workspace, &unset_age).await;
    assert_eq!(undecided.blocking_settings(), &[MAX_SNAPSHOT_AGE_DAYS.key]);
    assert_secure_score_fits_and_replays(
        &max_workspace,
        &undecided,
        Outcome::InsufficientEvidence,
        "few max-length names: 9 buckets, unset max_snapshot_age_days",
    );

    let pass_scores: Vec<Value> = few_ids
        .iter()
        .map(|name| json!({ "controlName": name, "score": 10.0 }))
        .collect();
    let pass_profiles: Vec<Value> = few_ids
        .iter()
        .enumerate()
        .map(|(idx, name)| {
            json!({
                "id": name,
                "title": format!("Long control {idx}"),
                "service": "AzureAD",
                "maxScore": 10.0,
                "deprecated": false,
                "controlStateUpdates": []
            })
        })
        .collect();
    let mut pass_fetch = tenant();
    pass_fetch.set(
        collect::secure_scores_latest_url(),
        Ok(secure_score_json(&fresh, Value::Array(pass_scores))),
    );
    pass_fetch.set(
        collect::secure_score_control_profiles_url(),
        Ok(json!({ "value": pass_profiles })),
    );
    let passed = run_secure_score_in_workspace(&pass_fetch, &max_workspace, &few_settings).await;
    assert_secure_score_fits_and_replays(
        &max_workspace,
        &passed,
        Outcome::Passed,
        "few max-length names: all passed",
    );
}

#[tokio::test]
async fn legacy_run_collect_and_collect_all_issue_zero_m365_requests_and_m365_urls_match_v1_docs() {
    // 359-3 + Q2: verify M365 URLs send only documented Graph v1.0 query parameters.
    assert_eq!(
        collect::audit_log_queries_url(),
        format!("{GRAPH}/security/auditLog/queries")
    );
    assert_eq!(
        collect::audit_log_query_records_url(Q1),
        format!("{GRAPH}/security/auditLog/queries/{Q1}/records")
    );
    assert_eq!(
        collect::security_alerts_v2_url(),
        format!("{GRAPH}/security/alerts_v2?$filter=status%20ne%20%27resolved%27")
    );
    assert_eq!(
        collect::secure_scores_latest_url(),
        format!("{GRAPH}/security/secureScores?$top=1")
    );

    // 359-6: legacy run::collect and run::collect_all make zero M365 Graph requests.
    let cfg = config(&[PRIYA]);
    let m365_prefixes = [
        "/admin/sharepoint/settings",
        "/security/alerts_v2",
        "/security/secureScores",
        "/security/secureScoreControlProfiles",
        "/security/auditLog/queries",
    ];

    let fetch_primary = single_admin_tenant();
    let (primary, _) = run::collect(&fetch_primary, &cfg, None).await.unwrap();
    assert_eq!(primary.outcome(), Outcome::Passed);
    let requested_primary = fetch_primary.requested.lock().unwrap().clone();
    assert!(
        requested_primary
            .iter()
            .all(|url| m365_prefixes.iter().all(|prefix| !url.contains(prefix))),
        "run::collect must not request M365 URLs: {requested_primary:?}"
    );

    let fetch_all = single_admin_tenant();
    let legacy = run::collect_all(&fetch_all, &cfg, &EssentialEightSettings::defaults(), None)
        .await
        .unwrap();
    assert_eq!(legacy.primary.0.outcome(), Outcome::Passed);
    assert_eq!(legacy.additional.len(), 5);
    let requested_all = fetch_all.requested.lock().unwrap().clone();
    assert!(
        requested_all
            .iter()
            .all(|url| m365_prefixes.iter().all(|prefix| !url.contains(prefix))),
        "run::collect_all must not request M365 URLs: {requested_all:?}"
    );
}

#[tokio::test]
async fn audit_log_early_exit_stops_once_configured_workloads_are_satisfied() {
    let now = Utc::now();
    let t_recent = (now - Duration::hours(2)).to_rfc3339();
    let t_mid_end = (now - Duration::hours(1)).to_rfc3339();
    let t_old_end = (now - Duration::days(2)).to_rfc3339();

    let mut fetch = tenant();
    fetch.set(
        collect::audit_log_queries_url(),
        Ok(json!({
            "value": [
                audit_query_json(Q3, "succeeded", None, Some(&t_old_end), Some(false)),
                audit_query_json(Q2, "succeeded", None, Some(&t_mid_end), Some(false))
            ]
        })),
    );
    // Q2 covers ONLY Exchange (the sole configured workload) at `t_recent >= t_old_end`.
    fetch.set(
        collect::audit_log_query_records_url(Q2),
        Ok(json!({
            "value": [audit_record_json("r-exch", "Exchange", &t_recent)]
        })),
    );
    // Q3 would error if scanned!
    fetch.set(
        collect::audit_log_query_records_url(Q3),
        Err(SourceError::Unavailable),
    );

    let cfg = config(&[PRIYA]);
    let settings = M365Settings::defaults().with_audit_log_activity(&["exchange"], 7);
    let results = run::collect_all_with_m365(
        &fetch,
        &cfg,
        &EssentialEightSettings::defaults(),
        &settings,
        None,
    )
    .await
    .unwrap();
    let audit_check = &results.additional[8];
    assert_eq!(audit_check.collection().rule.id, M365_AUDIT_LOG_ACTIVITY.id);
    assert_eq!(audit_check.outcome(), Outcome::Passed);
    assert_eq!(
        audit_check.collection().coverage.state(),
        CoverageState::Complete
    );
    let requested = fetch.requested.lock().unwrap().clone();
    assert!(
        !requested.contains(&collect::audit_log_query_records_url(Q3)),
        "older Q3 must not be scanned once configured workloads are covered: {requested:?}"
    );
    assert_eq!(replay_m365(audit_check).unwrap().outcome, Outcome::Passed);
}

// ===========================================================================
// Rule 4 Tests: microsoft-entra-id-m365-audit-log-activity
// ===========================================================================

const Q1: &str = "11111111-1111-4111-8111-111111111111";
const Q2: &str = "22222222-2222-4222-8222-222222222222";
const Q3: &str = "33333333-3333-4333-8333-333333333333";

fn audit_query_json(
    id: &str,
    status: &str,
    start: Option<&str>,
    end: Option<&str>,
    limit_exceeded: Option<bool>,
) -> Value {
    json!({
        "id": id,
        "displayName": format!("Query {id}"),
        "status": status,
        "filterStartDateTime": start,
        "filterEndDateTime": end,
        "isRecordCountLimitExceeded": limit_exceeded
    })
}

fn audit_record_json(id: &str, service: &str, created_at: &str) -> Value {
    json!({
        "id": id,
        "service": service,
        "createdDateTime": created_at
    })
}

#[tokio::test]
async fn audit_log_workload_normalization_guid_guard_ordering_and_early_exit() {
    // 1. Canonical workload normalization.
    for (raw, expected) in [
        ("Exchange", Some("exchange")),
        ("ExchangeOnline", Some("exchange")),
        ("SharePoint", Some("sharepoint")),
        ("SharePointOnline", Some("sharepoint")),
        ("OneDrive", Some("onedrive")),
        ("OneDriveForBusiness", Some("onedrive")),
        ("AzureActiveDirectory", Some("entra")),
        ("Entra", Some("entra")),
        ("MicrosoftEntraId", Some("entra")),
        ("PowerBI", None),
        ("", None),
    ] {
        assert_eq!(normalize_audit_log_service(raw), expected, "{raw}");
    }

    let now = fixed_time();
    let t_recent = (now - Duration::hours(6)).to_rfc3339();
    let t_mid_end = (now - Duration::days(1)).to_rfc3339();
    let t_old_end = (now - Duration::days(3)).to_rfc3339();

    // 2. Upfront path-traversal guard: malformed ID in a LATER query rejects BEFORE ANY /records
    //    request is ever sent!
    for bad_id in [
        "../users",
        "not-a-guid",
        "11111111-1111-4111-8111-111111111111/../../admin",
        " 11111111-1111-4111-8111-111111111111 ",
    ] {
        let mut fetch = tenant();
        fetch.set(
            collect::audit_log_queries_url(),
            Ok(json!({
                "value": [
                    audit_query_json(Q1, "succeeded", None, None, Some(false)),
                    audit_query_json(bad_id, "succeeded", None, Some(&t_old_end), Some(false))
                ]
            })),
        );
        let settings =
            M365Settings::defaults().with_audit_log_activity(&["exchange", "sharepoint"], 7);
        let check = run_audit_log(&fetch, &settings).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{bad_id}");
        assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable]
        );
        let requested = fetch.requested.lock().unwrap().clone();
        assert!(
            requested.iter().all(|url| !url.contains("/records")),
            "path-traversal guard must reject {bad_id} before any /records request: {requested:?}"
        );
    }

    // 3. Unbounded query scanned first, then bounded descending; early-exit skips Q3 ONLY when
    //    all 4 canonical workloads already have verified createdDateTime >= Q3.filterEndDateTime.
    let mut fetch = tenant();
    fetch.set(
        collect::audit_log_queries_url(),
        Ok(json!({
            "value": [
                audit_query_json(Q3, "succeeded", None, Some(&t_old_end), Some(false)),
                audit_query_json(Q2, "succeeded", None, Some(&t_mid_end), Some(false)),
                audit_query_json(Q1, "succeeded", None, None, Some(false))
            ]
        })),
    );
    // Q1 (unbounded) yields Exchange + SharePoint; Q2 (newer bounded) yields OneDrive + Entra,
    // all at `t_recent >= t_old_end` -> Q3 MUST be skipped!
    fetch.set(
        collect::audit_log_query_records_url(Q1),
        Ok(json!({
            "value": [
                audit_record_json("r1", "ExchangeOnline", &t_recent),
                audit_record_json("r2", "SharePointOnline", &t_recent)
            ]
        })),
    );
    fetch.set(
        collect::audit_log_query_records_url(Q2),
        Ok(json!({
            "value": [
                audit_record_json("r3", "OneDriveForBusiness", &t_recent),
                audit_record_json("r4", "AzureActiveDirectory", &t_recent)
            ]
        })),
    );
    // Set Q3 to error if accidentally fetched!
    fetch.set(
        collect::audit_log_query_records_url(Q3),
        Err(SourceError::Unavailable),
    );
    let all_4 = M365Settings::defaults()
        .with_audit_log_activity(&["exchange", "sharepoint", "onedrive", "entra"], 7);
    let check = run_audit_log(&fetch, &all_4).await;
    assert_eq!(check.outcome(), Outcome::Passed);
    let requested = fetch.requested.lock().unwrap().clone();
    let rec_urls: Vec<String> = requested
        .into_iter()
        .filter(|url| url.contains("/records"))
        .collect();
    assert_eq!(
        rec_urls,
        vec![
            collect::audit_log_query_records_url(Q1),
            collect::audit_log_query_records_url(Q2),
        ],
        "expected Q1 (unbounded) then Q2 (newest bounded) and Q3 skipped"
    );
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Passed);

    // 4. When only 3 of 4 workloads are covered before Q3, Q3 MUST be scanned (no premature skip).
    let mut fetch = tenant();
    fetch.set(
        collect::audit_log_queries_url(),
        Ok(json!({
            "value": [
                audit_query_json(Q3, "succeeded", None, Some(&t_old_end), Some(false)),
                audit_query_json(Q2, "succeeded", None, Some(&t_mid_end), Some(false))
            ]
        })),
    );
    fetch.set(
        collect::audit_log_query_records_url(Q2),
        Ok(json!({
            "value": [
                audit_record_json("r1", "Exchange", &t_recent),
                audit_record_json("r2", "SharePoint", &t_recent),
                audit_record_json("r3", "OneDrive", &t_recent)
            ]
        })),
    );
    fetch.set(
        collect::audit_log_query_records_url(Q3),
        Ok(json!({
            "value": [audit_record_json("r4", "MicrosoftEntraId", &t_old_end)]
        })),
    );
    let check = run_audit_log(&fetch, &all_4).await;
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Passed);
}

#[tokio::test]
async fn audit_log_honest_fail_closed_truncation_unlicensed_trimming_and_tamper_rejection() {
    let now = fixed_time();
    let fresh = (now - Duration::hours(12)).to_rfc3339();
    let stale_7d_1ns = (now - Duration::days(7) - Duration::nanoseconds(1)).to_rfc3339();
    let future = (now + Duration::hours(1)).to_rfc3339();
    let settings = M365Settings::defaults().with_audit_log_activity(&["exchange", "sharepoint"], 7);

    // 1. Empty queries (`200 OK { "value": [] }`) -> ALWAYS InsufficientEvidence with Unknown
    //    coverage and SourceUnavailable (NEVER Passed, NEVER false Failed, NEVER Complete/covered!).
    let mut fetch = tenant();
    fetch.set(collect::audit_log_queries_url(), Ok(json!({ "value": [] })));
    let check = run_audit_log(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert_eq!(
        replay_m365(&check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // 2. Truncated scanned query (`isRecordCountLimitExceeded: true`) NEVER settles to Passed
    //    (even when all required workloads appear in the non-truncated prefix) and records
    //    Partial coverage with PaginationGap.
    for (label, recs) in [
        (
            "missing required workload",
            json!([audit_record_json("r1", "Exchange", &fresh)]),
        ),
        (
            "all required workloads present in truncated prefix",
            json!([
                audit_record_json("r1", "Exchange", &fresh),
                audit_record_json("r2", "SharePoint", &fresh)
            ]),
        ),
    ] {
        let mut fetch = tenant();
        fetch.set(
            collect::audit_log_queries_url(),
            Ok(json!({ "value": [audit_query_json(Q1, "succeeded", None, None, Some(true))] })),
        );
        fetch.set(
            collect::audit_log_query_records_url(Q1),
            Ok(json!({ "value": recs })),
        );
        let check = run_audit_log(&fetch, &settings).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{label}");
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Partial,
            "{label}"
        );
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::PaginationGap],
            "{label}"
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|item| item.key == "summary:record-count-limit-exceeded"),
            "{label}"
        );
        assert_eq!(
            replay_m365(&check).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
        // Offline replay rejects forging Complete / Passed on a truncated scanned query.
        let mut forged_pass = portable::export("northwind", &check).unwrap();
        forged_pass.record["coverage"] = json!({ "state": "complete", "reasons": [] });
        forged_pass.record["outcome"] = json!("passed");
        let forged_pass = readdress(forged_pass, M365_AUDIT_LOG_ACTIVITY.check_prefix);
        assert!(
            forged_pass.replay_judged(M365_RULES, &M365_JUDGES).is_err(),
            "{label}"
        );
    }

    // 2b. An older unscanned truncated query skipped by early-exit does NOT taint a fresh
    //     complete scan.
    let t_mid_end = (now - Duration::hours(6)).to_rfc3339();
    let t_old_end = (now - Duration::days(3)).to_rfc3339();
    let t_newer_than_old = (now - Duration::hours(1)).to_rfc3339();
    let mut fetch = tenant();
    fetch.set(
        collect::audit_log_queries_url(),
        Ok(json!({
            "value": [
                audit_query_json(Q3, "succeeded", None, Some(&t_old_end), Some(true)),
                audit_query_json(Q2, "succeeded", None, Some(&t_mid_end), Some(false))
            ]
        })),
    );
    fetch.set(
        collect::audit_log_query_records_url(Q2),
        Ok(json!({
            "value": [
                audit_record_json("r1", "Exchange", &t_newer_than_old),
                audit_record_json("r2", "SharePoint", &t_newer_than_old),
                audit_record_json("r3", "OneDrive", &t_newer_than_old),
                audit_record_json("r4", "Entra", &t_newer_than_old)
            ]
        })),
    );
    let check = run_audit_log(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert!(check.collection().coverage.reasons().is_empty());
    assert_eq!(replay_m365(&check).unwrap().outcome, Outcome::Passed);

    // 3. Stale record (7d + 1ns) and future/corrupt timestamp record -> InsufficientEvidence
    //    (NEVER Failed or Passed).
    for (label, recs) in [
        (
            "stale sharepoint",
            json!([
                audit_record_json("r1", "Exchange", &fresh),
                audit_record_json("r2", "SharePoint", &stale_7d_1ns)
            ]),
        ),
        (
            "future timestamp",
            json!([
                audit_record_json("r1", "Exchange", &fresh),
                audit_record_json("r2", "SharePoint", &future)
            ]),
        ),
        (
            "unparseable timestamp",
            json!([
                audit_record_json("r1", "Exchange", &fresh),
                audit_record_json("r2", "SharePoint", "bad-ts")
            ]),
        ),
    ] {
        let mut fetch = tenant();
        fetch.set(
            collect::audit_log_queries_url(),
            Ok(json!({ "value": [audit_query_json(Q1, "succeeded", None, None, Some(false))] })),
        );
        fetch.set(
            collect::audit_log_query_records_url(Q1),
            Ok(json!({ "value": recs })),
        );
        let check = run_audit_log(&fetch, &settings).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{label}");
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Partial,
            "{label}"
        );
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable],
            "{label}"
        );
        assert_eq!(
            replay_m365(&check).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
    }

    // Non-bool isRecordCountLimitExceeded rejected strictly as Unavailable.
    assert_eq!(
        parse_audit_log_queries(&[json!({
            "id": Q1,
            "status": "succeeded",
            "isRecordCountLimitExceeded": "true"
        })]),
        Err(SourceError::Unavailable)
    );

    // 4. Unlicensed (404), refused (403), expired (401) with unset settings suppress SettingNotSet.
    for (err, expected) in [
        (SourceError::NotFound, &[CoverageReason::OutOfLicence][..]),
        (
            SourceError::Refused,
            &[
                CoverageReason::MissingPermission,
                CoverageReason::OutOfLicence,
            ][..],
        ),
        (
            SourceError::Unauthorized,
            &[CoverageReason::SourceUnavailable][..],
        ),
    ] {
        let mut fetch = tenant();
        fetch.set(collect::audit_log_queries_url(), Err(err));
        let check = run_audit_log(&fetch, &M365Settings::defaults()).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
        assert_eq!(check.collection().coverage.reasons(), expected);
        assert!(check.blocking_settings().is_empty());
        assert_eq!(
            replay_m365(&check).unwrap().outcome,
            Outcome::InsufficientEvidence
        );
    }

    // 5. State::None on required_audit_workloads emits SettingNotSet + blocking_settings.
    let mut fetch = tenant();
    fetch.set(collect::audit_log_queries_url(), Ok(json!({ "value": [] })));
    let state_none = M365Settings::defaults().with_audit_log_activity(&[], 7);
    let check = run_audit_log(&fetch, &state_none).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(check.blocking_settings(), &["required_audit_workloads"]);
    assert_eq!(
        replay_m365(&check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // 6. Trimming with 350 queries stays <= portable::MAX_BYTES preserving fixed_facts & workloads.
    let q0_ts = (now - Duration::hours(1)).to_rfc3339();
    let mut queries = Vec::with_capacity(350);
    let mut fetch = tenant();
    for idx in 0..350u32 {
        let id = format!("00000000-0000-4000-8000-{idx:012x}");
        let end = (now - Duration::hours(i64::from(idx) + 1)).to_rfc3339();
        queries.push(audit_query_json(
            &id,
            "succeeded",
            None,
            Some(&end),
            Some(false),
        ));
        if idx == 0 {
            // Query 0 covers all 4 workloads at `q0_ts` (`now - 1h >= now - (idx + 1)h` for every
            // `idx >= 1`), so 349 older queries are skipped via sound early-exit while still
            // generating 350 `query:<id>` observations.
            fetch.set(
                collect::audit_log_query_records_url(&id),
                Ok(json!({
                    "value": [
                        audit_record_json("r1", "Exchange", &q0_ts),
                        audit_record_json("r2", "SharePoint", &q0_ts),
                        audit_record_json("r3", "OneDrive", &q0_ts),
                        audit_record_json("r4", "Entra", &q0_ts)
                    ]
                })),
            );
        }
    }
    fetch.set(
        collect::audit_log_queries_url(),
        Ok(json!({ "value": queries })),
    );
    let trimmed = run_audit_log(&fetch, &settings).await;
    assert_eq!(trimmed.outcome(), Outcome::Passed);
    let bundle = portable::export("northwind", &trimmed).unwrap();
    assert!(serde_json::to_vec(&bundle).unwrap().len() <= portable::MAX_BYTES);
    for key in [
        "endpoint:audit-log-queries",
        "summary:audit-scope-boundary",
        "summary:audit-activity",
        "summary:evaluation",
        "workload:exchange",
        "workload:sharepoint",
        "audit-items-not-listed",
    ] {
        assert!(
            trimmed.observations().iter().any(|item| item.key == key),
            "missing fixed or workload observation {key}"
        );
    }
    assert_eq!(replay_m365(&trimmed).unwrap().outcome, Outcome::Passed);

    // 7. Offline tamper rejection on Audit Log Activity inputs & outcomes.
    let mut bad_limit = portable::export("northwind", &trimmed).unwrap();
    bad_limit.record["judged"]["recordsLimitExceededQueries"] = json!(999);
    let bad_limit = readdress(bad_limit, M365_AUDIT_LOG_ACTIVITY.check_prefix);
    assert!(bad_limit.replay_judged(M365_RULES, &M365_JUDGES).is_err());

    let mut flipped = portable::export("northwind", &trimmed).unwrap();
    flipped.record["outcome"] = json!("failed");
    let flipped = readdress(flipped, M365_AUDIT_LOG_ACTIVITY.check_prefix);
    assert!(flipped.replay_judged(M365_RULES, &M365_JUDGES).is_err());

    // Forged succeededQueryCount == 0 with populated workloads or corruptTimestampRecords rejected!
    let mut zero_queries_with_workloads = portable::export("northwind", &trimmed).unwrap();
    zero_queries_with_workloads.record["judged"]["succeededQueryCount"] = json!(0);
    zero_queries_with_workloads.record["judged"]["recordsLimitExceededQueries"] = json!(0);
    let zero_queries_with_workloads = readdress(
        zero_queries_with_workloads,
        M365_AUDIT_LOG_ACTIVITY.check_prefix,
    );
    assert!(
        zero_queries_with_workloads
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );

    let mut zero_queries_with_corrupt = portable::export("northwind", &trimmed).unwrap();
    zero_queries_with_corrupt.record["judged"]["succeededQueryCount"] = json!(0);
    zero_queries_with_corrupt.record["judged"]["recordsLimitExceededQueries"] = json!(0);
    zero_queries_with_corrupt.record["judged"]["workloads"] = json!([]);
    zero_queries_with_corrupt.record["judged"]["corruptTimestampRecords"] = json!(1);
    zero_queries_with_corrupt.record["outcome"] = json!("insufficient_evidence");
    let zero_queries_with_corrupt = readdress(
        zero_queries_with_corrupt,
        M365_AUDIT_LOG_ACTIVITY.check_prefix,
    );
    assert!(
        zero_queries_with_corrupt
            .replay_judged(M365_RULES, &M365_JUDGES)
            .is_err()
    );
}
