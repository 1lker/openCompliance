//! Unit, parser, error-classification, observation-trimming, and offline-replay tests for
//! Microsoft 365 checks on the Microsoft Entra ID connector (`IAN-565`). No test calls Microsoft.

use chrono::{TimeZone, Utc};
use open_compliance_google_workspace::portable::digest as content_digest;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{PRIYA, Recorded, TENANT, config, tenant};
use crate::{
    connector_contract::{CheckResult, CoverageReason, CoverageState, Outcome, portable},
    entra::{
        auth::AuthError,
        collect::{
            self, SharePointDomainRestrictionMode, SharePointSharingCapability,
            parse_sharepoint_settings,
        },
        constants::SHAREPOINT_TENANT_SETTINGS,
        m365::{
            M365_JUDGES, M365_PARAMETER_INPUTS, M365_PARAMETERS, M365_RULES,
            M365_SHAREPOINT_EXTERNAL_SHARING, M365Settings, MAX_SHARING_CAPABILITY,
            REQUIRE_LEGACY_AUTH_DISABLED, REQUIRED_DOMAIN_RESTRICTION_MODE,
        },
        rules::{self, EssentialEightSettings},
        run,
        source::SourceError,
    },
    test_settings::{Control, Value as SettingValue},
};

fn fixed_time() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap()
}

fn replay_m365(check: &CheckResult) -> std::io::Result<portable::Verification> {
    let bundle = portable::export("northwind", check).unwrap();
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
    bundle.check_id = format!("{check_prefix}-{hash:x}");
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

async fn run_sharepoint(fetch: &Recorded, settings: &M365Settings) -> CheckResult {
    let cfg = config(&[PRIYA]);
    let snapshot = collect::snapshot(fetch, &cfg).await;
    let now = fixed_time();
    let [check] = rules::m365_results(&snapshot, &cfg, settings, now, now);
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
    let strict_settings = M365Settings::defaults().with_sharepoint_sharing("disabled", "allow-list", true);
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
    assert!(scope_obs.detail.contains("RequireAnonymousLinksExpireInDays"));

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
        let settings = M365Settings::defaults().with_sharepoint_sharing(max_option, "allow-list", true);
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
        fetch.set(collect::sharepoint_settings_url(), Err(SourceError::NotFound));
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
        let mut isolated = tenant();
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
        assert_eq!(all.additional.len(), 6);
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
        ("null sharingCapability", json!({ "sharingCapability": null })),
        ("non-string sharingCapability", json!({ "sharingCapability": 1 })),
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
            "idleSessionSignOut missing isEnabled",
            json!({
                "sharingCapability": "disabled",
                "idleSessionSignOut": {}
            }),
        ),
        (
            "idleSessionSignOut null isEnabled",
            json!({
                "sharingCapability": "disabled",
                "idleSessionSignOut": { "isEnabled": null }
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
    assert!(inconsistent.replay_judged(M365_RULES, &M365_JUDGES).is_err());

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
    assert!(flipped_outcome.replay_judged(M365_RULES, &M365_JUDGES).is_err());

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
    assert!(tampered_setting.replay_judged(M365_RULES, &M365_JUDGES).is_err());

    // 7. Tampered setting to invalid choice rejected by conforms().
    let mut invalid_setting = portable::export("northwind", &passed).unwrap();
    invalid_setting.record["settings"][0]["value"]["label"] = json!("anyone");
    let invalid_setting = readdress(
        invalid_setting,
        M365_SHAREPOINT_EXTERNAL_SHARING.check_prefix,
    );
    assert!(invalid_setting.replay_judged(M365_RULES, &M365_JUDGES).is_err());

    // 8. Tampered blockingSettings on a Passed record rejected.
    let mut bogus_blocking = portable::export("northwind", &passed).unwrap();
    bogus_blocking.record["blockingSettings"] = json!(["max_sharing_capability"]);
    let bogus_blocking = readdress(
        bogus_blocking,
        M365_SHAREPOINT_EXTERNAL_SHARING.check_prefix,
    );
    assert!(bogus_blocking.replay_judged(M365_RULES, &M365_JUDGES).is_err());

    // 9. Tampered blockingSettings on an Unset record (unknown key or empty array) rejected.
    let unset = run_sharepoint(&fetch, &M365Settings::defaults()).await;
    let mut unknown_blocking = portable::export("northwind", &unset).unwrap();
    unknown_blocking.record["blockingSettings"] = json!(["not_a_real_setting"]);
    let unknown_blocking = readdress(
        unknown_blocking,
        M365_SHAREPOINT_EXTERNAL_SHARING.check_prefix,
    );
    assert!(unknown_blocking.replay_judged(M365_RULES, &M365_JUDGES).is_err());

    let mut empty_blocking = portable::export("northwind", &unset).unwrap();
    empty_blocking.record["blockingSettings"] = json!([]);
    let empty_blocking = readdress(
        empty_blocking,
        M365_SHAREPOINT_EXTERNAL_SHARING.check_prefix,
    );
    assert!(empty_blocking.replay_judged(M365_RULES, &M365_JUDGES).is_err());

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
    assert_eq!(M365_PARAMETERS.len(), 1);
    assert_eq!(M365_PARAMETER_INPUTS.len(), 3);
    assert_eq!(M365_PARAMETER_INPUTS[0].input.control, Control::Choice);
    assert_eq!(M365_PARAMETER_INPUTS[1].input.control, Control::Choice);
    assert_eq!(M365_PARAMETER_INPUTS[2].input.control, Control::Boolean);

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
        assert!(REQUIRED_DOMAIN_RESTRICTION_MODE.accepts(&SettingValue::Label {
            label: valid.to_owned(),
        }));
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
}

#[test]
fn run_unread_all_with_m365_preserves_legacy_count_and_isolates_auth_refusal() {
    let cfg = config(&[PRIYA]);
    let e8 = EssentialEightSettings::defaults();
    let m365 = M365Settings::defaults();

    // Legacy unread_all stays strictly 5 additional (6 total).
    let legacy = run::unread_all(&cfg, &e8, AuthError::Refused);
    assert_eq!(legacy.additional.len(), 5);

    // M365-inclusive unread_all_with_m365 returns 6 additional (7 total).
    let with_m365 = run::unread_all_with_m365(&cfg, &e8, &m365, AuthError::Refused);
    assert_eq!(with_m365.additional.len(), 6);
    let sp = &with_m365.additional[5];
    assert_eq!(
        sp.collection().rule.id,
        M365_SHAREPOINT_EXTERNAL_SHARING.id
    );
    assert_eq!(sp.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(sp.collection().coverage.state(), CoverageState::Unknown);
    assert_eq!(
        sp.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(sp.blocking_settings().is_empty());
    assert_eq!(
        replay_m365(sp).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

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
