//! Unit, parser, error-classification, parameter-validation, observation-trimming, and
//! offline-replay tests for Microsoft Entra ID Protection risk detections timely triage
//! (`IAN-523`). No test calls Microsoft.

use open_compliance_core::canonical_json::hex_lower;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::{Duration, TimeZone, Utc};
use open_compliance_google_workspace::portable::digest as content_digest;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{PRIYA, Recorded, TENANT, config, single_admin_tenant, tenant};
use crate::{
    connector_contract::{CheckResult, CoverageReason, CoverageState, Outcome, portable},
    entra::{
        auth::AuthError,
        collect::{self, RiskLevel, RiskState, parse_risk_detections},
        constants::{
            AUDIT_LOG_QUERIES_BASE_URL, AUDIT_LOG_QUERIES_URL, ENTRA_ID_P2_LICENCE,
            IDENTITY_RISK_EVENT_READ, ISM_1228_TRIAGE_SLA_HOURS, RISK_DETECTIONS_MAX_TOP,
            RISK_DETECTIONS_URL, SECURE_SCORE_CONTROL_PROFILES_URL, SECURE_SCORES_LATEST_URL,
            SECURITY_ALERTS_V2_URL, SHAREPOINT_SETTINGS_URL,
        },
        risk_detections::{
            HIGH_RISK_SLA_HOURS, IDENTITY_PROTECTION_JUDGES, IDENTITY_PROTECTION_PARAMETER_INPUTS,
            IDENTITY_PROTECTION_PARAMETERS, IDENTITY_PROTECTION_RULES, IdentityProtectionSettings,
            LOW_RISK_SLA_HOURS, MEDIUM_RISK_SLA_HOURS, MIN_RISK_LEVEL, RISK_DETECTIONS_TRIAGED,
            evaluate_risk_detections,
        },
        rules::{self, EssentialEightSettings, M365Settings},
        run,
        source::{Fetch, GRAPH, SourceError},
    },
    test_settings::{Bounds, Control, Value as SettingValue},
};

fn fixed_time() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap()
}

fn replay_risk(check: &CheckResult) -> std::io::Result<portable::Verification> {
    let bundle = portable::export("northwind", check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let digest = content_digest(&bytes);
    let verified = portable::verify_judged(
        &bytes[..],
        &digest,
        IDENTITY_PROTECTION_RULES,
        &IDENTITY_PROTECTION_JUDGES,
    )?;
    let direct = bundle.replay_judged(IDENTITY_PROTECTION_RULES, &IDENTITY_PROTECTION_JUDGES)?;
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

#[allow(clippy::too_many_arguments)]
fn detection_json(
    id: &str,
    event_type: &str,
    risk_level: Option<&str>,
    risk_state: Option<&str>,
    user_id: &str,
    upn: &str,
    detected_at: Option<&str>,
    last_updated_at: Option<&str>,
    source: &str,
) -> Value {
    json!({
        "id": id,
        "riskEventType": event_type,
        "riskLevel": risk_level,
        "riskState": risk_state,
        "userId": user_id,
        "userPrincipalName": upn,
        "detectedDateTime": detected_at,
        "lastUpdatedDateTime": last_updated_at,
        "source": source,
    })
}

async fn run_risk(fetch: &Recorded, settings: &IdentityProtectionSettings) -> CheckResult {
    let cfg = config(&[PRIYA]);
    let mut snapshot = collect::snapshot(fetch, &cfg).await;
    let now = fixed_time();
    snapshot.risk_detections.observed_at = now;
    let [check] = rules::identity_protection_results(&snapshot, &cfg, settings, now, now);
    check
}

#[test]
fn constants_and_parameter_schema_have_no_invented_defaults_and_validate_strictly() {
    assert_eq!(ISM_1228_TRIAGE_SLA_HOURS, None);
    assert_eq!(RISK_DETECTIONS_MAX_TOP, 500);
    assert_eq!(
        collect::risk_detections_url(),
        "https://graph.microsoft.com/v1.0/identityProtection/riskDetections?$top=500"
    );
    assert_eq!(collect::risk_detections_url(), RISK_DETECTIONS_URL);
    assert_eq!(
        RISK_DETECTIONS_TRIAGED.id,
        "microsoft-entra-id-risk-detections-triaged"
    );
    assert_eq!(
        RISK_DETECTIONS_TRIAGED.version,
        "microsoft-entra-id-risk-detections-triaged@1"
    );
    assert_eq!(
        RISK_DETECTIONS_TRIAGED.permissions,
        &[IDENTITY_RISK_EVENT_READ]
    );

    // All 4 parameters default to unset.
    for param in IDENTITY_PROTECTION_PARAMETERS[0].parameters {
        assert!(
            param.default.is_none(),
            "{} must start unset (ISM-1228 states no universal SLA)",
            param.key
        );
    }

    // min_risk_level validation and normalization.
    for valid in ["high", "medium", "low", " HIGH ", "Medium", "LoW"] {
        let value = SettingValue::Label {
            label: valid.to_owned(),
        };
        assert!(MIN_RISK_LEVEL.accepts(&value), "expected valid: {valid:?}");
        assert_eq!(
            MIN_RISK_LEVEL.normalized(value),
            SettingValue::Label {
                label: valid.trim().to_ascii_lowercase()
            }
        );
    }
    for invalid in [
        "",
        "   ",
        "critical",
        "hidden",
        "none",
        "all",
        "high\n",
        "low\tmedium",
    ] {
        assert!(
            !MIN_RISK_LEVEL.accepts(&SettingValue::Label {
                label: invalid.to_owned()
            }),
            "expected invalid min_risk_level: {invalid:?}"
        );
    }

    // Per-level SLA hour parameters accept positive u32 whole hours and reject 0, negatives,
    // leading zeros, floats, and out-of-range values.
    for param in [
        HIGH_RISK_SLA_HOURS,
        MEDIUM_RISK_SLA_HOURS,
        LOW_RISK_SLA_HOURS,
    ] {
        for valid in ["1", "24", " 72 ", "4294967295"] {
            let value = SettingValue::Label {
                label: valid.to_owned(),
            };
            assert!(
                param.accepts(&value),
                "{} should accept {valid:?}",
                param.key
            );
            assert_eq!(
                param.normalized(value),
                SettingValue::Label {
                    label: valid.trim().to_owned()
                }
            );
        }
        for invalid in [
            "",
            "   ",
            "0",
            "00",
            "024",
            "-1",
            "+24",
            "24.5",
            "4294967296",
            "abc",
            "24\n",
        ] {
            assert!(
                !param.accepts(&SettingValue::Label {
                    label: invalid.to_owned()
                }),
                "{} should reject {invalid:?}",
                param.key
            );
        }
    }

    // Parameter UI metadata matches Choice and Hours(1..=u32::MAX).
    assert_eq!(IDENTITY_PROTECTION_PARAMETER_INPUTS.len(), 4);
    assert_eq!(
        IDENTITY_PROTECTION_PARAMETER_INPUTS[0].input.control,
        Control::Choice
    );
    assert_eq!(
        IDENTITY_PROTECTION_PARAMETER_INPUTS[0].input.options,
        &["high", "medium", "low"]
    );
    for input in &IDENTITY_PROTECTION_PARAMETER_INPUTS[1..] {
        assert_eq!(input.input.control, Control::Hours);
        assert_eq!(
            input.input.bounds,
            Some(Bounds {
                min: 1,
                max: Some(u32::MAX)
            })
        );
    }
}

#[tokio::test]
async fn pass_when_zero_detections_or_triaged_within_sla_or_below_threshold_and_replays_offline() {
    let now = fixed_time();
    let settings = IdentityProtectionSettings::defaults().with_risk_detection_slas(
        "medium",
        4,
        Some(24),
        None,
    );

    // 1. Empty detections list passes with explicit evidence that Microsoft returned no detections.
    let mut fetch = tenant();
    fetch.set(collect::risk_detections_url(), Ok(json!({ "value": [] })));
    let check = run_risk(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert!(check.blocking_settings().is_empty());
    let endpoint_detail = &check
        .observations()
        .iter()
        .find(|fact| fact.key == "endpoint:identity-protection-risk-detections")
        .unwrap()
        .detail;
    assert!(
        endpoint_detail.contains("0 detections returned"),
        "{endpoint_detail}"
    );
    let eval_detail = &check
        .observations()
        .iter()
        .find(|fact| fact.key == "summary:evaluation")
        .unwrap()
        .detail;
    assert!(
        eval_detail.contains("0 detections returned"),
        "{eval_detail}"
    );
    assert!(
        check.description().contains("0 detections returned"),
        "{}",
        check.description()
    );
    assert_eq!(replay_risk(&check).unwrap().outcome, Outcome::Passed);

    // 2. All resolved states (even old, including riskLevel="none" on non-atRisk), exact-boundary
    //    within-SLA atRisk, below-threshold low atRisk older than SLA, across two paginated pages
    //    via @odata.nextLink -> Passed.
    let old = (now - Duration::hours(240)).to_rfc3339();
    let exact_high = (now - Duration::hours(4)).to_rfc3339();
    let within_med = (now - Duration::hours(12)).to_rfc3339();
    let updated = (now - Duration::hours(1)).to_rfc3339();
    let page2 = format!("{GRAPH}/identityProtection/riskDetections?$top=500&$skiptoken=page2");

    let mut fetch = tenant();
    fetch.set(
        collect::risk_detections_url(),
        Ok(json!({
            "value": [
                detection_json("rd-remediated", "leakedCredentials", Some("high"), Some("remediated"), "u1", "a@northwind.example", Some(&old), Some(&updated), "IdentityProtection"),
                detection_json("rd-dismissed", "unfamiliarFeatures", Some("high"), Some("dismissed"), "u2", "b@northwind.example", Some(&old), Some(&updated), "IdentityProtection"),
                detection_json("rd-safe", "impossibleTravel", Some("medium"), Some("confirmedSafe"), "u3", "c@northwind.example", Some(&old), Some(&updated), "IdentityProtection"),
                detection_json("rd-compromised", "anonymousIPAddress", Some("high"), Some("confirmedCompromised"), "u4", "d@northwind.example", Some(&old), Some(&updated), "IdentityProtection"),
                detection_json("rd-none", "maliciousIPAddress", Some("low"), Some("none"), "u5", "e@northwind.example", Some(&old), Some(&updated), "IdentityProtection"),
                detection_json("rd-none-level-closed", "maliciousIPAddress", Some("none"), Some("remediated"), "u9", "i@northwind.example", Some(&old), Some(&updated), "IdentityProtection"),
            ],
            "@odata.nextLink": page2,
        })),
    );
    fetch.set(
        page2,
        Ok(json!({
            "value": [
                // Exact boundary: age == 4h0m0s for high SLA 4h -> within SLA.
                detection_json("rd-exact-high", "leakedCredentials", Some("high"), Some("atRisk"), "u6", "f@northwind.example", Some(&exact_high), Some(&updated), "IdentityProtection"),
                // Within medium SLA (12h <= 24h).
                detection_json("rd-within-med", "unfamiliarFeatures", Some("medium"), Some("atRisk"), "u7", "g@northwind.example", Some(&within_med), Some(&updated), "IdentityProtection"),
                // Below min_risk_level ("medium"): low atRisk 240h old is out of scope.
                detection_json("rd-low-ignored", "anonymousIPAddress", Some("low"), Some("atRisk"), "u8", "h@northwind.example", Some(&old), Some(&updated), "IdentityProtection"),
            ]
        })),
    );

    let check = run_risk(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert_eq!(replay_risk(&check).unwrap().outcome, Outcome::Passed);
}

#[tokio::test]
async fn fail_when_in_scope_at_risk_detection_exceeds_sla_and_records_all_evidence_fields() {
    let now = fixed_time();
    // 1 second past 4h high SLA fails!
    let overdue_high = (now - Duration::hours(4) - Duration::seconds(1)).to_rfc3339();
    let updated = (now - Duration::hours(2)).to_rfc3339();
    let settings =
        IdentityProtectionSettings::defaults().with_risk_detection_slas("high", 4, None, None);

    let mut fetch = tenant();
    fetch.set(
        collect::risk_detections_url(),
        Ok(json!({
            "value": [
                detection_json(
                    "rd-high-overdue",
                    "leakedCredentials",
                    Some("high"),
                    Some("atRisk"),
                    "11111111-1111-4111-8111-111111111111",
                    "alex@northwind.example",
                    Some(&overdue_high),
                    Some(&updated),
                    "IdentityProtection",
                )
            ]
        })),
    );

    let check = run_risk(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::Failed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    let overdue_obs = check
        .observations()
        .iter()
        .find(|fact| fact.key == "overdue-risk-detection:rd-high-overdue")
        .expect("overdue detection observation");
    for expected in [
        "id=rd-high-overdue",
        "riskEventType=leakedCredentials",
        "riskLevel=high",
        "riskState=atRisk",
        "userId=11111111-1111-4111-8111-111111111111",
        "userPrincipalName=alex@northwind.example",
        &format!("detectedDateTime={overdue_high}"),
        &format!("lastUpdatedDateTime={updated}"),
        "source=IdentityProtection",
        "ageHours=4.01 (SLA 4h)",
        &format!("readTime={}", now.to_rfc3339()),
    ] {
        assert!(
            overdue_obs.detail.contains(expected),
            "missing {expected:?} in detail: {}",
            overdue_obs.detail
        );
    }
    assert_eq!(replay_risk(&check).unwrap().outcome, Outcome::Failed);

    // Medium and low atRisk also fail when included by min_risk_level.
    let low_settings = IdentityProtectionSettings::defaults().with_risk_detection_slas(
        "low",
        4,
        Some(24),
        Some(48),
    );
    let overdue_low = (now - Duration::hours(72)).to_rfc3339();
    fetch.set(
        collect::risk_detections_url(),
        Ok(json!({
            "value": [
                detection_json(
                    "rd-low-overdue",
                    "anonymousIPAddress",
                    Some("low"),
                    Some("atRisk"),
                    "22222222-2222-4222-8222-222222222222",
                    "sam@northwind.example",
                    Some(&overdue_low),
                    None,
                    "activeDirectory",
                )
            ]
        })),
    );
    let check = run_risk(&fetch, &low_settings).await;
    assert_eq!(check.outcome(), Outcome::Failed);
    let obs = check
        .observations()
        .iter()
        .find(|fact| fact.key == "overdue-risk-detection:rd-low-overdue")
        .unwrap();
    assert!(obs.detail.contains("ageHours=72 (SLA 48h)"));
    assert!(obs.detail.contains("lastUpdatedDateTime=none"));
    assert_eq!(replay_risk(&check).unwrap().outcome, Outcome::Failed);
}

#[tokio::test]
async fn age_is_measured_against_collection_read_time_not_later_finished_at() {
    let read_time = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    let finished_at = Utc.with_ymd_and_hms(2026, 12, 8, 15, 0, 0).unwrap();
    let cfg = config(&[PRIYA]);
    let mut fetch = tenant();
    // Detected 3h before read_time (within 4h SLA at read_time, even though 6h before finished_at).
    let detected = (read_time - Duration::hours(3)).to_rfc3339();
    fetch.set(
        collect::risk_detections_url(),
        Ok(json!({
            "value": [
                detection_json(
                    "rd-read-time-check",
                    "unfamiliarFeatures",
                    Some("high"),
                    Some("atRisk"),
                    "u1",
                    "u1@northwind.example",
                    Some(&detected),
                    None,
                    "IdentityProtection",
                )
            ]
        })),
    );
    let mut snapshot = collect::snapshot(&fetch, &cfg).await;
    snapshot.risk_detections.observed_at = read_time;
    let settings =
        IdentityProtectionSettings::defaults().with_risk_detection_slas("high", 4, None, None);

    let check = evaluate_risk_detections(
        &snapshot,
        &cfg,
        &settings.risk_detections_triaged,
        read_time,
        finished_at,
    );
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(replay_risk(&check).unwrap().outcome, Outcome::Passed);
}

#[tokio::test]
async fn forbidden_missing_p2_or_permission_degrades_only_this_rule_and_401_stays_distinct() {
    let settings =
        IdentityProtectionSettings::defaults().with_risk_detection_slas("high", 24, None, None);
    let cfg = config(&[PRIYA]);

    // 1. 403 Refused (missing IdentityRiskEvent.Read.All or missing Entra ID P2):
    //    degrades ONLY risk detections rule; primary Admin MFA remains Passed and Complete.
    let mut isolated = single_admin_tenant();
    isolated.set(collect::risk_detections_url(), Err(SourceError::Refused));
    let all = run::collect_all_rules(
        &isolated,
        &cfg,
        &EssentialEightSettings::defaults(),
        &M365Settings::defaults(),
        &settings,
        None,
    )
    .await
    .unwrap();
    assert_eq!(all.primary.0.outcome(), Outcome::Passed);
    assert_eq!(
        all.primary.0.collection().coverage.state(),
        CoverageState::Complete
    );
    assert_eq!(all.additional.len(), 10);
    let risk_check = all.additional.last().unwrap();
    assert_eq!(risk_check.collection().rule.id, RISK_DETECTIONS_TRIAGED.id);
    assert_eq!(risk_check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        risk_check.collection().coverage.state(),
        CoverageState::Unknown
    );
    assert_eq!(
        risk_check.collection().coverage.reasons(),
        &[
            CoverageReason::MissingPermission,
            CoverageReason::OutOfLicence
        ]
    );
    let endpoint_detail = &risk_check
        .observations()
        .iter()
        .find(|fact| fact.key == "endpoint:identity-protection-risk-detections")
        .unwrap()
        .detail;
    assert!(endpoint_detail.contains(IDENTITY_RISK_EVENT_READ));
    assert!(endpoint_detail.contains(ENTRA_ID_P2_LICENCE));
    assert!(risk_check.blocking_settings().is_empty());
    assert_eq!(
        replay_risk(risk_check).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // 2. 404 NotFound -> OutOfLicence only (not MissingPermission).
    let mut fetch_404 = tenant();
    fetch_404.set(collect::risk_detections_url(), Err(SourceError::NotFound));
    let check_404 = run_risk(&fetch_404, &settings).await;
    assert_eq!(check_404.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check_404.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    assert_eq!(
        replay_risk(&check_404).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // 3. 401 Unauthorized (expired credential): SourceUnavailable ONLY, NEVER MissingPermission
    //    and NEVER OutOfLicence.
    let mut fetch_401 = tenant();
    fetch_401.set(
        collect::risk_detections_url(),
        Err(SourceError::Unauthorized),
    );
    let check_401 = run_risk(&fetch_401, &settings).await;
    assert_eq!(check_401.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check_401.collection().coverage.state(),
        CoverageState::Unknown
    );
    assert_eq!(
        check_401.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        !check_401
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    assert_eq!(
        replay_risk(&check_401).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // 4. Token refusal (no token at all) via unread_all_rules -> SourceUnavailable, never blames
    //    IdentityRiskEvent.Read.All.
    let unread = run::unread_all_rules(
        &cfg,
        &EssentialEightSettings::defaults(),
        &M365Settings::defaults(),
        &settings,
        AuthError::Refused,
    );
    assert_eq!(unread.additional.len(), 10);
    let risk_unread = unread.additional.last().unwrap();
    assert_eq!(risk_unread.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        risk_unread.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        !risk_unread
            .observations()
            .iter()
            .any(|fact| fact.detail.contains(IDENTITY_RISK_EVENT_READ))
    );
    assert_eq!(
        replay_risk(risk_unread).unwrap().outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn unset_sla_thresholds_record_insufficient_evidence_with_blocking_settings() {
    let mut fetch = tenant();
    fetch.set(collect::risk_detections_url(), Ok(json!({ "value": [] })));

    let cases: [(&str, IdentityProtectionSettings, &[&str]); 4] = [
        (
            "all unset",
            IdentityProtectionSettings::defaults(),
            &[MIN_RISK_LEVEL.key, HIGH_RISK_SLA_HOURS.key],
        ),
        (
            "min=high, high SLA unset",
            IdentityProtectionSettings::defaults().with_min_risk_level("high"),
            &[HIGH_RISK_SLA_HOURS.key],
        ),
        (
            "min=medium, medium SLA unset",
            IdentityProtectionSettings::defaults()
                .with_min_risk_level("medium")
                .with_high_risk_sla_hours(4),
            &[MEDIUM_RISK_SLA_HOURS.key],
        ),
        (
            "min=low, low SLA unset",
            IdentityProtectionSettings::defaults()
                .with_min_risk_level("low")
                .with_high_risk_sla_hours(4)
                .with_medium_risk_sla_hours(24),
            &[LOW_RISK_SLA_HOURS.key],
        ),
    ];

    for (label, settings, expected_blocking) in cases {
        let check = run_risk(&fetch, &settings).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{label}");
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Partial,
            "{label}"
        );
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::SettingNotSet],
            "{label}"
        );
        assert_eq!(check.blocking_settings(), expected_blocking, "{label}");
        assert_eq!(
            replay_risk(&check).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
    }
}

#[tokio::test]
async fn incomplete_pagination_and_429_rate_limit_never_pass() {
    let now = fixed_time();
    let recent = (now - Duration::hours(1)).to_rfc3339();
    let overdue = (now - Duration::hours(12)).to_rfc3339();
    let settings =
        IdentityProtectionSettings::defaults().with_risk_detection_slas("high", 4, None, None);

    // 1. Bad / cyclic / off-host @odata.nextLink on clean page 1 -> InsufficientEvidence(PaginationGap).
    for bad_next in [
        json!(collect::risk_detections_url()),
        json!("https://evil.example/v1.0/identityProtection/riskDetections?$skiptoken=2"),
        json!(""),
        json!(123),
    ] {
        let mut fetch = tenant();
        fetch.set(
            collect::risk_detections_url(),
            Ok(json!({
                "value": [
                    detection_json("rd-clean", "unfamiliarFeatures", Some("high"), Some("atRisk"), "u1", "u1@northwind.example", Some(&recent), None, "IdentityProtection")
                ],
                "@odata.nextLink": bad_next,
            })),
        );
        let check = run_risk(&fetch, &settings).await;
        assert_eq!(
            check.outcome(),
            Outcome::InsufficientEvidence,
            "bad_next={bad_next}"
        );
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Partial,
            "bad_next={bad_next}"
        );
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::PaginationGap],
            "bad_next={bad_next}"
        );
        assert_eq!(
            replay_risk(&check).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "bad_next={bad_next}"
        );
    }

    // 2. Page 2 returns 429 beyond retry budget -> InsufficientEvidence(RateLimit), never pass.
    let page2 = format!("{GRAPH}/identityProtection/riskDetections?$top=500&$skiptoken=p2");
    let mut fetch_429 = tenant();
    fetch_429.set(
        collect::risk_detections_url(),
        Ok(json!({
            "value": [
                detection_json("rd-p1", "unfamiliarFeatures", Some("high"), Some("remediated"), "u1", "u1@northwind.example", Some(&recent), None, "IdentityProtection")
            ],
            "@odata.nextLink": page2,
        })),
    );
    fetch_429.set(page2.clone(), Err(SourceError::RateLimited));
    let check_429 = run_risk(&fetch_429, &settings).await;
    assert_eq!(check_429.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check_429.collection().coverage.reasons(),
        &[CoverageReason::RateLimit]
    );
    assert_eq!(
        replay_risk(&check_429).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // 3. Page 1 hits 429 directly -> InsufficientEvidence(Unknown, RateLimit).
    let mut fetch_direct_429 = tenant();
    fetch_direct_429.set(
        collect::risk_detections_url(),
        Err(SourceError::RateLimited),
    );
    let direct_429 = run_risk(&fetch_direct_429, &settings).await;
    assert_eq!(direct_429.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        direct_429.collection().coverage.state(),
        CoverageState::Unknown
    );
    assert_eq!(
        direct_429.collection().coverage.reasons(),
        &[CoverageReason::RateLimit]
    );

    // 4. Page 1 already observed an overdue high atRisk detection before page 2 pagination gap ->
    //    Failed (confirmed breach is never masked by later pagination error).
    let mut fetch_breach_gap = tenant();
    fetch_breach_gap.set(
        collect::risk_detections_url(),
        Ok(json!({
            "value": [
                detection_json("rd-overdue-p1", "leakedCredentials", Some("high"), Some("atRisk"), "u1", "u1@northwind.example", Some(&overdue), None, "IdentityProtection")
            ],
            "@odata.nextLink": page2,
        })),
    );
    fetch_breach_gap.set(page2, Err(SourceError::PaginationGap));
    let breach_gap = run_risk(&fetch_breach_gap, &settings).await;
    assert_eq!(breach_gap.outcome(), Outcome::Failed);
    assert_eq!(
        breach_gap.collection().coverage.reasons(),
        &[CoverageReason::PaginationGap]
    );
    assert_eq!(replay_risk(&breach_gap).unwrap().outcome, Outcome::Failed);
}

#[tokio::test]
async fn unparseable_missing_future_detected_datetime_and_hidden_or_unknown_enums_never_pass() {
    let now = fixed_time();
    let future = (now + Duration::hours(1)).to_rfc3339();
    let recent = (now - Duration::hours(1)).to_rfc3339();
    let overdue = (now - Duration::hours(12)).to_rfc3339();
    let settings = IdentityProtectionSettings::defaults().with_risk_detection_slas(
        "low",
        4,
        Some(24),
        Some(48),
    );

    // 1. Non-P2 undecided cases (corrupt/missing/future timestamp, unknown/missing riskState, or
    //    riskLevel="none" on atRisk): InsufficientEvidence without OutOfLicence.
    let non_p2_undecided = [
        (
            "unparseable detectedDateTime on atRisk",
            detection_json(
                "rd-bad-ts",
                "leakedCredentials",
                Some("high"),
                Some("atRisk"),
                "u1",
                "u1@northwind.example",
                Some("not-a-timestamp"),
                None,
                "IdentityProtection",
            ),
        ),
        (
            "unparseable detectedDateTime on remediated",
            detection_json(
                "rd-bad-ts-rem",
                "leakedCredentials",
                Some("high"),
                Some("remediated"),
                "u1",
                "u1@northwind.example",
                Some("2026-13-99"),
                None,
                "IdentityProtection",
            ),
        ),
        (
            "missing detectedDateTime",
            detection_json(
                "rd-null-ts",
                "leakedCredentials",
                Some("high"),
                Some("atRisk"),
                "u1",
                "u1@northwind.example",
                None,
                None,
                "IdentityProtection",
            ),
        ),
        (
            "future detectedDateTime",
            detection_json(
                "rd-future-ts",
                "leakedCredentials",
                Some("high"),
                Some("atRisk"),
                "u1",
                "u1@northwind.example",
                Some(&future),
                None,
                "IdentityProtection",
            ),
        ),
        (
            "unknownFutureValue riskState",
            detection_json(
                "rd-future-state",
                "leakedCredentials",
                Some("high"),
                Some("unknownFutureValue"),
                "u1",
                "u1@northwind.example",
                Some(&recent),
                None,
                "IdentityProtection",
            ),
        ),
        (
            "missing riskState",
            detection_json(
                "rd-null-state",
                "leakedCredentials",
                Some("high"),
                None,
                "u1",
                "u1@northwind.example",
                Some(&recent),
                None,
                "IdentityProtection",
            ),
        ),
        (
            "none riskLevel on atRisk",
            detection_json(
                "rd-none-level-at-risk",
                "leakedCredentials",
                Some("none"),
                Some("atRisk"),
                "u1",
                "u1@northwind.example",
                Some(&recent),
                None,
                "IdentityProtection",
            ),
        ),
    ];

    for (label, item) in non_p2_undecided {
        let mut fetch = tenant();
        fetch.set(
            collect::risk_detections_url(),
            Ok(json!({ "value": [item] })),
        );
        let check = run_risk(&fetch, &settings).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{label}");
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Complete,
            "{label}"
        );
        assert!(
            !check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::OutOfLicence),
            "{label}"
        );
        assert_eq!(
            replay_risk(&check).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
    }

    // 2. P2-required riskLevel (hidden, unknownFutureValue, unrecognized, or missing) across EVERY
    //    riskState (including non-atRisk) and even with missing/unparseable/future detectedDateTime
    //    -> InsufficientEvidence(Unknown, OutOfLicence) naming Microsoft Entra ID P2.
    let p2_required_items = [
        (
            "hidden riskLevel on atRisk",
            detection_json(
                "rd-hidden-at-risk",
                "leakedCredentials",
                Some("hidden"),
                Some("atRisk"),
                "u1",
                "u1@northwind.example",
                Some(&recent),
                None,
                "IdentityProtection",
            ),
        ),
        (
            "hidden riskLevel on remediated (P1 without P2)",
            detection_json(
                "rd-hidden-rem",
                "leakedCredentials",
                Some("hidden"),
                Some("remediated"),
                "u1",
                "u1@northwind.example",
                Some(&recent),
                None,
                "IdentityProtection",
            ),
        ),
        (
            "hidden riskLevel on dismissed",
            detection_json(
                "rd-hidden-dismissed",
                "leakedCredentials",
                Some("hidden"),
                Some("dismissed"),
                "u1",
                "u1@northwind.example",
                Some(&recent),
                None,
                "IdentityProtection",
            ),
        ),
        (
            "hidden riskLevel on confirmedSafe",
            detection_json(
                "rd-hidden-safe",
                "leakedCredentials",
                Some("hidden"),
                Some("confirmedSafe"),
                "u1",
                "u1@northwind.example",
                Some(&recent),
                None,
                "IdentityProtection",
            ),
        ),
        (
            "hidden riskLevel on confirmedCompromised",
            detection_json(
                "rd-hidden-comp",
                "leakedCredentials",
                Some("hidden"),
                Some("confirmedCompromised"),
                "u1",
                "u1@northwind.example",
                Some(&recent),
                None,
                "IdentityProtection",
            ),
        ),
        (
            "hidden riskLevel on none",
            detection_json(
                "rd-hidden-none",
                "leakedCredentials",
                Some("hidden"),
                Some("none"),
                "u1",
                "u1@northwind.example",
                Some(&recent),
                None,
                "IdentityProtection",
            ),
        ),
        (
            "unknownFutureValue riskLevel on remediated",
            detection_json(
                "rd-unknown-level-rem",
                "leakedCredentials",
                Some("unknownFutureValue"),
                Some("remediated"),
                "u1",
                "u1@northwind.example",
                Some(&recent),
                None,
                "IdentityProtection",
            ),
        ),
        (
            "unrecognized riskLevel string on dismissed",
            detection_json(
                "rd-unrecognized-level",
                "leakedCredentials",
                Some("critical"),
                Some("dismissed"),
                "u1",
                "u1@northwind.example",
                Some(&recent),
                None,
                "IdentityProtection",
            ),
        ),
        (
            "null riskLevel on remediated",
            detection_json(
                "rd-null-level-rem",
                "leakedCredentials",
                None,
                Some("remediated"),
                "u1",
                "u1@northwind.example",
                Some(&recent),
                None,
                "IdentityProtection",
            ),
        ),
        (
            "hidden riskLevel with missing detectedDateTime",
            detection_json(
                "rd-hidden-null-ts",
                "leakedCredentials",
                Some("hidden"),
                Some("remediated"),
                "u1",
                "u1@northwind.example",
                None,
                None,
                "IdentityProtection",
            ),
        ),
        (
            "hidden riskLevel with unparseable detectedDateTime",
            detection_json(
                "rd-hidden-bad-ts",
                "leakedCredentials",
                Some("hidden"),
                Some("remediated"),
                "u1",
                "u1@northwind.example",
                Some("not-a-timestamp"),
                None,
                "IdentityProtection",
            ),
        ),
        (
            "hidden riskLevel with future detectedDateTime",
            detection_json(
                "rd-hidden-future-ts",
                "leakedCredentials",
                Some("hidden"),
                Some("remediated"),
                "u1",
                "u1@northwind.example",
                Some(&future),
                None,
                "IdentityProtection",
            ),
        ),
    ];

    for (label, item) in p2_required_items {
        let mut fetch = tenant();
        fetch.set(
            collect::risk_detections_url(),
            Ok(json!({ "value": [item] })),
        );
        let check = run_risk(&fetch, &settings).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{label}");
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Unknown,
            "{label}"
        );
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::OutOfLicence],
            "{label}"
        );
        assert!(check.blocking_settings().is_empty(), "{label}");
        let unverified = check
            .observations()
            .iter()
            .find(|fact| fact.key.starts_with("unverified-risk-detection:"))
            .unwrap_or_else(|| panic!("expected unverified observation for {label}"));
        assert!(
            unverified.detail.contains(ENTRA_ID_P2_LICENCE),
            "{label}: {}",
            unverified.detail
        );
        let counts = check
            .observations()
            .iter()
            .find(|fact| fact.key == "summary:risk-detections")
            .unwrap();
        assert!(
            counts.detail.contains(ENTRA_ID_P2_LICENCE),
            "{label}: {}",
            counts.detail
        );
        let eval = check
            .observations()
            .iter()
            .find(|fact| fact.key == "summary:evaluation")
            .unwrap();
        assert!(
            eval.detail.contains(ENTRA_ID_P2_LICENCE),
            "{label}: {}",
            eval.detail
        );
        assert!(
            check.description().contains(ENTRA_ID_P2_LICENCE),
            "{label}: {}",
            check.description()
        );
        assert_eq!(
            replay_risk(&check).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
    }

    // 3. Mixed overdue atRisk + hidden riskLevel -> InsufficientEvidence (OutOfLicence),
    //    NOT Failed.
    let mut fetch_mixed = tenant();
    fetch_mixed.set(
        collect::risk_detections_url(),
        Ok(json!({
            "value": [
                detection_json(
                    "rd-overdue-high",
                    "leakedCredentials",
                    Some("high"),
                    Some("atRisk"),
                    "u1",
                    "u1@northwind.example",
                    Some(&overdue),
                    None,
                    "IdentityProtection",
                ),
                detection_json(
                    "rd-hidden-closed",
                    "impossibleTravel",
                    Some("hidden"),
                    Some("remediated"),
                    "u2",
                    "u2@northwind.example",
                    Some(&recent),
                    None,
                    "IdentityProtection",
                ),
            ]
        })),
    );
    let check_mixed = run_risk(&fetch_mixed, &settings).await;
    assert_eq!(check_mixed.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check_mixed.collection().coverage.state(),
        CoverageState::Unknown
    );
    assert_eq!(
        check_mixed.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    assert!(check_mixed.blocking_settings().is_empty());
    assert!(check_mixed.description().contains(ENTRA_ID_P2_LICENCE));
    assert!(
        check_mixed
            .observations()
            .iter()
            .find(|fact| fact.key == "summary:evaluation")
            .unwrap()
            .detail
            .contains(ENTRA_ID_P2_LICENCE)
    );
    assert_eq!(
        replay_risk(&check_mixed).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // 4. Unset SLA settings + hidden riskLevel -> OutOfLicence naming Entra ID P2
    //    (no SettingNotSet).
    let mut fetch_unset = tenant();
    fetch_unset.set(
        collect::risk_detections_url(),
        Ok(json!({
            "value": [
                detection_json(
                    "rd-hidden-unset",
                    "leakedCredentials",
                    Some("hidden"),
                    Some("remediated"),
                    "u1",
                    "u1@northwind.example",
                    Some(&recent),
                    None,
                    "IdentityProtection",
                )
            ]
        })),
    );
    let unset = IdentityProtectionSettings::defaults();
    let check_unset = run_risk(&fetch_unset, &unset).await;
    assert_eq!(check_unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check_unset.collection().coverage.state(),
        CoverageState::Unknown
    );
    assert_eq!(
        check_unset.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    assert!(check_unset.blocking_settings().is_empty());
    assert!(check_unset.description().contains(ENTRA_ID_P2_LICENCE));
    assert!(
        check_unset
            .observations()
            .iter()
            .find(|fact| fact.key == "summary:evaluation")
            .unwrap()
            .detail
            .contains(ENTRA_ID_P2_LICENCE)
    );
    assert_eq!(
        replay_risk(&check_unset).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // 5. Hidden riskLevel on page 1 + pagination gap on page 2 -> preserves Partial coverage with
    //    [PaginationGap, OutOfLicence], never SettingNotSet even when SLA settings are unset.
    let page2 = format!("{GRAPH}/identityProtection/riskDetections?$top=500&$skiptoken=p2-hidden");
    let mut fetch_gap_hidden = tenant();
    fetch_gap_hidden.set(
        collect::risk_detections_url(),
        Ok(json!({
            "value": [
                detection_json(
                    "rd-hidden-p1",
                    "leakedCredentials",
                    Some("hidden"),
                    Some("remediated"),
                    "u1",
                    "u1@northwind.example",
                    Some(&recent),
                    None,
                    "IdentityProtection",
                )
            ],
            "@odata.nextLink": page2,
        })),
    );
    fetch_gap_hidden.set(page2, Err(SourceError::PaginationGap));
    for (label, case_settings) in [("set SLA", &settings), ("unset SLA", &unset)] {
        let check_gap = run_risk(&fetch_gap_hidden, case_settings).await;
        assert_eq!(
            check_gap.outcome(),
            Outcome::InsufficientEvidence,
            "{label}"
        );
        assert_eq!(
            check_gap.collection().coverage.state(),
            CoverageState::Partial,
            "{label}"
        );
        assert_eq!(
            check_gap.collection().coverage.reasons(),
            &[CoverageReason::PaginationGap, CoverageReason::OutOfLicence],
            "{label}"
        );
        assert!(check_gap.blocking_settings().is_empty(), "{label}");
        assert!(
            check_gap.description().contains(ENTRA_ID_P2_LICENCE),
            "{label}"
        );
        assert!(
            check_gap
                .observations()
                .iter()
                .find(|fact| fact.key == "summary:evaluation")
                .unwrap()
                .detail
                .contains(ENTRA_ID_P2_LICENCE),
            "{label}"
        );
        assert_eq!(
            replay_risk(&check_gap).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
    }

    // 6. Fail-over-undecided stays intact for non-P2 undecided detections (corrupt timestamp /
    //    unknown riskState alongside an overdue atRisk detection).
    let mut fetch_fail_over_undecided = tenant();
    fetch_fail_over_undecided.set(
        collect::risk_detections_url(),
        Ok(json!({
            "value": [
                detection_json(
                    "rd-overdue-wins",
                    "leakedCredentials",
                    Some("high"),
                    Some("atRisk"),
                    "u1",
                    "u1@northwind.example",
                    Some(&overdue),
                    None,
                    "IdentityProtection",
                ),
                detection_json(
                    "rd-corrupt-ts",
                    "impossibleTravel",
                    Some("high"),
                    Some("remediated"),
                    "u2",
                    "u2@northwind.example",
                    Some("not-a-timestamp"),
                    None,
                    "IdentityProtection",
                ),
                detection_json(
                    "rd-unknown-state",
                    "anonymousIPAddress",
                    Some("medium"),
                    Some("unknownFutureValue"),
                    "u3",
                    "u3@northwind.example",
                    Some(&recent),
                    None,
                    "IdentityProtection",
                ),
            ]
        })),
    );
    let check_fail = run_risk(&fetch_fail_over_undecided, &settings).await;
    assert_eq!(check_fail.outcome(), Outcome::Failed);
    assert_eq!(replay_risk(&check_fail).unwrap().outcome, Outcome::Failed);

    // Direct parser checks for RiskLevel / RiskState variants and invalid shapes.
    let parsed = parse_risk_detections(&[detection_json(
        "RD-1",
        "impossibleTravel",
        Some("HIDDEN"),
        Some("unknownFutureValue"),
        "u1",
        "u1@northwind.example",
        Some(&recent),
        None,
        "IdentityProtection",
    )])
    .unwrap();
    assert_eq!(parsed[0].id, "rd-1");
    assert_eq!(parsed[0].risk_level, Some(RiskLevel::Hidden));
    assert_eq!(parsed[0].risk_state, Some(RiskState::UnknownFutureValue));
    assert_eq!(
        parse_risk_detections(&[json!({ "id": "" })]),
        Err(SourceError::Unavailable)
    );
}

#[tokio::test]
async fn large_overdue_detection_set_trims_to_portable_export_limit_keeping_oldest_first() {
    let now = fixed_time();
    let settings =
        IdentityProtectionSettings::defaults().with_risk_detection_slas("high", 1, None, None);

    // Build 1,500 overdue high-risk detections (> portable::MAX_BYTES if unbounded) where rd-0000
    // is oldest and rd-1499 is newest.
    let items: Vec<Value> = (0..1_500usize)
        .map(|i| {
            let detected = (now - Duration::hours(2_000 - i as i64)).to_rfc3339();
            detection_json(
                &format!("rd-{i:04}"),
                "leakedCredentialsWithExtendedDescriptionForPortableBoundCheck",
                Some("high"),
                Some("atRisk"),
                &format!("00000000-0000-4000-8000-{i:012}"),
                &format!("user-{i:04}@northwind-enterprise.example"),
                Some(&detected),
                Some(&detected),
                "IdentityProtection",
            )
        })
        .collect();
    let mut fetch = tenant();
    fetch.set(
        collect::risk_detections_url(),
        Ok(json!({ "value": items })),
    );

    let check = run_risk(&fetch, &settings).await;
    assert_eq!(check.outcome(), Outcome::Failed);
    assert!(
        portable::fits("northwind", &check),
        "exported bundle must stay within portable::MAX_BYTES"
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|fact| fact.key == "risk-detections-not-listed"),
        "expected trimming notice when detections exceed portable::MAX_BYTES"
    );
    // Oldest breach is preserved first.
    assert!(
        check
            .observations()
            .iter()
            .any(|fact| fact.key == "overdue-risk-detection:rd-0000")
    );
    assert_eq!(replay_risk(&check).unwrap().outcome, Outcome::Failed);
}

#[tokio::test]
async fn replay_judge_rejects_tampered_outcome_counts_timestamps_and_settings() {
    let now = fixed_time();
    let overdue = (now - Duration::hours(12)).to_rfc3339();
    let settings =
        IdentityProtectionSettings::defaults().with_risk_detection_slas("high", 4, None, None);

    let mut fetch = tenant();
    fetch.set(
        collect::risk_detections_url(),
        Ok(json!({
            "value": [
                detection_json("rd-1", "leakedCredentials", Some("high"), Some("atRisk"), "u1", "u1@northwind.example", Some(&overdue), None, "IdentityProtection")
            ]
        })),
    );
    let check = run_risk(&fetch, &settings).await;
    let base = portable::export("northwind", &check).unwrap();

    // 0. Raw byte tampering fails SHA-256 digest verification.
    let bytes = serde_json::to_vec(&base).unwrap();
    let digest = content_digest(&bytes);
    let mut corrupted = bytes.clone();
    corrupted.push(b' ');
    assert!(
        portable::verify_judged(
            &corrupted[..],
            &digest,
            IDENTITY_PROTECTION_RULES,
            &IDENTITY_PROTECTION_JUDGES
        )
        .is_err()
    );

    // 1. Flipped outcome rejected.
    let mut flipped = portable::export("northwind", &check).unwrap();
    flipped.record["outcome"] = json!("passed");
    let flipped = readdress(flipped, RISK_DETECTIONS_TRIAGED.check_prefix);
    assert!(
        flipped
            .replay_judged(IDENTITY_PROTECTION_RULES, &IDENTITY_PROTECTION_JUDGES)
            .is_err()
    );

    // 2. Impossible totalDetections sum rejected.
    let mut bad_total = portable::export("northwind", &check).unwrap();
    bad_total.record["judged"]["totalDetections"] = json!(99);
    let bad_total = readdress(bad_total, RISK_DETECTIONS_TRIAGED.check_prefix);
    assert!(
        bad_total
            .replay_judged(IDENTITY_PROTECTION_RULES, &IDENTITY_PROTECTION_JUDGES)
            .is_err()
    );

    // 3. readAt > finishedAt rejected.
    let mut future_read = portable::export("northwind", &check).unwrap();
    future_read.record["judged"]["readAt"] = json!((now + Duration::minutes(1)).to_rfc3339());
    let future_read = readdress(future_read, RISK_DETECTIONS_TRIAGED.check_prefix);
    assert!(
        future_read
            .replay_judged(IDENTITY_PROTECTION_RULES, &IDENTITY_PROTECTION_JUDGES)
            .is_err()
    );

    // 4. Extra unknown judged field rejected (deny_unknown_fields).
    let mut extra = portable::export("northwind", &check).unwrap();
    extra.record["judged"]["extra"] = json!(true);
    let extra = readdress(extra, RISK_DETECTIONS_TRIAGED.check_prefix);
    assert!(
        extra
            .replay_judged(IDENTITY_PROTECTION_RULES, &IDENTITY_PROTECTION_JUDGES)
            .is_err()
    );

    // 5. Non-normalized operator setting ("HIGH" instead of "high") rejected.
    let mut unnormalized = portable::export("northwind", &check).unwrap();
    unnormalized.record["settings"][0]["value"]["label"] = json!("HIGH");
    let unnormalized = readdress(unnormalized, RISK_DETECTIONS_TRIAGED.check_prefix);
    assert!(
        unnormalized
            .replay_judged(IDENTITY_PROTECTION_RULES, &IDENTITY_PROTECTION_JUDGES)
            .is_err()
    );

    // 6. Verify no credentials appear anywhere in the serialized check or bundle.
    let serialized = serde_json::to_string(&base).unwrap();
    assert!(!serialized.contains("open-compliance-entra-secret"));
    assert!(serialized.contains(&format!("\"id\":\"{TENANT}\"")));

    // 7. Legacy bundle omitting p2RequiredRiskLevelDetections defaults it to 0 and replays cleanly,
    //    while tampering p2RequiredRiskLevelDetections out of sum balance is rejected.
    let mut legacy = portable::export("northwind", &check).unwrap();
    legacy
        .record
        .get_mut("judged")
        .and_then(Value::as_object_mut)
        .unwrap()
        .remove("p2RequiredRiskLevelDetections");
    let legacy = readdress(legacy, RISK_DETECTIONS_TRIAGED.check_prefix);
    assert_eq!(
        legacy
            .replay_judged(IDENTITY_PROTECTION_RULES, &IDENTITY_PROTECTION_JUDGES)
            .unwrap()
            .outcome,
        Outcome::Failed
    );

    let mut bad_p2_sum = portable::export("northwind", &check).unwrap();
    bad_p2_sum.record["judged"]["p2RequiredRiskLevelDetections"] = json!(1);
    let bad_p2_sum = readdress(bad_p2_sum, RISK_DETECTIONS_TRIAGED.check_prefix);
    assert!(
        bad_p2_sum
            .replay_judged(IDENTITY_PROTECTION_RULES, &IDENTITY_PROTECTION_JUDGES)
            .is_err()
    );

    // 8. Tampering a P2-required InsufficientEvidence record (mixed overdue + hidden) to Failed is
    //    rejected by offline replay.
    let recent = (now - Duration::hours(1)).to_rfc3339();
    let mut fetch_p2 = tenant();
    fetch_p2.set(
        collect::risk_detections_url(),
        Ok(json!({
            "value": [
                detection_json("rd-overdue", "leakedCredentials", Some("high"), Some("atRisk"), "u1", "u1@northwind.example", Some(&overdue), None, "IdentityProtection"),
                detection_json("rd-hidden", "impossibleTravel", Some("hidden"), Some("remediated"), "u2", "u2@northwind.example", Some(&recent), None, "IdentityProtection"),
            ]
        })),
    );
    let p2_check = run_risk(&fetch_p2, &settings).await;
    let mut flipped_p2 = portable::export("northwind", &p2_check).unwrap();
    flipped_p2.record["outcome"] = json!("failed");
    let flipped_p2 = readdress(flipped_p2, RISK_DETECTIONS_TRIAGED.check_prefix);
    assert!(
        flipped_p2
            .replay_judged(IDENTITY_PROTECTION_RULES, &IDENTITY_PROTECTION_JUDGES)
            .is_err()
    );
}

#[tokio::test]
async fn collect_without_lease_never_renews_deadline() {
    struct CountingFetch {
        inner: Recorded,
        deadline_renewals: AtomicUsize,
    }

    impl Fetch for CountingFetch {
        async fn get(&self, url: String) -> Result<Value, SourceError> {
            self.inner.get(url).await
        }

        fn renew_deadline(&self) {
            self.deadline_renewals.fetch_add(1, Ordering::SeqCst);
        }
    }

    const AUDIT_Q1: &str = "11111111-1111-4111-8111-111111111111";

    let now = fixed_time();
    let fresh = (now - Duration::hours(1)).to_rfc3339();
    let alerts_p2 = format!("{GRAPH}/security/alerts_v2?$skiptoken=p2");
    let profiles_p2 = format!("{GRAPH}/security/secureScoreControlProfiles?$skiptoken=p2");
    let queries_p2 = format!("{GRAPH}/security/auditLog/queries?$skiptoken=p2");
    let q1_records = format!("{AUDIT_LOG_QUERIES_BASE_URL}/{AUDIT_Q1}/records");
    let q1_records_p2 = format!("{AUDIT_LOG_QUERIES_BASE_URL}/{AUDIT_Q1}/records?$skiptoken=p2");
    let risk_p2 = format!("{GRAPH}/identityProtection/riskDetections?$top=500&$skiptoken=p2");

    let mut inner = tenant();
    inner.set(
        SHAREPOINT_SETTINGS_URL.to_owned(),
        Ok(json!({
            "sharingCapability": "disabled",
            "sharingDomainRestrictionMode": "none",
            "isLegacyAuthProtocolsEnabled": false
        })),
    );
    inner.set(
        SECURITY_ALERTS_V2_URL.to_owned(),
        Ok(json!({
            "value": [{
                "id": "alert-p1",
                "severity": "high",
                "status": "inProgress",
                "createdDateTime": fresh
            }],
            "@odata.nextLink": alerts_p2
        })),
    );
    inner.set(alerts_p2.clone(), Ok(json!({ "value": [] })));
    inner.set(
        SECURE_SCORES_LATEST_URL.to_owned(),
        Ok(json!({
            "value": [{
                "createdDateTime": fresh,
                "enabledServices": ["HasExchange"],
                "controlScores": [{ "controlName": "mfa_admin", "score": 10.0 }]
            }]
        })),
    );
    inner.set(
        SECURE_SCORE_CONTROL_PROFILES_URL.to_owned(),
        Ok(json!({
            "value": [{ "id": "mfa_admin", "maxScore": 10.0, "deprecated": false }],
            "@odata.nextLink": profiles_p2
        })),
    );
    inner.set(profiles_p2.clone(), Ok(json!({ "value": [] })));
    inner.set(
        AUDIT_LOG_QUERIES_URL.to_owned(),
        Ok(json!({
            "value": [{
                "id": AUDIT_Q1,
                "status": "succeeded",
                "filterStartDateTime": null,
                "filterEndDateTime": null,
                "isRecordCountLimitExceeded": false
            }],
            "@odata.nextLink": queries_p2
        })),
    );
    inner.set(queries_p2.clone(), Ok(json!({ "value": [] })));
    inner.set(
        q1_records,
        Ok(json!({
            "value": [{
                "id": "rec-1",
                "service": "Exchange",
                "createdDateTime": fresh
            }],
            "@odata.nextLink": q1_records_p2
        })),
    );
    inner.set(q1_records_p2.clone(), Ok(json!({ "value": [] })));
    inner.set(
        collect::risk_detections_url(),
        Ok(json!({
            "value": [
                detection_json("rd-p1", "leakedCredentials", Some("high"), Some("remediated"), "u1", "u1@northwind.example", Some(&fresh), None, "IdentityProtection")
            ],
            "@odata.nextLink": risk_p2
        })),
    );
    inner.set(risk_p2.clone(), Ok(json!({ "value": [] })));

    let fetch = CountingFetch {
        inner,
        deadline_renewals: AtomicUsize::new(0),
    };
    let cfg = config(&[PRIYA]);
    let m365 = M365Settings::defaults()
        .with_sharepoint_sharing("disabled", "none", true)
        .with_security_alerts_triage(&["high"], 24)
        .with_secure_score_controls(&["mfa_admin"], 7)
        .with_audit_log_activity(&["exchange"], 7);
    let ip =
        IdentityProtectionSettings::defaults().with_risk_detection_slas("high", 24, None, None);

    let with_m365 = run::collect_all_with_m365(
        &fetch,
        &cfg,
        &EssentialEightSettings::defaults(),
        &m365,
        None,
    )
    .await
    .unwrap();
    assert_eq!(with_m365.additional.len(), 9);
    assert_eq!(fetch.deadline_renewals.load(Ordering::SeqCst), 0);

    let all_rules = run::collect_all_rules(
        &fetch,
        &cfg,
        &EssentialEightSettings::defaults(),
        &m365,
        &ip,
        None,
    )
    .await
    .unwrap();
    assert_eq!(all_rules.additional.len(), 10);
    assert_eq!(fetch.deadline_renewals.load(Ordering::SeqCst), 0);

    // Confirm multi-page listings actually executed their next-page callbacks while lease == None.
    let requested = fetch.inner.requested.lock().unwrap();
    for page in [alerts_p2, profiles_p2, queries_p2, q1_records_p2, risk_p2] {
        assert!(
            requested.iter().any(|u| u == &page),
            "expected paginated request for {page}"
        );
    }
}
