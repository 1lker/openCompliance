//! Unit, parser, error-classification, parameter-validation, observation-trimming, and
//! offline-replay tests for Microsoft Entra ID Protection risk detections timely triage
//! (`IAN-523`). No test calls Microsoft.

use chrono::{Duration, TimeZone, Utc};
use open_compliance_google_workspace::portable::digest as content_digest;
use serde_json::{Value, json};

use super::{PRIYA, Recorded, config, tenant};
use crate::{
    connector_contract::{CheckResult, CoverageReason, CoverageState, Outcome, portable},
    entra::{
        collect::{self},
        risk_detections::{
            IDENTITY_PROTECTION_JUDGES, IDENTITY_PROTECTION_RULES, IdentityProtectionSettings,
        },
        rules::{self},
        source::{GRAPH, SourceError},
    },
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
    fetch_breach_gap.set(page2.clone(), Ok(json!({"value": []})));
    let complete = run_risk(&fetch_breach_gap, &settings).await;
    assert_eq!(
        complete.failing_resources()[0].id,
        "risk-detection/rd-overdue-p1"
    );
    assert_eq!(replay_risk(&complete).unwrap().outcome, Outcome::Failed);
    fetch_breach_gap.set(page2, Err(SourceError::PaginationGap));
    let breach_gap = run_risk(&fetch_breach_gap, &settings).await;
    assert!(breach_gap.failing_resources().is_empty());
    assert_eq!(breach_gap.outcome(), Outcome::Failed);
    assert_eq!(
        breach_gap.collection().coverage.reasons(),
        &[CoverageReason::PaginationGap]
    );
    assert_eq!(replay_risk(&breach_gap).unwrap().outcome, Outcome::Failed);
}
