//! Contract, batching, and offline-replay fixture tests for
//! `aws-security-findings-timely-triage` (IAN-501, `ISM-1228`).

use chrono::{DateTime, Duration as ChronoDuration, Utc};

use super::{
    ACCOUNT, CallError, CoverageReason, CoverageState, EU, Fake, GuardDutyDetector,
    GuardDutyFinding, Outcome, Page, PasswordStandard, SecurityHubThreatFinding, US, collect,
    details, healthy, lease, page, regions, replayed, rules, settled_with,
};
use crate::aws_connector::essential_eight_settings::{
    CRITICAL_TRIAGE_SLA_HOURS, EssentialEightSettings, HIGH_TRIAGE_SLA_HOURS, LOW_TRIAGE_SLA_HOURS,
    MEDIUM_TRIAGE_SLA_HOURS, SECURITYHUB_THREAT_PRODUCTS, TRIAGE_MIN_SEVERITY,
};

fn triage_settings() -> EssentialEightSettings {
    EssentialEightSettings::defaults()
        .with_triage_min_severity("low")
        .with_critical_triage_sla_hours(4)
        .with_high_triage_sla_hours(24)
        .with_medium_triage_sla_hours(72)
        .with_low_triage_sla_hours(168)
}

async fn evaluated(
    fake: &Fake,
    settings: &EssentialEightSettings,
) -> (collect::Evaluation, DateTime<Utc>) {
    let (evaluations, finished_at) = collect::run_all(
        fake,
        &regions(),
        &PasswordStandard::default(),
        settings,
        &super::identity_center::healthy_settings(),
        &super::identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await;
    let eval = evaluations
        .into_iter()
        .find(|(identity, _)| identity.id == rules::SECURITY_FINDINGS_TIMELY_TRIAGE.id)
        .unwrap()
        .1;
    (eval, finished_at)
}

fn gd_finding(
    id: &str,
    severity: Option<f64>,
    archived: Option<bool>,
    created_at: Option<DateTime<Utc>>,
) -> GuardDutyFinding {
    GuardDutyFinding {
        id: id.to_owned(),
        finding_type: Some("UnauthorizedAccess:EC2/SSHBruteForce".to_owned()),
        title: Some("SSH brute force".to_owned()),
        severity,
        archived,
        resource_id: Some("i-0lnx123456789abcd".to_owned()),
        created_at,
        updated_at: created_at,
        created_at_unparseable: false,
    }
}

fn sh_finding(
    id: &str,
    product: Option<&str>,
    severity: Option<&str>,
    record_state: Option<&str>,
    workflow_status: Option<&str>,
    has_compliance_control: bool,
    created_at: Option<DateTime<Utc>>,
) -> SecurityHubThreatFinding {
    SecurityHubThreatFinding {
        id: id.to_owned(),
        product_name: product.map(str::to_owned),
        title: Some("Suspicious command and control traffic".to_owned()),
        finding_type: Some("TTPs/Command and Control".to_owned()),
        severity_label: severity.map(str::to_owned),
        record_state: record_state.map(str::to_owned),
        workflow_status: workflow_status.map(str::to_owned),
        has_compliance_control,
        resource_id: Some("i-0lnx123456789abcd".to_owned()),
        created_at,
        updated_at: created_at,
        created_at_unparseable: false,
    }
}

#[tokio::test]
async fn security_findings_triage_passes_within_sla_archived_notified_resolved_and_cspm_ignored() {
    let mut fake = healthy();
    let us_det = format!("detector-{US}");
    let settings = triage_settings();

    // Acceptance 1(a) & 1(d): archived GuardDuty, within-SLA GuardDuty (exact boundary 24h),
    // informational GuardDuty (<1.0), Security Hub NOTIFIED, RESOLVED, SUPPRESSED, CSPM posture
    // control, and within-SLA NEW threat finding all pass.
    fake.guardduty_finding_ids.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec![
            "gd-archived".to_owned(),
            "gd-exact-boundary".to_owned(),
            "gd-info".to_owned(),
        ]),
    );
    fake.guardduty_findings.insert(
        (US.to_owned(), us_det),
        Ok(vec![
            gd_finding(
                "gd-archived",
                Some(9.5),
                Some(true),
                Some(fake.now_utc - ChronoDuration::hours(200)),
            ),
            gd_finding(
                "gd-exact-boundary",
                Some(8.0),
                Some(false),
                Some(fake.now_utc - ChronoDuration::hours(24)),
            ),
            gd_finding(
                "gd-info",
                Some(0.5),
                Some(false),
                Some(fake.now_utc - ChronoDuration::hours(500)),
            ),
        ]),
    );
    fake.security_hub_threat_findings.insert(
        (US.to_owned(), None),
        page(vec![
            sh_finding(
                "sh-notified",
                Some("GuardDuty"),
                Some("CRITICAL"),
                Some("ACTIVE"),
                Some("NOTIFIED"),
                false,
                Some(fake.now_utc - ChronoDuration::hours(120)),
            ),
            sh_finding(
                "sh-resolved",
                Some("Macie"),
                Some("HIGH"),
                Some("ACTIVE"),
                Some("RESOLVED"),
                false,
                Some(fake.now_utc - ChronoDuration::hours(120)),
            ),
            sh_finding(
                "sh-suppressed",
                Some("Inspector"),
                Some("HIGH"),
                Some("ACTIVE"),
                Some("SUPPRESSED"),
                false,
                Some(fake.now_utc - ChronoDuration::hours(120)),
            ),
            sh_finding(
                "sh-cspm-posture",
                Some("Security Hub"),
                Some("CRITICAL"),
                Some("ACTIVE"),
                Some("NEW"),
                true,
                Some(fake.now_utc - ChronoDuration::hours(500)),
            ),
            sh_finding(
                "sh-info",
                Some("Macie"),
                Some("INFORMATIONAL"),
                Some("ACTIVE"),
                Some("NEW"),
                false,
                Some(fake.now_utc - ChronoDuration::hours(500)),
            ),
            sh_finding(
                "sh-within-sla",
                Some("Macie"),
                Some("CRITICAL"),
                Some("ACTIVE"),
                Some("NEW"),
                false,
                Some(fake.now_utc - ChronoDuration::hours(3)),
            ),
        ]),
    );

    let (eval, finished_at) = evaluated(&fake, &settings).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::SECURITY_FINDINGS_TIMELY_TRIAGE,
        eval,
        fake.now_utc,
        finished_at,
    );
    let record = serde_json::to_value(&check).unwrap();
    let serialized = record.to_string();
    assert!(!serialized.contains("AKIA") && !serialized.contains("aws_secret"));
    let verified = replayed(
        record.clone(),
        rules::SECURITY_FINDINGS_TIMELY_TRIAGE.check_prefix,
    )
    .unwrap();
    assert_eq!(verified.outcome, Outcome::Passed);

    // Offline replay must reflect tightened SLA settings (high 24h -> 12h flips gd-exact-boundary
    // from pass to fail, so keeping outcome="passed" with tightened settings fails verification).
    let mut tightened = record.clone();
    for entry in tightened["settings"].as_array_mut().unwrap() {
        if entry["key"] == HIGH_TRIAGE_SLA_HOURS.key {
            entry["state"] = serde_json::json!("operator");
            entry["value"] = serde_json::json!({ "kind": "label", "label": "12" });
        }
    }
    assert!(
        replayed(
            tightened.clone(),
            rules::SECURITY_FINDINGS_TIMELY_TRIAGE.check_prefix,
        )
        .is_err(),
        "replay must reject outcome=passed when high SLA is tightened below finding age"
    );
    tightened["outcome"] = serde_json::Value::String("failed".to_owned());
    assert_eq!(
        replayed(
            tightened,
            rules::SECURITY_FINDINGS_TIMELY_TRIAGE.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::Failed
    );

    // Stripping judged payload from a judged receipt must fail offline replay.
    let mut stripped_judged = record;
    stripped_judged.as_object_mut().unwrap().remove("judged");
    assert!(
        replayed(
            stripped_judged,
            rules::SECURITY_FINDINGS_TIMELY_TRIAGE.check_prefix,
        )
        .is_err()
    );
}

#[tokio::test]
async fn security_findings_triage_fails_on_overdue_guardduty_and_security_hub_findings() {
    let us_det = format!("detector-{US}");
    let settings = triage_settings();

    // Acceptance 1(b): Unarchived High GuardDuty finding (severity 8.0) 1 second past 24h SLA -> Failed.
    let mut fake = healthy();
    fake.guardduty_finding_ids.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec!["gd-high-overdue".to_owned()]),
    );
    fake.guardduty_findings.insert(
        (US.to_owned(), us_det.clone()),
        Ok(vec![gd_finding(
            "gd-high-overdue",
            Some(8.0),
            Some(false),
            Some(fake.now_utc - ChronoDuration::hours(24) - ChronoDuration::seconds(1)),
        )]),
    );
    let (eval, finished_at) = evaluated(&fake, &settings).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let text = details(&eval);
    assert!(
        text.contains("gd-high-overdue")
            && text.contains("GuardDuty")
            && text.contains("8.0")
            && text.contains("high")
            && text.contains("archived=false")
            && text.contains("i-0lnx123456789abcd")
            && text.contains("24h 1s")
            && text.contains("24h high triage SLA"),
        "overdue GuardDuty evidence incomplete: {text}"
    );
    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::SECURITY_FINDINGS_TIMELY_TRIAGE,
        eval,
        fake.now_utc,
        finished_at,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&check).unwrap(),
            rules::SECURITY_FINDINGS_TIMELY_TRIAGE.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::Failed
    );

    // Acceptance 1(c): ACTIVE Security Hub threat finding with Workflow.Status=NEW past SLA -> Failed.
    let mut fake = healthy();
    fake.security_hub_threat_findings.insert(
        (US.to_owned(), None),
        page(vec![sh_finding(
            "sh-crit-overdue",
            Some("Macie"),
            Some("CRITICAL"),
            Some("ACTIVE"),
            Some("NEW"),
            false,
            Some(fake.now_utc - ChronoDuration::hours(5)),
        )]),
    );
    let (eval, finished_at) = evaluated(&fake, &settings).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let text = details(&eval);
    assert!(
        text.contains("sh-crit-overdue")
            && text.contains("Security Hub (Macie)")
            && text.contains("CRITICAL")
            && text.contains("workflow=NEW")
            && text.contains("5h")
            && text.contains("4h critical triage SLA"),
        "overdue Security Hub evidence incomplete: {text}"
    );
    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::SECURITY_FINDINGS_TIMELY_TRIAGE,
        eval,
        fake.now_utc,
        finished_at,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&check).unwrap(),
            rules::SECURITY_FINDINGS_TIMELY_TRIAGE.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::Failed
    );

    // Overdue Medium finding is ignored when min_severity is raised to High.
    let mut fake = healthy();
    fake.guardduty_finding_ids.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec!["gd-med-old".to_owned()]),
    );
    fake.guardduty_findings.insert(
        (US.to_owned(), us_det),
        Ok(vec![gd_finding(
            "gd-med-old",
            Some(5.5),
            Some(false),
            Some(fake.now_utc - ChronoDuration::hours(200)),
        )]),
    );
    let high_only = EssentialEightSettings::defaults()
        .with_triage_min_severity("high")
        .with_critical_triage_sla_hours(4)
        .with_high_triage_sla_hours(24);
    assert_eq!(
        settled_with(&fake, rules::SECURITY_FINDINGS_TIMELY_TRIAGE, &high_only).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

#[tokio::test]
async fn security_findings_triage_batches_guardduty_get_findings_at_50_and_applies_product_filter()
{
    let mut fake = healthy();
    let us_det = format!("detector-{US}");
    let settings = triage_settings().with_securityhub_threat_products(&["GuardDuty", "Macie"]);

    // 120 unarchived GuardDuty finding IDs split across 3 ListFindings pages -> GetFindings
    // must be called in batches of [50, 50, 20] (never > 50).
    let ids_p1: Vec<String> = (0..50).map(|i| format!("gd-f-{i:03}")).collect();
    let ids_p2: Vec<String> = (50..100).map(|i| format!("gd-f-{i:03}")).collect();
    let ids_p3: Vec<String> = (100..120).map(|i| format!("gd-f-{i:03}")).collect();

    fake.guardduty_finding_ids.insert(
        (US.to_owned(), us_det.clone(), None),
        Ok(Page {
            items: ids_p1,
            next: Some("p2".to_owned()),
        }),
    );
    fake.guardduty_finding_ids.insert(
        (US.to_owned(), us_det.clone(), Some("p2".to_owned())),
        Ok(Page {
            items: ids_p2,
            next: Some("p3".to_owned()),
        }),
    );
    fake.guardduty_finding_ids.insert(
        (US.to_owned(), us_det.clone(), Some("p3".to_owned())),
        page(ids_p3),
    );

    let mut all_gd: Vec<GuardDutyFinding> = (0..119)
        .map(|i| {
            gd_finding(
                &format!("gd-f-{i:03}"),
                Some(2.0),
                Some(false),
                Some(fake.now_utc - ChronoDuration::hours(2)),
            )
        })
        .collect();
    // Place the single overdue finding in the 3rd batch (>100th ID).
    all_gd.push(gd_finding(
        "gd-f-119",
        Some(9.2),
        Some(false),
        Some(fake.now_utc - ChronoDuration::hours(10)),
    ));
    fake.guardduty_findings
        .insert((US.to_owned(), us_det), Ok(all_gd));

    // Security Hub returns an overdue Inspector finding that is excluded by the product filter.
    fake.security_hub_threat_findings.insert(
        (US.to_owned(), None),
        page(vec![sh_finding(
            "sh-inspector-ignored",
            Some("Inspector"),
            Some("CRITICAL"),
            Some("ACTIVE"),
            Some("NEW"),
            false,
            Some(fake.now_utc - ChronoDuration::hours(500)),
        )]),
    );

    let (eval, finished_at) = evaluated(&fake, &settings).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let text = details(&eval);
    assert!(
        text.contains("gd-f-119"),
        "missing 3rd-batch finding: {text}"
    );
    assert!(
        !text.contains("sh-inspector-ignored"),
        "non-matching product must be excluded: {text}"
    );

    let batches = fake.guardduty_get_findings_batches.lock().unwrap().clone();
    assert_eq!(batches, vec![50, 50, 20]);
    assert!(batches.iter().all(|&n| n <= 50));

    let expected_products = settings
        .security_findings_triage
        .names(SECURITYHUB_THREAT_PRODUCTS.key)
        .unwrap();
    let products_queried = fake
        .security_hub_threat_products_queried
        .lock()
        .unwrap()
        .clone();
    assert!(!products_queried.is_empty());
    assert!(products_queried.iter().all(|p| p == &expected_products));

    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::SECURITY_FINDINGS_TIMELY_TRIAGE,
        eval,
        fake.now_utc,
        finished_at,
    );
    let record = serde_json::to_value(&check).unwrap();
    assert_eq!(
        replayed(
            record.clone(),
            rules::SECURITY_FINDINGS_TIMELY_TRIAGE.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::Failed
    );

    // Mutating securityhub_threat_products on the receipt must fail consistency verification.
    let mut bad_products = record;
    for entry in bad_products["settings"].as_array_mut().unwrap() {
        if entry["key"] == SECURITYHUB_THREAT_PRODUCTS.key {
            entry["state"] = serde_json::json!("operator");
            entry["value"] = serde_json::json!({ "kind": "names", "names": ["guardduty"] });
        }
    }
    assert!(
        replayed(
            bad_products,
            rules::SECURITY_FINDINGS_TIMELY_TRIAGE.check_prefix,
        )
        .is_err()
    );
}

#[tokio::test]
async fn security_findings_triage_unset_settings_disabled_services_and_errors_never_pass() {
    let us_det = format!("detector-{US}");

    // Acceptance 1(e): All triage SLA settings unset -> InsufficientEvidence + SettingNotSet.
    let fake = healthy();
    let defaults = EssentialEightSettings::defaults();
    let (eval, finished_at) = evaluated(&fake, &defaults).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(eval.blocking_settings.contains(&TRIAGE_MIN_SEVERITY.key));
    assert!(
        eval.blocking_settings
            .contains(&CRITICAL_TRIAGE_SLA_HOURS.key)
    );
    assert!(eval.blocking_settings.contains(&HIGH_TRIAGE_SLA_HOURS.key));
    assert!(
        eval.blocking_settings
            .contains(&MEDIUM_TRIAGE_SLA_HOURS.key)
    );
    assert!(eval.blocking_settings.contains(&LOW_TRIAGE_SLA_HOURS.key));
    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::SECURITY_FINDINGS_TIMELY_TRIAGE,
        eval,
        fake.now_utc,
        finished_at,
    );
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&check).unwrap(),
            rules::SECURITY_FINDINGS_TIMELY_TRIAGE.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::InsufficientEvidence
    );

    // Unset min_severity even when per-band SLAs are configured -> InsufficientEvidence (#15/#16).
    let mut overdue_fake = healthy();
    overdue_fake.guardduty_finding_ids.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec!["gd-old".to_owned()]),
    );
    overdue_fake.guardduty_findings.insert(
        (US.to_owned(), us_det.clone()),
        Ok(vec![gd_finding(
            "gd-old",
            Some(9.5),
            Some(false),
            Some(overdue_fake.now_utc - ChronoDuration::hours(48)),
        )]),
    );
    let no_min = EssentialEightSettings::defaults()
        .with_critical_triage_sla_hours(4)
        .with_high_triage_sla_hours(24);
    assert_eq!(
        settled_with(
            &overdue_fake,
            rules::SECURITY_FINDINGS_TIMELY_TRIAGE,
            &no_min
        )
        .await
        .0,
        Outcome::InsufficientEvidence
    );

    // min_severity=high with critical SLA unset: clean findings -> InsufficientEvidence + SettingNotSet;
    // overdue High finding still fails.
    let partial_sla = EssentialEightSettings::defaults()
        .with_triage_min_severity("high")
        .with_high_triage_sla_hours(24);
    let (eval, _) = evaluated(&fake, &partial_sla).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(eval.blocking_settings, vec![CRITICAL_TRIAGE_SLA_HOURS.key]);
    let mut overdue_high = healthy();
    overdue_high.guardduty_finding_ids.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec!["gd-hi".to_owned()]),
    );
    overdue_high.guardduty_findings.insert(
        (US.to_owned(), us_det.clone()),
        Ok(vec![gd_finding(
            "gd-hi",
            Some(8.0),
            Some(false),
            Some(overdue_high.now_utc - ChronoDuration::hours(30)),
        )]),
    );
    assert_eq!(
        settled_with(
            &overdue_high,
            rules::SECURITY_FINDINGS_TIMELY_TRIAGE,
            &partial_sla
        )
        .await
        .0,
        Outcome::Failed
    );

    let settings = triage_settings();

    // Acceptance 2: Neither GuardDuty nor Security Hub enabled in a Region -> InsufficientEvidence.
    let mut fake = healthy();
    fake.guardduty_detector.insert(
        (US.to_owned(), us_det.clone()),
        Ok(GuardDutyDetector {
            id: us_det.clone(),
            status: Some("DISABLED".to_owned()),
            features: Vec::new(),
        }),
    );
    fake.hub.insert(US.to_owned(), Ok(false));
    let (eval, finished_at) = evaluated(&fake, &settings).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::SECURITY_FINDINGS_TIMELY_TRIAGE,
        eval,
        fake.now_utc,
        finished_at,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&check).unwrap(),
            rules::SECURITY_FINDINGS_TIMELY_TRIAGE.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::InsufficientEvidence
    );

    // One service active per Region (GuardDuty-only in US, Security-Hub-only in EU) -> Passed.
    let mut fake = healthy();
    fake.hub.insert(US.to_owned(), Ok(false));
    fake.detectors
        .insert((EU.to_owned(), None), page(Vec::new()));
    assert_eq!(
        settled_with(&fake, rules::SECURITY_FINDINGS_TIMELY_TRIAGE, &settings).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Acceptance 2: Denied GuardDuty ListFindings -> InsufficientEvidence (MissingPermission).
    let mut fake = healthy();
    fake.guardduty_finding_ids.insert(
        (US.to_owned(), us_det.clone(), None),
        Err(CallError::Denied),
    );
    assert_eq!(
        settled_with(&fake, rules::SECURITY_FINDINGS_TIMELY_TRIAGE, &settings).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );

    // Acceptance 2: HTTP 429 throttled Security Hub GetFindings -> InsufficientEvidence (RateLimit).
    let mut fake = healthy();
    fake.security_hub_threat_findings
        .insert((US.to_owned(), None), Err(CallError::Throttled));
    assert_eq!(
        settled_with(&fake, rules::SECURITY_FINDINGS_TIMELY_TRIAGE, &settings).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );

    // Acceptance 2: Truncated Security Hub pagination (page 2 fails) -> InsufficientEvidence.
    let mut fake = healthy();
    fake.security_hub_threat_findings.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: Vec::new(),
            next: Some("sh-page-2".to_owned()),
        }),
    );
    fake.security_hub_threat_findings.insert(
        (US.to_owned(), Some("sh-page-2".to_owned())),
        Err(CallError::Unavailable),
    );
    assert_eq!(
        settled_with(&fake, rules::SECURITY_FINDINGS_TIMELY_TRIAGE, &settings)
            .await
            .0,
        Outcome::InsufficientEvidence
    );

    // Future createdAt timestamp and unparseable timestamp -> InsufficientEvidence & replays cleanly.
    let mut fake = healthy();
    fake.guardduty_finding_ids.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec!["gd-future".to_owned(), "gd-unparseable".to_owned()]),
    );
    let mut unparseable = gd_finding("gd-unparseable", Some(8.0), Some(false), None);
    unparseable.created_at_unparseable = true;
    fake.guardduty_findings.insert(
        (US.to_owned(), us_det),
        Ok(vec![
            gd_finding(
                "gd-future",
                Some(8.0),
                Some(false),
                Some(fake.now_utc + ChronoDuration::minutes(10)),
            ),
            unparseable,
        ]),
    );
    let (eval, finished_at) = evaluated(&fake, &settings).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::SECURITY_FINDINGS_TIMELY_TRIAGE,
        eval,
        fake.now_utc,
        finished_at,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&check).unwrap(),
            rules::SECURITY_FINDINGS_TIMELY_TRIAGE.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::InsufficientEvidence
    );

    // Unrecognized Security Hub severity label -> InsufficientEvidence.
    let mut fake = healthy();
    fake.security_hub_threat_findings.insert(
        (US.to_owned(), None),
        page(vec![sh_finding(
            "sh-unknown-sev",
            Some("Macie"),
            Some("UNKNOWN_BAND"),
            Some("ACTIVE"),
            Some("NEW"),
            false,
            Some(fake.now_utc - ChronoDuration::hours(1)),
        )]),
    );
    assert_eq!(
        settled_with(&fake, rules::SECURITY_FINDINGS_TIMELY_TRIAGE, &settings)
            .await
            .0,
        Outcome::InsufficientEvidence
    );
}
