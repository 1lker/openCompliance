//! Contract, batching, and offline-replay fixture tests for
//! `aws-security-findings-timely-triage` (`ISM-1228`).

use aws_sdk_guardduty::types::{AccessKeyDetails, Finding, Resource as GuardDutyResource, Service};
use aws_sdk_securityhub::types::{
    AssociatedStandard, AwsIamAccessKeyDetails, AwsSecurityFinding, Compliance, ComplianceStatus,
    RecordState, Resource as SecurityHubResource, ResourceDetails, Severity, SeverityLabel,
    Workflow, WorkflowStatus,
};
use chrono::{DateTime, Duration as ChronoDuration, TimeZone, Utc};
use sha2::{Digest as _, Sha256};

use super::{
    ACCOUNT, CallError, CoverageReason, CoverageState, EU, GuardDutyDetector, GuardDutyFinding,
    Outcome, Page, RuleIdentity, SecurityHubThreatFinding, US, collect, details, eval_rule,
    healthy, page, regions, replay_eval, replayed, rules, settled_with,
};
use crate::{
    aws_connector::{
        essential_eight_settings::{
            CRITICAL_TRIAGE_SLA_HOURS, EssentialEightSettings, HIGH_TRIAGE_SLA_HOURS,
            LOW_TRIAGE_SLA_HOURS, MEDIUM_TRIAGE_SLA_HOURS, SECURITYHUB_THREAT_PRODUCTS,
            TRIAGE_MIN_SEVERITY,
        },
        sdk::{parse_guardduty_finding, parse_security_hub_threat_finding},
    },
    connector_contract::portable,
    test_settings::{SECURITYHUB_MAX_PRODUCT_FILTERS, Value as SettingValue},
};

const RULE: RuleIdentity = rules::SECURITY_FINDINGS_TIMELY_TRIAGE;

fn triage_settings() -> EssentialEightSettings {
    EssentialEightSettings::defaults()
        .with_triage_min_severity("low")
        .with_critical_triage_sla_hours(4)
        .with_high_triage_sla_hours(24)
        .with_medium_triage_sla_hours(72)
        .with_low_triage_sla_hours(168)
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

    let (eval, finished_at) = eval_rule(&fake, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    let check = collect::result(ACCOUNT, &regions(), RULE, eval, fake.now_utc, finished_at);
    let record = serde_json::to_value(&check).unwrap();
    let verified = replayed(record.clone(), RULE.check_prefix).unwrap();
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
    let (eval, finished_at) = eval_rule(&fake, &settings, RULE).await;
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
    assert_eq!(
        replay_eval(&fake, RULE, eval, finished_at).unwrap(),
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
    let (eval, finished_at) = eval_rule(&fake, &settings, RULE).await;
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
    assert_eq!(
        replay_eval(&fake, RULE, eval, finished_at).unwrap(),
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

    let (eval, finished_at) = eval_rule(&fake, &settings, RULE).await;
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
    let (eval, finished_at) = eval_rule(&fake, &defaults, RULE).await;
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
    let (eval, _) = eval_rule(&fake, &partial_sla, RULE).await;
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
    let (eval, finished_at) = eval_rule(&fake, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        replay_eval(&fake, RULE, eval, finished_at).unwrap(),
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
    let (eval, finished_at) = eval_rule(&fake, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        replay_eval(&fake, RULE, eval, finished_at).unwrap(),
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
        settled_with(&fake, RULE, &settings).await.0,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn security_hub_iam_access_key_overdue_finding_redacts_key_id_and_shortens_finding_arn() {
    let mut fake = healthy();
    let us_det = format!("detector-{US}");
    let settings = triage_settings();

    let overdue_crit = (fake.now_utc - ChronoDuration::hours(6)).to_rfc3339();
    let overdue_high = (fake.now_utc - ChronoDuration::hours(30)).to_rfc3339();

    let raw_sh_with_principal = AwsSecurityFinding::builder()
        .id("arn:aws:guardduty:us-east-1:111122223333:detector/abc/finding/deadbeef")
        .aws_account_id(ACCOUNT)
        .region(US)
        .product_name("GuardDuty")
        .title("IAM access key compromised")
        .types("UnauthorizedAccess:IAMUser/MaliciousIPCaller")
        .severity(
            Severity::builder()
                .label(SeverityLabel::from("CRITICAL"))
                .build(),
        )
        .record_state(RecordState::from("ACTIVE"))
        .workflow(
            Workflow::builder()
                .status(WorkflowStatus::from("NEW"))
                .build(),
        )
        .resources(
            SecurityHubResource::builder()
                .r#type("AwsIamAccessKey")
                .id("AWS::IAM::AccessKey:AKIAIOSFODNN7EXAMPLE")
                .details(
                    ResourceDetails::builder()
                        .aws_iam_access_key(
                            AwsIamAccessKeyDetails::builder()
                                .access_key_id("AKIAIOSFODNN7EXAMPLE")
                                .principal_name("deploy-bot")
                                .build(),
                        )
                        .build(),
                )
                .build(),
        )
        .created_at(overdue_crit.as_str())
        .updated_at(overdue_crit.as_str())
        .build();

    let raw_sh_temp_key = AwsSecurityFinding::builder()
        .id("arn:aws:securityhub:us-east-1:111122223333:finding/ASIAIOSFODNN7EXAMPLE")
        .aws_account_id(ACCOUNT)
        .region(US)
        .product_name("Macie")
        .title("Temporary IAM credential exposed")
        .severity(
            Severity::builder()
                .label(SeverityLabel::from("HIGH"))
                .build(),
        )
        .record_state(RecordState::from("ACTIVE"))
        .workflow(
            Workflow::builder()
                .status(WorkflowStatus::from("NEW"))
                .build(),
        )
        .resources(
            SecurityHubResource::builder()
                .r#type("AwsIamAccessKey")
                .id("ASIAIOSFODNN7EXAMPLE")
                .build(),
        )
        .created_at(overdue_high.as_str())
        .updated_at(overdue_high.as_str())
        .build();

    let raw_gd_access_key = Finding::builder()
        .id("gd-iam-key-overdue")
        .account_id(ACCOUNT)
        .r#type("UnauthorizedAccess:IAMUser/MaliciousIPCaller")
        .title("External IAM credential use")
        .severity(8.5)
        .created_at(overdue_high.as_str())
        .updated_at(overdue_high.as_str())
        .service(Service::builder().archived(false).build())
        .resource(
            GuardDutyResource::builder()
                .access_key_details(
                    AccessKeyDetails::builder()
                        .access_key_id("AKIAIOSFODNN7EXAMPLE")
                        .user_name("ci-user")
                        .build(),
                )
                .build(),
        )
        .build();

    let parsed_sh_1 = parse_security_hub_threat_finding(&raw_sh_with_principal).unwrap();
    let parsed_sh_2 = parse_security_hub_threat_finding(&raw_sh_temp_key).unwrap();
    let parsed_gd = parse_guardduty_finding(&raw_gd_access_key).unwrap();

    fake.security_hub_threat_findings
        .insert((US.to_owned(), None), page(vec![parsed_sh_1, parsed_sh_2]));
    fake.guardduty_finding_ids.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec![parsed_gd.id.clone()]),
    );
    fake.guardduty_findings
        .insert((US.to_owned(), us_det), Ok(vec![parsed_gd]));

    let (eval, finished_at) = eval_rule(&fake, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Failed);

    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        RULE,
        eval,
        fake.now_utc,
        finished_at,
    );
    assert_eq!(check.outcome(), Outcome::Failed);
    assert!(portable::fits("northwind", &check));

    let bundle = portable::export("northwind", &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let serialized = std::str::from_utf8(&bytes).unwrap();

    for expected in ["deadbeef", "deploy-bot", "iam-access-key", "ci-user"] {
        assert!(
            serialized.contains(expected),
            "exported failing receipt must retain safe identifier {expected}: {serialized}"
        );
    }
    for forbidden in [
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "AKIA",
        "ASIA",
        "AWS::IAM::AccessKey",
        "arn:aws:guardduty:",
        "arn:aws:securityhub:",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "exported failing receipt must redact {forbidden}: {serialized}"
        );
    }

    let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
    let verified =
        portable::verify_judged(&bytes[..], &digest, rules::ALL, &rules::JUDGES).unwrap();
    assert_eq!(verified.outcome, Outcome::Failed);
}

#[tokio::test]
async fn subsecond_future_timestamp_agrees_between_live_and_offline_replay() {
    let settings = triage_settings();
    let finished_at_expected =
        Utc.with_ymd_and_hms(2026, 12, 10, 10, 0, 0).unwrap() + ChronoDuration::milliseconds(100);
    let subsecond_future = finished_at_expected + ChronoDuration::milliseconds(400);
    assert_eq!(
        subsecond_future.timestamp(),
        finished_at_expected.timestamp(),
        "test timestamps must share the same whole UTC second"
    );
    assert!(subsecond_future > finished_at_expected);

    // 1. GuardDuty active finding with created_at = finished_at + 400ms (same whole second).
    let mut gd_fake = healthy();
    gd_fake.now_utc = finished_at_expected;
    let us_det = format!("detector-{US}");
    gd_fake.guardduty_finding_ids.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec!["gd-subsecond-future".to_owned()]),
    );
    gd_fake.guardduty_findings.insert(
        (US.to_owned(), us_det),
        Ok(vec![gd_finding(
            "gd-subsecond-future",
            Some(8.0),
            Some(false),
            Some(subsecond_future),
        )]),
    );

    let (eval, finished_at) = eval_rule(&gd_fake, &settings, RULE).await;
    assert_eq!(finished_at, finished_at_expected);
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    let judged = eval.judged.as_ref().expect("judged payload present");
    assert_eq!(
        judged["unparseableOrMissingTimestamps"],
        serde_json::json!(1)
    );
    assert!(
        judged.get("bands").is_none(),
        "subsecond-future finding must not be recorded in judged bands"
    );

    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        RULE,
        eval,
        gd_fake.now_utc,
        finished_at,
    );
    let bundle = portable::export("northwind", &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
    let verified =
        portable::verify_judged(&bytes[..], &digest, rules::ALL, &rules::JUDGES).unwrap();
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence);

    // 2. Security Hub active finding with created_at = finished_at + 400ms (same whole second).
    let mut sh_fake = healthy();
    sh_fake.now_utc = finished_at_expected;
    sh_fake.security_hub_threat_findings.insert(
        (US.to_owned(), None),
        page(vec![sh_finding(
            "sh-subsecond-future",
            Some("Macie"),
            Some("CRITICAL"),
            Some("ACTIVE"),
            Some("NEW"),
            false,
            Some(subsecond_future),
        )]),
    );

    let (eval, finished_at) = eval_rule(&sh_fake, &settings, RULE).await;
    assert_eq!(finished_at, finished_at_expected);
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        eval.judged.as_ref().unwrap()["unparseableOrMissingTimestamps"],
        serde_json::json!(1)
    );
    assert_eq!(
        replay_eval(&sh_fake, RULE, eval, finished_at).unwrap(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn security_hub_omitted_record_state_and_workflow_status_do_not_silently_pass() {
    let settings = triage_settings();

    // Omitted RecordState and Workflow.Status on an overdue CRITICAL threat finding -> Failed.
    let mut omitted = healthy();
    omitted.security_hub_threat_findings.insert(
        (US.to_owned(), None),
        page(vec![sh_finding(
            "sh-omitted-state",
            Some("Macie"),
            Some("CRITICAL"),
            None,
            None,
            false,
            Some(omitted.now_utc - ChronoDuration::hours(6)),
        )]),
    );
    let (eval, finished_at) = eval_rule(&omitted, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(
        replay_eval(&omitted, RULE, eval, finished_at).unwrap(),
        Outcome::Failed
    );

    // Unrecognized RecordState -> InsufficientEvidence with unrecognizedStateFindings == 1.
    let mut bad_record_state = healthy();
    bad_record_state.security_hub_threat_findings.insert(
        (US.to_owned(), None),
        page(vec![sh_finding(
            "sh-unknown-record-state",
            Some("Macie"),
            Some("HIGH"),
            Some("UNKNOWN_STATE"),
            Some("NEW"),
            false,
            Some(bad_record_state.now_utc - ChronoDuration::hours(1)),
        )]),
    );
    let (eval, finished_at) = eval_rule(&bad_record_state, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        eval.judged.as_ref().unwrap()["unrecognizedStateFindings"],
        serde_json::json!(1)
    );
    assert_eq!(
        replay_eval(&bad_record_state, RULE, eval, finished_at).unwrap(),
        Outcome::InsufficientEvidence
    );

    // Unrecognized Workflow.Status -> InsufficientEvidence with unrecognizedStateFindings == 1.
    let mut bad_workflow = healthy();
    bad_workflow.security_hub_threat_findings.insert(
        (US.to_owned(), None),
        page(vec![sh_finding(
            "sh-in-progress-workflow",
            Some("Macie"),
            Some("HIGH"),
            Some("ACTIVE"),
            Some("IN_PROGRESS"),
            false,
            Some(bad_workflow.now_utc - ChronoDuration::hours(1)),
        )]),
    );
    let (eval, finished_at) = eval_rule(&bad_workflow, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        eval.judged.as_ref().unwrap()["unrecognizedStateFindings"],
        serde_json::json!(1)
    );
    assert_eq!(
        replay_eval(&bad_workflow, RULE, eval, finished_at).unwrap(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn securityhub_threat_products_is_case_sensitive_capped_at_20_and_excludes_cspm_posture() {
    // 1. Exact case-sensitive product matching: ["guardduty"] does not match "GuardDuty", while
    //    ["GuardDuty"] matches and fails on an overdue GuardDuty finding in Security Hub.
    const {
        assert!(!SECURITYHUB_THREAT_PRODUCTS.ignore_case);
    }
    let mut fake = healthy();
    fake.security_hub_threat_findings.insert(
        (US.to_owned(), None),
        page(vec![sh_finding(
            "sh-gd-overdue",
            Some("GuardDuty"),
            Some("CRITICAL"),
            Some("ACTIVE"),
            Some("NEW"),
            false,
            Some(fake.now_utc - ChronoDuration::hours(6)),
        )]),
    );

    let lower_settings = triage_settings().with_securityhub_threat_products(&["guardduty"]);
    assert_eq!(
        settled_with(&fake, RULE, &lower_settings).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    let exact_settings = triage_settings().with_securityhub_threat_products(&["GuardDuty"]);
    let (eval, finished_at) = eval_rule(&fake, &exact_settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(
        replay_eval(&fake, RULE, eval, finished_at).unwrap(),
        Outcome::Failed
    );

    // 2. Product list is capped at AWS's 20-item limit.
    let twenty: Vec<String> = (1..=SECURITYHUB_MAX_PRODUCT_FILTERS)
        .map(|i| format!("Product-{i}"))
        .collect();
    let twenty_one: Vec<String> = (1..=SECURITYHUB_MAX_PRODUCT_FILTERS + 1)
        .map(|i| format!("Product-{i}"))
        .collect();
    assert!(SECURITYHUB_THREAT_PRODUCTS.accepts(&SettingValue::Names { names: twenty }));
    assert!(!SECURITYHUB_THREAT_PRODUCTS.accepts(&SettingValue::Names { names: twenty_one }));

    // 3. With securityhub_threat_products unset, "Security Hub CSPM" findings and posture
    //    findings carrying Compliance.Status or Compliance.AssociatedStandards are excluded.
    let mut posture_fake = healthy();
    let overdue_ts = (posture_fake.now_utc - ChronoDuration::hours(500)).to_rfc3339();
    let cspm_product = parse_security_hub_threat_finding(
        &AwsSecurityFinding::builder()
            .id("sh-cspm-product-only")
            .aws_account_id(ACCOUNT)
            .region(US)
            .product_name("Security Hub CSPM")
            .severity(
                Severity::builder()
                    .label(SeverityLabel::from("CRITICAL"))
                    .build(),
            )
            .record_state(RecordState::from("ACTIVE"))
            .workflow(
                Workflow::builder()
                    .status(WorkflowStatus::from("NEW"))
                    .build(),
            )
            .created_at(overdue_ts.as_str())
            .build(),
    )
    .unwrap();
    let compliance_status_only = parse_security_hub_threat_finding(
        &AwsSecurityFinding::builder()
            .id("sh-prowler-posture")
            .aws_account_id(ACCOUNT)
            .region(US)
            .product_name("Prowler")
            .compliance(
                Compliance::builder()
                    .status(ComplianceStatus::Failed)
                    .build(),
            )
            .severity(
                Severity::builder()
                    .label(SeverityLabel::from("CRITICAL"))
                    .build(),
            )
            .record_state(RecordState::from("ACTIVE"))
            .workflow(
                Workflow::builder()
                    .status(WorkflowStatus::from("NEW"))
                    .build(),
            )
            .created_at(overdue_ts.as_str())
            .build(),
    )
    .unwrap();
    let associated_standards_only = parse_security_hub_threat_finding(
        &AwsSecurityFinding::builder()
            .id("sh-checkov-posture")
            .aws_account_id(ACCOUNT)
            .region(US)
            .product_name("Checkov")
            .compliance(
                Compliance::builder()
                    .associated_standards(
                        AssociatedStandard::builder()
                            .standards_id(
                                "standards/aws-foundational-security-best-practices/v/1.0.0",
                            )
                            .build(),
                    )
                    .build(),
            )
            .severity(
                Severity::builder()
                    .label(SeverityLabel::from("CRITICAL"))
                    .build(),
            )
            .record_state(RecordState::from("ACTIVE"))
            .workflow(
                Workflow::builder()
                    .status(WorkflowStatus::from("NEW"))
                    .build(),
            )
            .created_at(overdue_ts.as_str())
            .build(),
    )
    .unwrap();

    assert!(!cspm_product.has_compliance_control);
    assert!(compliance_status_only.has_compliance_control);
    assert!(associated_standards_only.has_compliance_control);

    posture_fake.security_hub_threat_findings.insert(
        (US.to_owned(), None),
        page(vec![
            cspm_product,
            compliance_status_only,
            associated_standards_only,
        ]),
    );
    let unset_products = triage_settings();
    let (eval, finished_at) = eval_rule(&posture_fake, &unset_products, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert_eq!(
        replay_eval(&posture_fake, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );
}

#[tokio::test]
async fn out_of_scope_low_severity_corrupt_timestamp_does_not_block_critical_triage() {
    let mut fake = healthy();
    let us_det = format!("detector-{US}");
    let critical_only = EssentialEightSettings::defaults()
        .with_triage_min_severity("critical")
        .with_critical_triage_sla_hours(4);

    let gd_corrupt_low = parse_guardduty_finding(
        &Finding::builder()
            .id("gd-low-corrupt")
            .account_id(ACCOUNT)
            .severity(2.5)
            .created_at("not-a-timestamp")
            .service(Service::builder().archived(false).build())
            .build(),
    )
    .unwrap();
    assert!(gd_corrupt_low.created_at_unparseable);

    let sh_corrupt_low = parse_security_hub_threat_finding(
        &AwsSecurityFinding::builder()
            .id("sh-low-corrupt")
            .aws_account_id(ACCOUNT)
            .region(US)
            .product_name("Macie")
            .severity(
                Severity::builder()
                    .label(SeverityLabel::from("LOW"))
                    .build(),
            )
            .record_state(RecordState::from("ACTIVE"))
            .workflow(
                Workflow::builder()
                    .status(WorkflowStatus::from("NEW"))
                    .build(),
            )
            .created_at("not-a-timestamp")
            .build(),
    )
    .unwrap();
    assert!(sh_corrupt_low.created_at_unparseable);

    fake.guardduty_finding_ids.insert(
        (US.to_owned(), us_det.clone(), None),
        page(vec![
            gd_corrupt_low.id.clone(),
            "gd-low-future".to_owned(),
            "gd-low-missing".to_owned(),
            "gd-low-valid-old".to_owned(),
        ]),
    );
    fake.guardduty_findings.insert(
        (US.to_owned(), us_det),
        Ok(vec![
            gd_corrupt_low,
            gd_finding(
                "gd-low-future",
                Some(2.0),
                Some(false),
                Some(fake.now_utc + ChronoDuration::hours(2)),
            ),
            gd_finding("gd-low-missing", Some(2.0), Some(false), None),
            gd_finding(
                "gd-low-valid-old",
                Some(2.0),
                Some(false),
                Some(fake.now_utc - ChronoDuration::hours(500)),
            ),
        ]),
    );
    fake.security_hub_threat_findings.insert(
        (US.to_owned(), None),
        page(vec![
            sh_corrupt_low,
            sh_finding(
                "sh-low-future",
                Some("Macie"),
                Some("LOW"),
                Some("ACTIVE"),
                Some("NEW"),
                false,
                Some(fake.now_utc + ChronoDuration::hours(1)),
            ),
        ]),
    );

    let (eval, finished_at) = eval_rule(&fake, &critical_only, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    let judged = eval.judged.as_ref().expect("judged payload present");
    assert_eq!(judged["queriedMinSeverity"], serde_json::json!("critical"));
    assert_eq!(
        judged["unparseableOrMissingTimestamps"],
        serde_json::json!(0)
    );

    let check = collect::result(ACCOUNT, &regions(), RULE, eval, fake.now_utc, finished_at);
    let record = serde_json::to_value(&check).unwrap();
    assert_eq!(
        replayed(record.clone(), RULE.check_prefix).unwrap().outcome,
        Outcome::Passed
    );

    // Lowering min_severity from "critical" to "low" during offline replay must be rejected by
    // queriedMinSeverity in consistent(), preventing skipped low-severity corrupt timestamps from
    // being replayed under a broader severity scope.
    let mut lowered = record;
    for entry in lowered["settings"].as_array_mut().unwrap() {
        if entry["key"] == TRIAGE_MIN_SEVERITY.key {
            entry["state"] = serde_json::json!("operator");
            entry["value"] = serde_json::json!({ "kind": "label", "label": "low" });
        } else if entry["key"] == HIGH_TRIAGE_SLA_HOURS.key {
            entry["state"] = serde_json::json!("operator");
            entry["value"] = serde_json::json!({ "kind": "label", "label": "24" });
        } else if entry["key"] == MEDIUM_TRIAGE_SLA_HOURS.key {
            entry["state"] = serde_json::json!("operator");
            entry["value"] = serde_json::json!({ "kind": "label", "label": "72" });
        } else if entry["key"] == LOW_TRIAGE_SLA_HOURS.key {
            entry["state"] = serde_json::json!("operator");
            entry["value"] = serde_json::json!({ "kind": "label", "label": "168" });
        }
    }
    assert!(
        replayed(lowered.clone(), RULE.check_prefix).is_err(),
        "lowering min_severity on offline replay must be rejected"
    );
    lowered["outcome"] = serde_json::json!("failed");
    assert!(
        replayed(lowered, RULE.check_prefix).is_err(),
        "lowering min_severity on offline replay must stay rejected even when outcome flips"
    );
}

#[tokio::test]
async fn security_findings_triage_rejects_inconsistent_judged_payload_tampering() {
    let fake = healthy();
    let settings = triage_settings();
    let (eval, finished_at) = eval_rule(&fake, &settings, RULE).await;
    let check = collect::result(ACCOUNT, &regions(), RULE, eval, fake.now_utc, finished_at);
    let record = serde_json::to_value(&check).unwrap();
    assert_eq!(
        replayed(record.clone(), RULE.check_prefix).unwrap().outcome,
        Outcome::Passed
    );

    // 1. regionCount == 0 with non-zero counters must fail offline replay.
    for field in [
        "unparseableOrMissingTimestamps",
        "unknownSeverityFindings",
        "unrecognizedStateFindings",
    ] {
        let mut forged = record.clone();
        forged["judged"]["regionCount"] = serde_json::json!(0);
        forged["judged"][field] = serde_json::json!(1);
        forged["outcome"] = serde_json::json!("insufficient_evidence");
        assert!(
            replayed(forged, RULE.check_prefix).is_err(),
            "regionCount=0 with {field}=1 must be rejected"
        );
    }

    // 2. regionCount == 0 with non-empty bands must fail offline replay.
    let mut zero_regions_with_band = record.clone();
    zero_regions_with_band["judged"]["regionCount"] = serde_json::json!(0);
    zero_regions_with_band["judged"]["bands"] = serde_json::json!([{
        "severity": "critical",
        "untriagedCount": 1,
        "oldestCreatedAt": (fake.now_utc - ChronoDuration::hours(10)).to_rfc3339(),
    }]);
    zero_regions_with_band["outcome"] = serde_json::json!("failed");
    assert!(
        replayed(zero_regions_with_band, RULE.check_prefix).is_err(),
        "regionCount=0 with non-empty bands must be rejected"
    );

    // 3. Mismatched queriedMinSeverity vs settings must fail offline replay.
    let mut wrong_min_sev = record;
    wrong_min_sev["judged"]["queriedMinSeverity"] = serde_json::json!("high");
    assert!(
        replayed(wrong_min_sev, RULE.check_prefix).is_err(),
        "mismatched queriedMinSeverity must be rejected"
    );

    // 4. queriedMinSeverity: null (unset min_severity) with regionCount: 1 must fail offline replay.
    let defaults = EssentialEightSettings::defaults();
    let (unset_eval, unset_finished) = eval_rule(&fake, &defaults, RULE).await;
    let unset_check = collect::result(
        ACCOUNT,
        &regions(),
        RULE,
        unset_eval,
        fake.now_utc,
        unset_finished,
    );
    let unset_record = serde_json::to_value(&unset_check).unwrap();
    assert_eq!(
        replayed(unset_record.clone(), RULE.check_prefix)
            .unwrap()
            .outcome,
        Outcome::InsufficientEvidence
    );

    let mut unset_with_region = unset_record;
    unset_with_region["judged"]["queriedMinSeverity"] = serde_json::Value::Null;
    unset_with_region["judged"]["regionCount"] = serde_json::json!(1);
    assert!(
        replayed(unset_with_region, RULE.check_prefix).is_err(),
        "queriedMinSeverity=null with regionCount=1 must be rejected"
    );
}
