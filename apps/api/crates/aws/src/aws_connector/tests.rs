//! Contract tests of the AWS tests on hand-written provider responses: pass, fail and
//! insufficient evidence for every test, plus paging and permission-denied cases.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::Utc;
use tokio::time::Instant;

use super::{
    PasswordStandard, collect,
    rules::{self},
    source::{
        AccountSummary, Analyzer, AnalyzerKind, AnalyzerStatus, CallError, ConfigRecorder,
        ConfigState, ConsolePasswords, CredentialReport, CredentialRow, ManagementEvents, Page,
        PasswordPolicy, PublicAccessBlock, RecorderLastStatus, Source, StandardStatus, Trail,
        TrailStatus,
    },
};
use crate::connector_contract::{
    CoverageReason, CoverageState, Outcome, RuleIdentity, schedule::LEASE_SECONDS,
};

const ACCOUNT: &str = "111122223333";
const EU: &str = "eu-west-1";
const US: &str = "us-east-1";
const MULTI: &str = "arn:aws:cloudtrail:us-east-1:111122223333:trail/organization-audit";
const REGIONAL: &str = "arn:aws:cloudtrail:eu-west-1:111122223333:trail/eu-only";

type Answer<T> = Result<T, CallError>;

#[derive(Clone)]
struct Fake {
    public_access: Answer<Option<PublicAccessBlock>>,
    trails: HashMap<String, Answer<Vec<Trail>>>,
    status: HashMap<String, Answer<TrailStatus>>,
    events: HashMap<String, Answer<ManagementEvents>>,
    /// What GenerateCredentialReport answers: true once the report is complete.
    requested: Answer<bool>,
    report: Answer<CredentialReport>,
    /// How many checks of the report answer that IAM is still generating it.
    report_ready_after: usize,
    report_checks: Arc<Mutex<usize>>,
    /// The time the run waited between checks, on a clock only the waits move.
    waited: Arc<Mutex<Duration>>,
    started: Instant,
    summary: Answer<AccountSummary>,
    policy: Answer<Option<PasswordPolicy>>,
    detectors: HashMap<(String, Option<String>), Answer<Page<String>>>,
    detector_enabled: HashMap<String, Answer<bool>>,
    ebs: HashMap<String, Answer<bool>>,
    analyzers: HashMap<(String, Option<String>), Answer<Page<Analyzer>>>,
    config: HashMap<String, Answer<ConfigState>>,
    hub: HashMap<String, Answer<bool>>,
    standards: HashMap<(String, Option<String>), Answer<Page<StandardStatus>>>,
}

fn regions() -> Vec<String> {
    vec![EU.to_owned(), US.to_owned()]
}

fn page<T>(items: Vec<T>) -> Answer<Page<T>> {
    Ok(Page { items, next: None })
}

fn multi_region_trail() -> Trail {
    Trail {
        arn: MULTI.to_owned(),
        name: "organization-audit".to_owned(),
        home_region: US.to_owned(),
        multi_region: true,
        organization: true,
    }
}

fn logging() -> Answer<TrailStatus> {
    Ok(TrailStatus {
        logging: true,
        delivery_error: None,
    })
}

fn recorder() -> ConfigState {
    ConfigState {
        recorder: Some(ConfigRecorder {
            name: "default".to_owned(),
            recording: true,
            last_status: RecorderLastStatus::Success,
            all_supported: true,
            role_arn: "arn:aws:iam::111122223333:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig".to_owned(),
        }),
        delivery_channel: true,
    }
}

/// An account where every test passes in both Regions.
fn healthy() -> Fake {
    let mut fake = Fake {
        public_access: Ok(Some(PublicAccessBlock {
            block_public_acls: true,
            ignore_public_acls: true,
            block_public_policy: true,
            restrict_public_buckets: true,
        })),
        trails: HashMap::new(),
        status: HashMap::from([(MULTI.to_owned(), logging())]),
        events: HashMap::from([(
            MULTI.to_owned(),
            Ok(ManagementEvents {
                all_read_write: true,
            }),
        )]),
        requested: Ok(true),
        report_ready_after: 0,
        report_checks: Arc::new(Mutex::new(0)),
        waited: Arc::new(Mutex::new(Duration::ZERO)),
        started: Instant::now(),
        report: Ok(CredentialReport {
            root: CredentialRow {
                password_enabled: true,
                mfa_active: true,
                access_key_1_active: false,
                access_key_2_active: false,
            },
            console_passwords: ConsolePasswords::Present,
        }),
        summary: Ok(AccountSummary {
            mfa_enabled: Some(true),
            access_keys_present: Some(false),
        }),
        policy: Ok(Some(PasswordPolicy {
            require_uppercase: true,
            require_lowercase: true,
            require_symbols: true,
            require_numbers: true,
            minimum_length: Some(14),
            reuse_prevention: Some(24),
            max_age_days: Some(90),
        })),
        detectors: HashMap::new(),
        detector_enabled: HashMap::new(),
        ebs: HashMap::new(),
        analyzers: HashMap::new(),
        config: HashMap::new(),
        hub: HashMap::new(),
        standards: HashMap::new(),
    };
    for region in regions() {
        fake.trails
            .insert(region.clone(), Ok(vec![multi_region_trail()]));
        let detector = format!("detector-{region}");
        fake.detectors
            .insert((region.clone(), None), page(vec![detector.clone()]));
        fake.detector_enabled.insert(detector, Ok(true));
        fake.ebs.insert(region.clone(), Ok(true));
        fake.analyzers.insert(
            (region.clone(), None),
            page(vec![Analyzer {
                name: "external-access".to_owned(),
                kind: AnalyzerKind::ExternalAccess,
                status: AnalyzerStatus::Active,
            }]),
        );
        fake.config.insert(region.clone(), Ok(recorder()));
        fake.hub.insert(region.clone(), Ok(true));
        fake.standards
            .insert((region.clone(), None), page(vec![StandardStatus::Ready]));
    }
    fake
}

fn get<K: std::hash::Hash + Eq, T: Clone>(map: &HashMap<K, Answer<T>>, key: &K) -> Answer<T> {
    map.get(key).cloned().unwrap_or(Err(CallError::Unavailable))
}

impl Source for Fake {
    async fn public_access_block(&self) -> Answer<Option<PublicAccessBlock>> {
        self.public_access
    }
    async fn trails(&self, region: &str) -> Answer<Vec<Trail>> {
        get(&self.trails, &region.to_owned())
    }
    async fn trail_status(&self, _: &str, arn: &str) -> Answer<TrailStatus> {
        get(&self.status, &arn.to_owned())
    }
    async fn management_events(&self, _: &str, arn: &str) -> Answer<ManagementEvents> {
        get(&self.events, &arn.to_owned())
    }
    async fn request_credential_report(&self) -> Answer<bool> {
        self.requested
    }
    async fn credential_report(&self) -> Answer<CredentialReport> {
        let mut checks = self.report_checks.lock().unwrap();
        *checks += 1;
        if *checks <= self.report_ready_after {
            return Err(CallError::NotReady);
        }
        self.report.clone()
    }
    async fn account_summary(&self) -> Answer<AccountSummary> {
        self.summary
    }
    async fn password_policy(&self) -> Answer<Option<PasswordPolicy>> {
        self.policy
    }
    async fn guardduty_detectors(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        get(&self.detectors, &(region.to_owned(), token))
    }
    async fn guardduty_detector_enabled(&self, _: &str, detector: &str) -> Answer<bool> {
        get(&self.detector_enabled, &detector.to_owned())
    }
    async fn ebs_encryption_by_default(&self, region: &str) -> Answer<bool> {
        get(&self.ebs, &region.to_owned())
    }
    async fn analyzers(&self, region: &str, token: Option<String>) -> Answer<Page<Analyzer>> {
        get(&self.analyzers, &(region.to_owned(), token))
    }
    async fn config_state(&self, region: &str) -> Answer<ConfigState> {
        get(&self.config, &region.to_owned())
    }
    async fn security_hub(&self, region: &str) -> Answer<bool> {
        get(&self.hub, &region.to_owned())
    }
    async fn enabled_standards(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<StandardStatus>> {
        get(&self.standards, &(region.to_owned(), token))
    }
    async fn pause(&self, delay: Duration) {
        *self.waited.lock().unwrap() += delay;
    }
    fn now(&self) -> Instant {
        self.started + *self.waited.lock().unwrap()
    }
}

/// The deadline a run gets: the schedule lease from now.
fn lease() -> Instant {
    Instant::now() + Duration::from_secs(u64::try_from(LEASE_SECONDS).unwrap())
}

/// Runs every test and returns the settled outcome and coverage of one rule.
async fn settled(fake: &Fake, rule: RuleIdentity) -> (Outcome, CoverageState, Vec<CoverageReason>) {
    let now = Utc::now();
    let regions = regions();
    let (rule, evaluation) =
        collect::run_all(fake, &regions, &PasswordStandard::default(), lease())
            .await
            .into_iter()
            .find(|(identity, _)| identity.id == rule.id)
            .unwrap();
    let result = collect::result(ACCOUNT, &regions, rule, evaluation, now, now);
    let coverage = &result.collection().coverage;
    (
        result.outcome(),
        coverage.state(),
        coverage.reasons().to_vec(),
    )
}

async fn outcome(fake: &Fake, rule: RuleIdentity) -> Outcome {
    settled(fake, rule).await.0
}

#[tokio::test]
async fn every_test_passes_on_a_healthy_account() {
    let fake = healthy();
    for rule in rules::ALL {
        assert_eq!(
            settled(&fake, rule).await,
            (Outcome::Passed, CoverageState::Complete, Vec::new()),
            "{}",
            rule.id
        );
    }
}

#[tokio::test]
async fn s3_block_public_access_needs_all_four_settings() {
    let mut fake = healthy();
    fake.public_access = Ok(Some(PublicAccessBlock {
        block_public_acls: true,
        ignore_public_acls: true,
        block_public_policy: false,
        restrict_public_buckets: true,
    }));
    assert_eq!(
        outcome(&fake, rules::S3_PUBLIC_ACCESS).await,
        Outcome::Failed
    );
    fake.public_access = Ok(None);
    assert_eq!(
        outcome(&fake, rules::S3_PUBLIC_ACCESS).await,
        Outcome::Failed
    );
    fake.public_access = Err(CallError::Denied);
    assert_eq!(
        settled(&fake, rules::S3_PUBLIC_ACCESS).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Unknown,
            vec![CoverageReason::MissingPermission]
        )
    );
}

#[tokio::test]
async fn a_stopped_trail_fails_and_an_unread_region_leaves_cloudtrail_unproven() {
    let mut fake = healthy();
    fake.status.insert(
        MULTI.to_owned(),
        Ok(TrailStatus {
            logging: false,
            delivery_error: None,
        }),
    );
    assert_eq!(outcome(&fake, rules::CLOUDTRAIL).await, Outcome::Failed);

    let mut fake = healthy();
    fake.status.insert(
        MULTI.to_owned(),
        Ok(TrailStatus {
            logging: true,
            delivery_error: Some("AccessDenied".to_owned()),
        }),
    );
    assert_eq!(outcome(&fake, rules::CLOUDTRAIL).await, Outcome::Failed);

    let mut fake = healthy();
    fake.trails.insert(US.to_owned(), Err(CallError::Denied));
    assert_eq!(
        settled(&fake, rules::CLOUDTRAIL).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
}

#[tokio::test]
async fn a_regional_trail_covers_only_its_region_and_cloudtrail_needs_a_multi_region_trail() {
    let mut fake = healthy();
    let regional = Trail {
        arn: REGIONAL.to_owned(),
        name: "eu-only".to_owned(),
        home_region: EU.to_owned(),
        multi_region: false,
        organization: false,
    };
    fake.trails.insert(EU.to_owned(), Ok(vec![regional]));
    fake.trails.insert(US.to_owned(), Ok(Vec::new()));
    fake.status.insert(REGIONAL.to_owned(), logging());
    fake.events.insert(
        REGIONAL.to_owned(),
        Ok(ManagementEvents {
            all_read_write: true,
        }),
    );
    assert_eq!(outcome(&fake, rules::CLOUDTRAIL).await, Outcome::Failed);
    let evaluation = collect::cloudtrail(&fake, &regions()).await;
    let us = evaluation
        .facts
        .iter()
        .find(|fact| fact.key == format!("region-{US}"))
        .unwrap();
    assert_eq!(us.detail, "No trail covers this Region.");
}

#[tokio::test]
async fn root_mfa_passes_without_root_credentials_and_fails_without_mfa() {
    let mut fake = healthy();
    fake.report = Ok(CredentialReport {
        root: CredentialRow {
            password_enabled: false,
            mfa_active: false,
            access_key_1_active: false,
            access_key_2_active: false,
        },
        console_passwords: ConsolePasswords::Present,
    });
    fake.summary = Ok(AccountSummary {
        mfa_enabled: Some(false),
        access_keys_present: Some(false),
    });
    assert_eq!(outcome(&fake, rules::ROOT_MFA).await, Outcome::Passed);
    let mut fake = healthy();
    fake.report = Ok(CredentialReport {
        root: CredentialRow {
            password_enabled: true,
            mfa_active: false,
            access_key_1_active: false,
            access_key_2_active: false,
        },
        console_passwords: ConsolePasswords::Present,
    });
    fake.summary = Ok(AccountSummary {
        mfa_enabled: Some(false),
        access_keys_present: Some(false),
    });
    assert_eq!(outcome(&fake, rules::ROOT_MFA).await, Outcome::Failed);
    fake.summary = Ok(AccountSummary {
        mfa_enabled: Some(true),
        access_keys_present: Some(false),
    });
    assert_eq!(
        outcome(&fake, rules::ROOT_MFA).await,
        Outcome::InsufficientEvidence
    );
    fake.report = Err(CallError::NotReady);
    assert_eq!(
        settled(&fake, rules::ROOT_MFA).await.1,
        CoverageState::Unknown
    );
}

#[tokio::test]
async fn an_active_root_access_key_fails() {
    let mut fake = healthy();
    fake.report = Ok(CredentialReport {
        root: CredentialRow {
            password_enabled: true,
            mfa_active: true,
            access_key_1_active: false,
            access_key_2_active: true,
        },
        console_passwords: ConsolePasswords::Present,
    });
    fake.summary = Ok(AccountSummary {
        mfa_enabled: Some(true),
        access_keys_present: Some(true),
    });
    assert_eq!(
        outcome(&fake, rules::ROOT_ACCESS_KEYS).await,
        Outcome::Failed
    );
    fake.summary = Ok(AccountSummary {
        mfa_enabled: Some(true),
        access_keys_present: Some(false),
    });
    assert_eq!(
        outcome(&fake, rules::ROOT_ACCESS_KEYS).await,
        Outcome::InsufficientEvidence
    );
    fake.summary = Err(CallError::Denied);
    assert_eq!(
        settled(&fake, rules::ROOT_ACCESS_KEYS).await.2,
        vec![CoverageReason::MissingPermission]
    );
}

#[tokio::test]
async fn the_password_policy_is_compared_with_the_standard() {
    let mut fake = healthy();
    fake.policy = Ok(Some(PasswordPolicy {
        require_uppercase: true,
        require_lowercase: true,
        require_symbols: true,
        require_numbers: true,
        minimum_length: Some(14),
        reuse_prevention: Some(5),
        max_age_days: Some(90),
    }));
    assert_eq!(
        outcome(&fake, rules::PASSWORD_POLICY).await,
        Outcome::Failed
    );
    fake.policy = Ok(None);
    assert_eq!(
        outcome(&fake, rules::PASSWORD_POLICY).await,
        Outcome::Failed
    );
    fake.policy = Err(CallError::Throttled);
    assert_eq!(
        settled(&fake, rules::PASSWORD_POLICY).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Unknown,
            vec![CoverageReason::RateLimit]
        )
    );
    let mut fake = healthy();
    fake.report = Ok(CredentialReport {
        root: CredentialRow {
            password_enabled: true,
            mfa_active: true,
            access_key_1_active: false,
            access_key_2_active: false,
        },
        console_passwords: ConsolePasswords::Absent,
    });
    fake.policy = Ok(None);
    assert_eq!(
        outcome(&fake, rules::PASSWORD_POLICY).await,
        Outcome::NotApplicable
    );
}

#[tokio::test]
async fn guardduty_off_is_insufficient_never_failed_and_its_listing_is_paged() {
    let mut fake = healthy();
    fake.detectors
        .insert((US.to_owned(), None), page(Vec::new()));
    assert_eq!(
        settled(&fake, rules::GUARDDUTY).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );
    let mut fake = healthy();
    fake.detector_enabled
        .insert(format!("detector-{US}"), Ok(false));
    fake.detectors.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: vec![format!("detector-{US}")],
            next: Some("page-2".to_owned()),
        }),
    );
    fake.detectors.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        page(vec!["detector-second".to_owned()]),
    );
    fake.detector_enabled
        .insert("detector-second".to_owned(), Ok(true));
    assert_eq!(outcome(&fake, rules::GUARDDUTY).await, Outcome::Passed);
    fake.detectors.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled(&fake, rules::GUARDDUTY).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );
}

#[tokio::test]
async fn a_listing_whose_token_repeats_is_a_gap_not_a_loop() {
    let mut fake = healthy();
    fake.analyzers.insert(
        (EU.to_owned(), None),
        Ok(Page {
            items: Vec::new(),
            next: Some("same".to_owned()),
        }),
    );
    fake.analyzers.insert(
        (EU.to_owned(), Some("same".to_owned())),
        Ok(Page {
            items: Vec::new(),
            next: Some("same".to_owned()),
        }),
    );
    assert_eq!(
        settled(&fake, rules::ACCESS_ANALYZER).await.1,
        CoverageState::Partial
    );
}

#[tokio::test]
async fn ebs_encryption_off_in_one_region_fails() {
    let mut fake = healthy();
    fake.ebs.insert(US.to_owned(), Ok(false));
    assert_eq!(outcome(&fake, rules::EBS_ENCRYPTION).await, Outcome::Failed);
    let mut fake = healthy();
    fake.ebs.insert(US.to_owned(), Err(CallError::Denied));
    assert_eq!(
        settled(&fake, rules::EBS_ENCRYPTION).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
}

#[tokio::test]
async fn access_analyzer_needs_an_active_external_analyzer() {
    let mut fake = healthy();
    fake.analyzers.insert(
        (US.to_owned(), None),
        page(vec![Analyzer {
            name: "unused-access".to_owned(),
            kind: AnalyzerKind::Other,
            status: AnalyzerStatus::Active,
        }]),
    );
    assert_eq!(
        outcome(&fake, rules::ACCESS_ANALYZER).await,
        Outcome::Failed
    );
    fake.analyzers.insert(
        (US.to_owned(), None),
        page(vec![Analyzer {
            name: "external-access".to_owned(),
            kind: AnalyzerKind::ExternalAccess,
            status: AnalyzerStatus::Creating,
        }]),
    );
    assert_eq!(
        outcome(&fake, rules::ACCESS_ANALYZER).await,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn a_config_recorder_that_stopped_fails() {
    let mut fake = healthy();
    let mut stopped = recorder();
    if let Some(recorder) = stopped.recorder.as_mut() {
        recorder.recording = false;
    }
    fake.config.insert(US.to_owned(), Ok(stopped));
    assert_eq!(
        outcome(&fake, rules::CONFIG_RECORDER).await,
        Outcome::Failed
    );
    fake.config.insert(
        US.to_owned(),
        Ok(ConfigState {
            recorder: None,
            delivery_channel: false,
        }),
    );
    assert_eq!(
        outcome(&fake, rules::CONFIG_RECORDER).await,
        Outcome::Failed
    );
    let mut subset = recorder();
    if let Some(recorder) = subset.recorder.as_mut() {
        recorder.all_supported = false;
    }
    fake.config.insert(US.to_owned(), Ok(subset));
    assert_eq!(
        outcome(&fake, rules::CONFIG_RECORDER).await,
        Outcome::InsufficientEvidence
    );
    fake.config.insert(US.to_owned(), Err(CallError::Denied));
    assert_eq!(
        settled(&fake, rules::CONFIG_RECORDER).await.1,
        CoverageState::Partial
    );
}

/// Only a recorder whose last status is Failure fails; one that has not reported a result yet
/// (Pending, NotApplicable or anything else) is insufficient evidence.
#[tokio::test]
async fn a_recorder_fails_only_on_a_failed_last_status() {
    for (last_status, expected) in [
        (RecorderLastStatus::Success, Outcome::Passed),
        (RecorderLastStatus::Failure, Outcome::Failed),
        (RecorderLastStatus::NoResult, Outcome::InsufficientEvidence),
    ] {
        let mut fake = healthy();
        let mut state = recorder();
        if let Some(recorder) = state.recorder.as_mut() {
            recorder.last_status = last_status;
        }
        fake.config.insert(EU.to_owned(), Ok(state));
        assert_eq!(
            outcome(&fake, rules::CONFIG_RECORDER).await,
            expected,
            "{last_status:?}"
        );
    }
}

#[tokio::test]
async fn security_hub_off_is_insufficient_never_failed() {
    let mut fake = healthy();
    fake.hub.insert(US.to_owned(), Ok(false));
    assert_eq!(
        outcome(&fake, rules::SECURITY_HUB).await,
        Outcome::InsufficientEvidence
    );
    let mut fake = healthy();
    fake.standards
        .insert((US.to_owned(), None), page(vec![StandardStatus::NotReady]));
    assert_eq!(
        outcome(&fake, rules::SECURITY_HUB).await,
        Outcome::InsufficientEvidence
    );
    let mut fake = healthy();
    fake.hub.insert(US.to_owned(), Err(CallError::Denied));
    assert_eq!(
        settled(&fake, rules::SECURITY_HUB).await.2,
        vec![CoverageReason::MissingPermission]
    );
}

#[tokio::test]
async fn the_credential_report_requested_first_is_read_once_iam_completes_it() {
    let mut fake = healthy();
    fake.requested = Ok(false);
    fake.report_ready_after = 2;
    for rule in [
        rules::ROOT_MFA,
        rules::ROOT_ACCESS_KEYS,
        rules::PASSWORD_POLICY,
    ] {
        *fake.report_checks.lock().unwrap() = 0;
        assert_eq!(settled(&fake, rule).await.0, Outcome::Passed, "{}", rule.id);
        assert_eq!(*fake.report_checks.lock().unwrap(), 3, "{}", rule.id);
    }
    assert!(*fake.waited.lock().unwrap() > Duration::ZERO);
}

#[tokio::test]
async fn a_report_still_generating_when_the_lease_ends_leaves_only_its_tests_unproven() {
    let mut fake = healthy();
    fake.requested = Ok(false);
    fake.report_ready_after = usize::MAX;
    let regions = regions();
    let evaluations =
        collect::run_all(&fake, &regions, &PasswordStandard::default(), lease()).await;
    assert_eq!(evaluations.len(), rules::ALL.len());
    let now = Utc::now();
    for (rule, evaluation) in evaluations {
        let result = collect::result(ACCOUNT, &regions, rule, evaluation, now, now);
        let expected = if [
            rules::ROOT_MFA,
            rules::ROOT_ACCESS_KEYS,
            rules::PASSWORD_POLICY,
        ]
        .iter()
        .any(|report| report.id == rule.id)
        {
            Outcome::InsufficientEvidence
        } else {
            Outcome::Passed
        };
        assert_eq!(result.outcome(), expected, "{}", rule.id);
    }
    let waited = *fake.waited.lock().unwrap();
    assert!(waited > Duration::ZERO);
    assert!(waited < Duration::from_secs(u64::try_from(LEASE_SECONDS).unwrap()));
}

/// A user's row the credential report could not parse leaves the password test unproven,
/// never not applicable, and the root tests keep their results.
#[tokio::test]
async fn an_unreadable_user_row_leaves_only_the_password_test_unproven() {
    let mut fake = healthy();
    if let Ok(report) = fake.report.as_mut() {
        report.console_passwords = ConsolePasswords::Unknown;
    }
    assert_eq!(
        settled(&fake, rules::PASSWORD_POLICY).await.0,
        Outcome::InsufficientEvidence
    );
    assert_eq!(outcome(&fake, rules::ROOT_MFA).await, Outcome::Passed);
    assert_eq!(
        outcome(&fake, rules::ROOT_ACCESS_KEYS).await,
        Outcome::Passed
    );
}

/// Evidence text names trails by name and home Region and never prints an ARN or a GuardDuty
/// detector ID.
#[tokio::test]
async fn evidence_names_trails_and_detectors_without_raw_identifiers() {
    let regions = regions();
    let evaluations =
        collect::run_all(&healthy(), &regions, &PasswordStandard::default(), lease()).await;
    for (rule, evaluation) in evaluations {
        if rule.id != rules::CLOUDTRAIL.id && rule.id != rules::GUARDDUTY.id {
            continue;
        }
        for fact in &evaluation.facts {
            assert!(
                !fact.detail.contains("arn:"),
                "{}: {}",
                rule.id,
                fact.detail
            );
            assert!(
                !fact.detail.contains("detector-"),
                "{}: {}",
                rule.id,
                fact.detail
            );
        }
        if rule.id == rules::CLOUDTRAIL.id {
            assert!(
                evaluation
                    .facts
                    .iter()
                    .any(|fact| fact.detail.contains("organization-audit (us-east-1)"))
            );
        }
    }
}

/// The healthy account, except that GetCredentialReport never answers.
struct Hanging(Fake);

impl Source for Hanging {
    async fn public_access_block(&self) -> Answer<Option<PublicAccessBlock>> {
        self.0.public_access_block().await
    }
    async fn trails(&self, region: &str) -> Answer<Vec<Trail>> {
        self.0.trails(region).await
    }
    async fn trail_status(&self, region: &str, arn: &str) -> Answer<TrailStatus> {
        self.0.trail_status(region, arn).await
    }
    async fn management_events(&self, region: &str, arn: &str) -> Answer<ManagementEvents> {
        self.0.management_events(region, arn).await
    }
    async fn request_credential_report(&self) -> Answer<bool> {
        Ok(false)
    }
    async fn credential_report(&self) -> Answer<CredentialReport> {
        std::future::pending().await
    }
    async fn account_summary(&self) -> Answer<AccountSummary> {
        self.0.account_summary().await
    }
    async fn password_policy(&self) -> Answer<Option<PasswordPolicy>> {
        self.0.password_policy().await
    }
    async fn guardduty_detectors(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        self.0.guardduty_detectors(region, token).await
    }
    async fn guardduty_detector_enabled(&self, region: &str, detector: &str) -> Answer<bool> {
        self.0.guardduty_detector_enabled(region, detector).await
    }
    async fn ebs_encryption_by_default(&self, region: &str) -> Answer<bool> {
        self.0.ebs_encryption_by_default(region).await
    }
    async fn analyzers(&self, region: &str, token: Option<String>) -> Answer<Page<Analyzer>> {
        self.0.analyzers(region, token).await
    }
    async fn config_state(&self, region: &str) -> Answer<ConfigState> {
        self.0.config_state(region).await
    }
    async fn security_hub(&self, region: &str) -> Answer<bool> {
        self.0.security_hub(region).await
    }
    async fn enabled_standards(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<StandardStatus>> {
        self.0.enabled_standards(region, token).await
    }
}

/// A credential report that never answers ends with the run's budget: its three tests are
/// insufficient evidence and every other test keeps its result.
#[tokio::test]
async fn a_credential_report_that_never_answers_ends_by_the_run_deadline() {
    let regions = regions();
    let deadline = Instant::now() + Duration::from_millis(300);
    let evaluations = tokio::time::timeout(
        Duration::from_secs(3),
        collect::run_all(
            &Hanging(healthy()),
            &regions,
            &PasswordStandard::default(),
            deadline,
        ),
    )
    .await
    .expect("the run ends by its deadline");
    for (rule, evaluation) in evaluations {
        let report = [
            rules::ROOT_MFA.id,
            rules::ROOT_ACCESS_KEYS.id,
            rules::PASSWORD_POLICY.id,
        ]
        .contains(&rule.id);
        let expected = if report {
            Outcome::InsufficientEvidence
        } else {
            Outcome::Passed
        };
        assert_eq!(evaluation.outcome, expected, "{}", rule.id);
    }
}

#[test]
fn a_run_that_could_not_open_a_session_records_every_test_as_insufficient() {
    let now = Utc::now();
    for (rule, evaluation) in collect::not_read(CallError::Denied, "STS AssumeRole") {
        let result = collect::result(ACCOUNT, &regions(), rule, evaluation, now, now);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
    }
}

mod settings {
    use std::collections::HashMap;

    use super::super::{Config, ConfigError};

    fn complete() -> HashMap<&'static str, &'static str> {
        HashMap::from([
            ("OPEN_COMPLIANCE_AWS_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", "111122223333"),
            (
                "OPEN_COMPLIANCE_AWS_ROLE_ARN",
                "arn:aws:iam::111122223333:role/OpenComplianceReadOnly",
            ),
            ("OPEN_COMPLIANCE_AWS_EXTERNAL_ID", "3f0c9a7e5b2d4c18"),
        ])
    }

    fn load(
        values: &HashMap<&'static str, &'static str>,
        public_demo: bool,
        shared_oidc: bool,
    ) -> Result<bool, ConfigError> {
        Config::from_settings(
            |key| values.get(key).map(|value| (*value).to_owned()),
            public_demo,
            shared_oidc,
        )
        .map(|config| config.is_some())
    }

    #[test]
    fn the_connector_needs_shared_sign_in_and_stays_off_in_the_public_demo() {
        let values = complete();
        assert_eq!(load(&values, false, true), Ok(true));
        assert_eq!(
            load(&values, false, false),
            Err(ConfigError::SignInRequired)
        );
        assert_eq!(load(&values, true, true), Err(ConfigError::PublicDemo));
        assert_eq!(load(&HashMap::new(), true, false), Ok(false));
    }

    /// Debug output of the settings names the role but never carries its external ID.
    #[test]
    fn the_settings_debug_output_leaves_out_the_external_id() {
        let values = complete();
        let config = Config::from_settings(
            |key| values.get(key).map(|value| (*value).to_owned()),
            false,
            true,
        )
        .unwrap()
        .unwrap();
        let shown = format!("{config:?}");
        assert!(shown.contains("OpenComplianceReadOnly"));
        assert!(!shown.contains(values["OPEN_COMPLIANCE_AWS_EXTERNAL_ID"]));
    }

    #[test]
    fn a_role_needs_its_external_id_and_must_be_in_the_configured_account() {
        let mut values = complete();
        values.remove("OPEN_COMPLIANCE_AWS_EXTERNAL_ID");
        assert_eq!(
            load(&values, false, true),
            Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_EXTERNAL_ID"))
        );
        let mut values = complete();
        values.insert(
            "OPEN_COMPLIANCE_AWS_ROLE_ARN",
            "arn:aws:iam::444455556666:role/OpenComplianceReadOnly",
        );
        assert_eq!(
            load(&values, false, true),
            Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_ROLE_ARN"))
        );
        let mut values = complete();
        values.insert("OPEN_COMPLIANCE_AWS_REGIONS", "eu-west-1, not a region");
        assert_eq!(
            load(&values, false, true),
            Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_REGIONS"))
        );
    }
}

mod migration {
    use std::borrow::Cow;

    use sqlx::PgPool;

    use crate::access;

    const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
    /// The migration that adds AWS; the one before it is the newest a database can already hold.
    const AWS_MIGRATION: i64 = 97;

    /// The kinds whose own check needs a linked record (a control, policy, document,
    /// engagement, applicability statement or report file); the test seeds every other kind.
    const LINKED: &[&str] = &[
        "applicability_statement_exported",
        "audit_applicability_statement_read",
        "audit_github_window_sample_pinned",
        "audit_vendor_read",
        "audit_vendor_revisions_read",
        "control_created",
        "control_evidence_attached",
        "control_evidence_request_reassigned",
        "control_evidence_requested",
        "control_evidence_submission_reviewed",
        "control_evidence_submitted",
        "control_manual_evidence_recorded",
        "control_revised",
        "document_downloaded",
        "document_uploaded",
        "external_report_file_downloaded",
        "policy_acknowledged",
        "policy_acknowledgement_assigned",
        "policy_control_linked",
        "policy_control_unlinked",
        "policy_revision_published",
        "policy_revision_recorded",
        "policy_revision_reviewed",
    ];

    /// A database that already holds an event of every kind the constraint before AWS allows,
    /// apart from the kinds that need a linked record, keeps each one when AWS joins: the
    /// restated kinds keep every earlier kind.
    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn the_aws_migration_keeps_events_of_every_earlier_kind_that_needs_no_linked_record() {
        let base = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        let name: String = format!("oc_aws_migration_{}", access::random_token().unwrap())
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            .take(48)
            .collect();
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&base)
            .await
            .unwrap();
        let pool = PgPool::connect_with(base.connect_options().as_ref().clone().database(&name))
            .await
            .unwrap();
        let full = &open_compliance_migrations::MIGRATOR;
        let mut earlier = sqlx::migrate::Migrator::DEFAULT;
        earlier.migrations = Cow::Owned(
            full.migrations
                .iter()
                .filter(|migration| migration.version < AWS_MIGRATION)
                .cloned()
                .collect(),
        );
        earlier.run(&pool).await.unwrap();
        let constraint: String = sqlx::query_scalar(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint
             WHERE conname = 'access_events_kind_check'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let kinds: Vec<&str> = constraint
            .split('\'')
            .skip(1)
            .step_by(2)
            .filter(|kind| !LINKED.contains(kind))
            .collect();
        sqlx::query("INSERT INTO workspaces (id) VALUES ('northwind')")
            .execute(&pool)
            .await
            .unwrap();
        for kind in &kinds {
            let (actor, previous_role, role, repository, check) = match *kind {
                "member_added" => (Some("lena"), None, Some("operator"), None, None),
                "member_role_changed" => {
                    (Some("lena"), Some("reviewer"), Some("operator"), None, None)
                }
                "github_repository_selected" | "github_repository_out_of_scope" => {
                    (None, None, None, Some(987_i64), None)
                }
                kind if kind.starts_with("check_exception_") => {
                    (None, None, None, None, Some("check-1"))
                }
                _ => (None, None, None, None, None),
            };
            sqlx::query(
                "INSERT INTO access_events (workspace_id, member_id, kind, actor_member_id,
                     previous_role, role, github_repository_id, check_id)
                 VALUES ('northwind', 'priya', $1, $2, $3::text::workspace_role,
                         $4::text::workspace_role, $5::bigint::numeric, $6)",
            )
            .bind(kind)
            .bind(actor)
            .bind(previous_role)
            .bind(role)
            .bind(repository)
            .bind(check)
            .execute(&pool)
            .await
            .unwrap_or_else(|error| panic!("{kind}: {error}"));
        }
        let applied = full.run(&pool).await;
        let kept: i64 = sqlx::query_scalar("SELECT count(DISTINCT kind) FROM access_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        pool.close().await;
        sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
            .execute(&base)
            .await
            .unwrap();
        applied.unwrap();
        assert_eq!(kept, i64::try_from(kinds.len()).unwrap());
    }
}

mod lease {
    use std::{collections::HashMap, sync::Arc};

    use chrono::{DateTime, Utc};
    use sqlx::PgPool;

    use super::{ACCOUNT, healthy, lease, regions};
    use crate::{
        access,
        aws_connector::{
            Claim, Collected, Config, PasswordStandard, Reading, RunError, Trigger, claim_due,
            collect, record_claimed, release,
        },
        connector_contract::health::{HealthChange, HealthState},
    };

    const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

    fn config(workspace: &str) -> Arc<Config> {
        let values = HashMap::from([
            ("OPEN_COMPLIANCE_AWS_WORKSPACE", workspace.to_owned()),
            ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", ACCOUNT.to_owned()),
            (
                "OPEN_COMPLIANCE_AWS_REGIONS",
                "eu-west-1,us-east-1".to_owned(),
            ),
        ]);
        Config::from_settings(|key| values.get(key).cloned(), false, true)
            .unwrap()
            .unwrap()
    }

    /// What a run read on the healthy account, ready to store.
    async fn collected() -> Collected {
        let regions = regions();
        let evaluations =
            collect::run_all(&healthy(), &regions, &PasswordStandard::default(), lease()).await;
        let now = Utc::now();
        Collected {
            started_at: now,
            finished_at: now,
            reading: Reading {
                regions,
                evaluations,
                failure: None,
                health: HealthChange {
                    state: HealthState::Verified,
                    reason: None,
                },
            },
        }
    }

    /// The operator saves the schedule on or off, as `configure_schedule` does.
    async fn save_schedule(pool: &PgPool, workspace: &str, enabled: bool) {
        sqlx::query(
            "INSERT INTO aws_check_schedules
                 (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, 24, $2, statement_timestamp(), 'priya')
             ON CONFLICT (workspace_id) DO UPDATE SET
                 interval_hours = EXCLUDED.interval_hours,
                 enabled = EXCLUDED.enabled,
                 next_due_at = CASE
                     WHEN aws_check_schedules.enabled AND EXCLUDED.enabled
                     THEN least(aws_check_schedules.next_due_at,
                                statement_timestamp() + make_interval(hours => EXCLUDED.interval_hours))
                     ELSE statement_timestamp()
                 END,
                 updated_by_member_id = EXCLUDED.updated_by_member_id",
        )
        .bind(workspace)
        .bind(enabled)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn lease_until(pool: &PgPool, workspace: &str) -> Option<DateTime<Utc>> {
        sqlx::query_scalar("SELECT lease_until FROM aws_check_schedules WHERE workspace_id = $1")
            .bind(workspace)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn count(pool: &PgPool, table: &str, workspace: &str) -> i64 {
        sqlx::query_scalar(&format!(
            "SELECT count(*) FROM {table} WHERE workspace_id = $1"
        ))
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// Run A claims, outlives its lease, and the operator turns the schedule off and on; run B
    /// claims. A records nothing and its release leaves B's lease, and B records.
    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn a_run_that_outlives_its_lease_records_nothing_once_another_run_claims() {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let workspace = access::random_token().unwrap();
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
        let config = config(&workspace);
        save_schedule(&pool, &workspace, true).await;

        let first: Claim = claim_due(&pool, &workspace).await.unwrap().unwrap();
        // A second server finds the run in progress and does not claim it.
        assert!(claim_due(&pool, &workspace).await.unwrap().is_none());
        sqlx::query(
            "UPDATE aws_check_schedules SET lease_until = statement_timestamp() - interval '1 second'
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        save_schedule(&pool, &workspace, false).await;
        save_schedule(&pool, &workspace, true).await;
        let second = claim_due(&pool, &workspace).await.unwrap().unwrap();
        assert!(second.fence > first.fence);

        let late = record_claimed(
            &pool,
            &config,
            &first,
            Trigger::Scheduled,
            None,
            collected().await,
        )
        .await;
        assert!(matches!(late, Err(RunError::Superseded)));
        release(&mut pool.acquire().await.unwrap(), &first)
            .await
            .unwrap();
        assert!(lease_until(&pool, &workspace).await.is_some());
        assert_eq!(count(&pool, "aws_runs", &workspace).await, 0);
        assert_eq!(count(&pool, "connector_check_records", &workspace).await, 0);

        record_claimed(
            &pool,
            &config,
            &second,
            Trigger::Scheduled,
            None,
            collected().await,
        )
        .await
        .unwrap();
        assert!(lease_until(&pool, &workspace).await.is_none());
        assert_eq!(count(&pool, "aws_runs", &workspace).await, 1);
        assert_eq!(
            count(&pool, "connector_check_records", &workspace).await,
            10
        );
    }
}
