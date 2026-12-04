//! Contract tests of the AWS tests on hand-written provider responses: pass, fail and
//! insufficient evidence for every test, plus paging and permission-denied cases.

use std::collections::HashMap;

use chrono::Utc;

use super::{
    PasswordStandard, collect,
    rules::{self},
    source::{
        AccountSummary, Analyzer, AnalyzerKind, AnalyzerStatus, CallError, ConfigRecorder,
        ConfigState, CredentialReport, CredentialRow, ManagementEvents, Page, PasswordPolicy,
        PublicAccessBlock, Source, StandardStatus, Trail, TrailStatus,
    },
};
use crate::connector_contract::{CoverageReason, CoverageState, Outcome, RuleIdentity};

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
    report: Answer<CredentialReport>,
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
            last_status_success: true,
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
        report: Ok(CredentialReport {
            root: CredentialRow {
                password_enabled: true,
                mfa_active: true,
                access_key_1_active: false,
                access_key_2_active: false,
            },
            users_with_passwords: true,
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
    async fn credential_report(&self) -> Answer<CredentialReport> {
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
}

/// Runs every test and returns the settled outcome and coverage of one rule.
async fn settled(fake: &Fake, rule: RuleIdentity) -> (Outcome, CoverageState, Vec<CoverageReason>) {
    let now = Utc::now();
    let regions = regions();
    let (rule, evaluation) = collect::run_all(fake, &regions, &PasswordStandard::default())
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
        users_with_passwords: true,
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
        users_with_passwords: true,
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
        users_with_passwords: true,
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
        users_with_passwords: false,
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
