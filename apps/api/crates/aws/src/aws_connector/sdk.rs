//! The live [`Source`]: the official AWS SDK for Rust on rustls, reading with the role the
//! run assumed. Only read calls are made.

use aws_config::{BehaviorVersion, Region, SdkConfig, timeout::TimeoutConfig};
use aws_sdk_sts::{config::Credentials, error::ProvideErrorMetadata};
use aws_smithy_http_client::{
    Builder,
    tls::{Provider as TlsProvider, rustls_provider::CryptoMode},
};

use super::{
    Config,
    source::{
        AccountSummary, Analyzer, AnalyzerKind, AnalyzerStatus, CallError, ConfigRecorder,
        ConfigState, ConsolePasswords, CredentialReport, CredentialRow, ManagementEvents, Page,
        PasswordPolicy, PublicAccessBlock, RecorderLastStatus, Source, StandardStatus, Trail,
        TrailStatus,
    },
};
use crate::oidc_provider::REQUEST_TIMEOUT;

const DENIED: &[&str] = &[
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "UnauthorizedAccess",
    "AuthFailure",
    "OptInRequired",
    "InvalidClientTokenId",
    "UnrecognizedClientException",
    "AuthorizationError",
];
const THROTTLED: &[&str] = &[
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
    "RequestLimitExceeded",
    "SlowDown",
];

fn classify(error: &impl ProvideErrorMetadata) -> CallError {
    match error.code() {
        Some(code) if DENIED.contains(&code) => CallError::Denied,
        Some(code) if THROTTLED.contains(&code) => CallError::Throttled,
        _ => CallError::Unavailable,
    }
}

fn code(error: &impl ProvideErrorMetadata) -> Option<&str> {
    error.code()
}

/// Every AWS call, Verify connection's included, ends within the per-request timeout the other
/// connectors' clients use, retries included.
fn timeouts() -> TimeoutConfig {
    TimeoutConfig::builder()
        .operation_timeout(REQUEST_TIMEOUT)
        .build()
}

/// Why a run could not start reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// No Region came from the settings, the profile or the environment.
    NoRegion,
    AssumeRole(CallError),
    Identity(CallError),
    /// The credentials belong to another account than the one configured.
    AccountMismatch,
}

/// Credentials of one run, checked against the configured account.
pub struct Session {
    config: SdkConfig,
    account: String,
}

impl Session {
    /// Loads the source credentials, assumes the configured role (again for every run) and
    /// confirms the account before anything is read.
    pub async fn open(config: &Config) -> Result<Self, SessionError> {
        let mut loader = aws_config::defaults(BehaviorVersion::latest())
            .http_client(
                Builder::new()
                    .tls_provider(TlsProvider::Rustls(CryptoMode::Ring))
                    .build_https(),
            )
            .timeout_config(timeouts());
        if let Some(profile) = &config.profile {
            loader = loader.profile_name(profile);
        }
        let mut base = loader.load().await;
        if base.region().is_none() {
            let region = config
                .regions
                .as_ref()
                .and_then(|regions| regions.first())
                .ok_or(SessionError::NoRegion)?;
            base = base
                .to_builder()
                .region(Region::new(region.clone()))
                .build();
        }
        let config_for_reads = match &config.role {
            None => base,
            Some(role) => {
                let sts = aws_sdk_sts::Client::new(&base);
                let assumed = sts
                    .assume_role()
                    .role_arn(&role.arn)
                    .external_id(&role.external_id)
                    .role_session_name(config.session_name())
                    .send()
                    .await
                    .map_err(|error| SessionError::AssumeRole(classify(&error)))?;
                let credentials = assumed
                    .credentials()
                    .ok_or(SessionError::AssumeRole(CallError::Unavailable))?;
                let expiry = std::time::SystemTime::try_from(*credentials.expiration()).ok();
                let credentials = Credentials::new(
                    credentials.access_key_id(),
                    credentials.secret_access_key(),
                    Some(credentials.session_token().to_owned()),
                    expiry,
                    "open-compliance-assumed-role",
                );
                base.to_builder()
                    .credentials_provider(aws_sdk_sts::config::SharedCredentialsProvider::new(
                        credentials,
                    ))
                    .build()
            }
        };
        let identity = aws_sdk_sts::Client::new(&config_for_reads)
            .get_caller_identity()
            .send()
            .await
            .map_err(|error| SessionError::Identity(classify(&error)))?;
        if identity.account() != Some(config.account_id.as_str()) {
            return Err(SessionError::AccountMismatch);
        }
        Ok(Self {
            config: config_for_reads,
            account: config.account_id.clone(),
        })
    }

    fn regional(&self, region: &str) -> SdkConfig {
        self.config
            .to_builder()
            .region(Region::new(region.to_owned()))
            .build()
    }

    /// Regions enabled for the account.
    pub(crate) async fn enabled_regions(&self) -> Result<Vec<String>, CallError> {
        let output = aws_sdk_ec2::Client::new(&self.config)
            .describe_regions()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let mut regions: Vec<String> = output
            .regions()
            .iter()
            .filter_map(|region| region.region_name().map(str::to_owned))
            .collect();
        regions.sort();
        Ok(regions)
    }

    /// Probes one permission with a harmless read. `None` means granted.
    pub(crate) async fn probe(&self, action: &str, region: &str) -> Option<CallError> {
        const PROBE_NAME: &str = "open-compliance-permission-probe";
        let config = self.regional(region);
        let result: Result<(), CallError> = match action {
            "s3:GetAccountPublicAccessBlock" => self.public_access_block().await.map(drop),
            "ec2:DescribeRegions" => self.enabled_regions().await.map(drop),
            "ec2:GetEbsEncryptionByDefault" => {
                self.ebs_encryption_by_default(region).await.map(drop)
            }
            "cloudtrail:DescribeTrails" => self.trails(region).await.map(drop),
            "cloudtrail:GetTrailStatus" => aws_sdk_cloudtrail::Client::new(&config)
                .get_trail_status()
                .name(PROBE_NAME)
                .send()
                .await
                .map(drop)
                .or_else(|error| allowed_unless_denied(&error)),
            "cloudtrail:GetEventSelectors" => aws_sdk_cloudtrail::Client::new(&config)
                .get_event_selectors()
                .trail_name(PROBE_NAME)
                .send()
                .await
                .map(drop)
                .or_else(|error| allowed_unless_denied(&error)),
            "iam:GenerateCredentialReport" => aws_sdk_iam::Client::new(&self.config)
                .generate_credential_report()
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error)),
            "iam:GetCredentialReport" => aws_sdk_iam::Client::new(&self.config)
                .get_credential_report()
                .send()
                .await
                .map(drop)
                .or_else(|error| allowed_unless_denied(&error)),
            "iam:GetAccountSummary" => self.account_summary().await.map(drop),
            "iam:GetAccountPasswordPolicy" => self.password_policy().await.map(drop),
            "guardduty:ListDetectors" => self.guardduty_detectors(region, None).await.map(drop),
            "guardduty:GetDetector" => aws_sdk_guardduty::Client::new(&config)
                .get_detector()
                .detector_id("00000000000000000000000000000000")
                .send()
                .await
                .map(drop)
                .or_else(|error| allowed_unless_denied(&error)),
            "access-analyzer:ListAnalyzers" => self.analyzers(region, None).await.map(drop),
            "config:DescribeConfigurationRecorders" => aws_sdk_config::Client::new(&config)
                .describe_configuration_recorders()
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error)),
            "config:DescribeConfigurationRecorderStatus" => aws_sdk_config::Client::new(&config)
                .describe_configuration_recorder_status()
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error)),
            "config:DescribeDeliveryChannels" => aws_sdk_config::Client::new(&config)
                .describe_delivery_channels()
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error)),
            "securityhub:DescribeHub" => self.security_hub(region).await.map(drop),
            "securityhub:GetEnabledStandards" => aws_sdk_securityhub::Client::new(&config)
                .get_enabled_standards()
                .send()
                .await
                .map(drop)
                .or_else(|error| allowed_unless_denied(&error)),
            _ => Err(CallError::Unavailable),
        };
        result.err()
    }

    pub(crate) fn account(&self) -> &str {
        &self.account
    }
}

/// A probe whose request reached the service's authorization: only a refusal means the
/// permission is missing.
fn allowed_unless_denied(error: &impl ProvideErrorMetadata) -> Result<(), CallError> {
    match classify(error) {
        CallError::Unavailable if error.code().is_some() => Ok(()),
        other => Err(other),
    }
}

/// A trail DescribeTrails listed. A trail without its ARN or its multi-Region flag is
/// unreadable, never single-Region.
fn listed_trail(
    trail: &aws_sdk_cloudtrail::types::Trail,
    region: &str,
) -> Result<Trail, CallError> {
    let arn = trail.trail_arn().ok_or(CallError::Unavailable)?;
    Ok(Trail {
        arn: arn.to_owned(),
        name: trail
            .name()
            .or_else(|| arn.rsplit('/').next())
            .unwrap_or(arn)
            .to_owned(),
        home_region: trail.home_region().unwrap_or(region).to_owned(),
        multi_region: trail
            .is_multi_region_trail()
            .ok_or(CallError::Unavailable)?,
        organization: trail.is_organization_trail().unwrap_or(false),
    })
}

/// A trail's status. A status without its logging flag is unreadable, never stopped.
fn trail_status(
    output: &aws_sdk_cloudtrail::operation::get_trail_status::GetTrailStatusOutput,
) -> Result<TrailStatus, CallError> {
    Ok(TrailStatus {
        logging: output.is_logging().ok_or(CallError::Unavailable)?,
        delivery_error: output
            .latest_delivery_error()
            .filter(|error| !error.is_empty())
            .map(str::to_owned),
    })
}

/// Reads a recorder's `lastStatus`: Success and Failure as such, anything else as no result yet.
fn last_status(status: Option<&aws_sdk_config::types::RecorderStatus>) -> RecorderLastStatus {
    use aws_sdk_config::types::RecorderStatus;
    match status {
        Some(RecorderStatus::Success) => RecorderLastStatus::Success,
        Some(RecorderStatus::Failure) => RecorderLastStatus::Failure,
        _ => RecorderLastStatus::NoResult,
    }
}

/// Reads the credential report as CSV, its columns by header name: the root row and whether
/// any other user has a console password. A row that does not parse is unreadable for that
/// user only; without a readable root row the report is unreadable.
fn parse_report(content: &[u8]) -> Option<CredentialReport> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(content);
    let header = reader.byte_headers().ok()?.clone();
    let column = |name: &str| header.iter().position(|field| field == name.as_bytes());
    let (user, password, mfa, key_1, key_2) = (
        column("user")?,
        column("password_enabled")?,
        column("mfa_active")?,
        column("access_key_1_active")?,
        column("access_key_2_active")?,
    );
    let mut root = None;
    let mut present = false;
    let mut unreadable = false;
    for record in reader.byte_records() {
        let record = match record {
            Ok(record) if record.len() == header.len() => record,
            _ => {
                unreadable = true;
                continue;
            }
        };
        let flag = |index: usize| {
            record
                .get(index)
                .is_some_and(|value| value.eq_ignore_ascii_case(b"true"))
        };
        if record.get(user) == Some(b"<root_account>".as_slice()) {
            root = Some(CredentialRow {
                // The report says not_supported for a root user that has a password; only
                // false shows a root user without one.
                password_enabled: record
                    .get(password)
                    .is_none_or(|value| !value.eq_ignore_ascii_case(b"false")),
                mfa_active: flag(mfa),
                access_key_1_active: flag(key_1),
                access_key_2_active: flag(key_2),
            });
        } else if flag(password) {
            present = true;
        }
    }
    Some(CredentialReport {
        root: root?,
        console_passwords: if present {
            ConsolePasswords::Present
        } else if unreadable {
            ConsolePasswords::Unknown
        } else {
            ConsolePasswords::Absent
        },
    })
}

impl Source for Session {
    async fn public_access_block(&self) -> Result<Option<PublicAccessBlock>, CallError> {
        match aws_sdk_s3control::Client::new(&self.config)
            .get_public_access_block()
            .account_id(&self.account)
            .send()
            .await
        {
            Ok(output) => {
                Ok(output
                    .public_access_block_configuration()
                    .map(|block| PublicAccessBlock {
                        block_public_acls: block.block_public_acls().unwrap_or(false),
                        ignore_public_acls: block.ignore_public_acls().unwrap_or(false),
                        block_public_policy: block.block_public_policy().unwrap_or(false),
                        restrict_public_buckets: block.restrict_public_buckets().unwrap_or(false),
                    }))
            }
            Err(error) if code(&error) == Some("NoSuchPublicAccessBlockConfiguration") => Ok(None),
            Err(error) => Err(classify(&error)),
        }
    }

    async fn trails(&self, region: &str) -> Result<Vec<Trail>, CallError> {
        let output = aws_sdk_cloudtrail::Client::new(&self.regional(region))
            .describe_trails()
            .include_shadow_trails(true)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        output
            .trail_list()
            .iter()
            .map(|trail| listed_trail(trail, region))
            .collect()
    }

    async fn trail_status(&self, region: &str, arn: &str) -> Result<TrailStatus, CallError> {
        let output = aws_sdk_cloudtrail::Client::new(&self.regional(region))
            .get_trail_status()
            .name(arn)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        trail_status(&output)
    }

    async fn management_events(
        &self,
        region: &str,
        arn: &str,
    ) -> Result<ManagementEvents, CallError> {
        use aws_sdk_cloudtrail::types::ReadWriteType;
        let output = aws_sdk_cloudtrail::Client::new(&self.regional(region))
            .get_event_selectors()
            .trail_name(arn)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let classic = output.event_selectors().iter().any(|selector| {
            selector.include_management_events().unwrap_or(false)
                && selector.read_write_type() == Some(&ReadWriteType::All)
                && selector.exclude_management_event_sources().is_empty()
        });
        let advanced = output.advanced_event_selectors().iter().any(|selector| {
            let fields = selector.field_selectors();
            let management = fields.iter().any(|field| {
                field.field() == "eventCategory"
                    && field.equals().iter().any(|value| value == "Management")
            });
            let narrowed = fields
                .iter()
                .any(|field| field.field() == "readOnly" || field.field() == "eventSource");
            management && !narrowed
        });
        Ok(ManagementEvents {
            all_read_write: classic || advanced,
        })
    }

    async fn request_credential_report(&self) -> Result<bool, CallError> {
        use aws_sdk_iam::types::ReportStateType;
        let generated = aws_sdk_iam::Client::new(&self.config)
            .generate_credential_report()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        Ok(generated.state() == Some(&ReportStateType::Complete))
    }

    async fn credential_report(&self) -> Result<CredentialReport, CallError> {
        let iam = aws_sdk_iam::Client::new(&self.config);
        let report = match iam.get_credential_report().send().await {
            Ok(report) => report,
            Err(error)
                if matches!(
                    code(&error),
                    Some("ReportNotPresent" | "ReportExpired" | "ReportInProgress")
                ) =>
            {
                return Err(CallError::NotReady);
            }
            Err(error) => return Err(classify(&error)),
        };
        let content = report.content().ok_or(CallError::Unavailable)?;
        parse_report(content.as_ref()).ok_or(CallError::Unavailable)
    }

    async fn account_summary(&self) -> Result<AccountSummary, CallError> {
        use aws_sdk_iam::types::SummaryKeyType;
        let output = aws_sdk_iam::Client::new(&self.config)
            .get_account_summary()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let map = output.summary_map();
        let flag = |key: SummaryKeyType| map.and_then(|map| map.get(&key)).map(|value| *value > 0);
        Ok(AccountSummary {
            mfa_enabled: flag(SummaryKeyType::AccountMfaEnabled),
            access_keys_present: flag(SummaryKeyType::AccountAccessKeysPresent),
        })
    }

    async fn password_policy(&self) -> Result<Option<PasswordPolicy>, CallError> {
        match aws_sdk_iam::Client::new(&self.config)
            .get_account_password_policy()
            .send()
            .await
        {
            Ok(output) => Ok(output.password_policy().map(|policy| PasswordPolicy {
                require_uppercase: policy.require_uppercase_characters(),
                require_lowercase: policy.require_lowercase_characters(),
                require_symbols: policy.require_symbols(),
                require_numbers: policy.require_numbers(),
                minimum_length: policy.minimum_password_length(),
                reuse_prevention: policy.password_reuse_prevention(),
                max_age_days: policy.max_password_age(),
            })),
            Err(error) if code(&error) == Some("NoSuchEntity") => Ok(None),
            Err(error) => Err(classify(&error)),
        }
    }

    async fn guardduty_detectors(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        let output = aws_sdk_guardduty::Client::new(&self.regional(region))
            .list_detectors()
            .set_next_token(token)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        Ok(Page {
            items: output.detector_ids().to_vec(),
            next: output
                .next_token()
                .filter(|token| !token.is_empty())
                .map(str::to_owned),
        })
    }

    async fn guardduty_detector_enabled(
        &self,
        region: &str,
        detector: &str,
    ) -> Result<bool, CallError> {
        use aws_sdk_guardduty::types::DetectorStatus;
        let output = aws_sdk_guardduty::Client::new(&self.regional(region))
            .get_detector()
            .detector_id(detector)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        Ok(output.status() == Some(&DetectorStatus::Enabled))
    }

    async fn ebs_encryption_by_default(&self, region: &str) -> Result<bool, CallError> {
        let output = aws_sdk_ec2::Client::new(&self.regional(region))
            .get_ebs_encryption_by_default()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        output
            .ebs_encryption_by_default()
            .ok_or(CallError::Unavailable)
    }

    async fn analyzers(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<Analyzer>, CallError> {
        use aws_sdk_accessanalyzer::types::{AnalyzerStatus as Status, Type};
        let output = aws_sdk_accessanalyzer::Client::new(&self.regional(region))
            .list_analyzers()
            .set_next_token(token)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        Ok(Page {
            items: output
                .analyzers()
                .iter()
                .map(|analyzer| Analyzer {
                    name: analyzer.name().to_owned(),
                    kind: match analyzer.r#type() {
                        Type::Account | Type::Organization => AnalyzerKind::ExternalAccess,
                        _ => AnalyzerKind::Other,
                    },
                    status: match analyzer.status() {
                        Status::Active => AnalyzerStatus::Active,
                        Status::Creating => AnalyzerStatus::Creating,
                        Status::Disabled => AnalyzerStatus::Disabled,
                        _ => AnalyzerStatus::Failed,
                    },
                })
                .collect(),
            next: output
                .next_token()
                .filter(|token| !token.is_empty())
                .map(str::to_owned),
        })
    }

    async fn config_state(&self, region: &str) -> Result<ConfigState, CallError> {
        let client = aws_sdk_config::Client::new(&self.regional(region));
        let recorders = client
            .describe_configuration_recorders()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let statuses = client
            .describe_configuration_recorder_status()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let channels = client
            .describe_delivery_channels()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let recorder = recorders.configuration_recorders().first().map(|recorder| {
            let name = recorder.name().unwrap_or_default().to_owned();
            let status = statuses
                .configuration_recorders_status()
                .iter()
                .find(|status| status.name() == Some(name.as_str()));
            ConfigRecorder {
                recording: status.is_some_and(|status| status.recording()),
                last_status: last_status(status.and_then(|status| status.last_status())),
                all_supported: recorder
                    .recording_group()
                    .is_some_and(|group| group.all_supported()),
                role_arn: recorder.role_arn().unwrap_or_default().to_owned(),
                name,
            }
        });
        Ok(ConfigState {
            recorder,
            delivery_channel: !channels.delivery_channels().is_empty(),
        })
    }

    async fn security_hub(&self, region: &str) -> Result<bool, CallError> {
        match aws_sdk_securityhub::Client::new(&self.regional(region))
            .describe_hub()
            .send()
            .await
        {
            Ok(_) => Ok(true),
            Err(error)
                if matches!(
                    code(&error),
                    Some("InvalidAccessException" | "ResourceNotFoundException")
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(classify(&error)),
        }
    }

    async fn enabled_standards(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<StandardStatus>, CallError> {
        use aws_sdk_securityhub::types::StandardsStatus;
        let output = aws_sdk_securityhub::Client::new(&self.regional(region))
            .get_enabled_standards()
            .set_next_token(token)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        Ok(Page {
            items: output
                .standards_subscriptions()
                .iter()
                .map(|subscription| {
                    if subscription.standards_status() == Some(&StandardsStatus::Ready) {
                        StandardStatus::Ready
                    } else {
                        StandardStatus::NotReady
                    }
                })
                .collect(),
            next: output
                .next_token()
                .filter(|token| !token.is_empty())
                .map(str::to_owned),
        })
    }
}

#[cfg(test)]
mod tests {
    use aws_sdk_config::types::RecorderStatus;

    use aws_sdk_cloudtrail::{
        operation::get_trail_status::GetTrailStatusOutput, types::Trail as ListedTrail,
    };

    use super::{
        CallError, ConsolePasswords, RecorderLastStatus, last_status, listed_trail, parse_report,
        trail_status,
    };

    /// CloudTrail fields AWS may leave out are unreadable, never read as off.
    #[test]
    fn a_trail_without_its_flags_is_unreadable_not_off() {
        const ARN: &str = "arn:aws:cloudtrail:us-east-1:111122223333:trail/organization-audit";
        let listed = listed_trail(
            &ListedTrail::builder()
                .trail_arn(ARN)
                .is_multi_region_trail(false)
                .build(),
            "us-east-1",
        )
        .unwrap();
        assert!(!listed.multi_region);
        assert_eq!(listed.name, "organization-audit");
        assert_eq!(
            listed_trail(&ListedTrail::builder().trail_arn(ARN).build(), "us-east-1"),
            Err(CallError::Unavailable)
        );
        assert!(
            !trail_status(&GetTrailStatusOutput::builder().is_logging(false).build())
                .unwrap()
                .logging
        );
        assert_eq!(
            trail_status(&GetTrailStatusOutput::builder().build()),
            Err(CallError::Unavailable)
        );
    }

    /// Each `lastStatus` AWS Config documents, a value it may add later and a missing one.
    #[test]
    fn a_recorder_last_status_other_than_success_or_failure_is_no_result() {
        for (value, expected) in [
            (Some("Success"), RecorderLastStatus::Success),
            (Some("Failure"), RecorderLastStatus::Failure),
            (Some("Pending"), RecorderLastStatus::NoResult),
            (Some("NotApplicable"), RecorderLastStatus::NoResult),
            (Some("Paused"), RecorderLastStatus::NoResult),
            (None, RecorderLastStatus::NoResult),
        ] {
            let status = value.map(RecorderStatus::from);
            assert_eq!(last_status(status.as_ref()), expected, "{value:?}");
        }
    }

    #[test]
    fn the_credential_report_reads_the_root_row_and_password_users() {
        let report = parse_report(
            b"user,arn,password_enabled,mfa_active,access_key_1_active,access_key_2_active\n\
<root_account>,arn:aws:iam::111122223333:root,false,true,false,false\n\
priya,arn:aws:iam::111122223333:user/priya,true,true,false,false\n",
        )
        .unwrap();
        assert!(report.root.mfa_active);
        assert!(!report.root.password_enabled);
        assert_eq!(report.console_passwords, ConsolePasswords::Present);
        assert!(parse_report(b"user,arn\npriya,arn:aws:iam::111122223333:user/priya\n").is_none());
    }

    const HEADER: &str =
        "user,arn,password_enabled,mfa_active,access_key_1_active,access_key_2_active\n";
    const ROOT: &str =
        "<root_account>,arn:aws:iam::111122223333:root,not_supported,true,false,false\n";

    /// IAM user names may contain commas; quoted, the user's row reads in full.
    #[test]
    fn a_quoted_user_name_with_a_comma_reads_its_row() {
        let report = parse_report(
            format!(
                "{HEADER}{ROOT}\"ops,admin\",\"arn:aws:iam::111122223333:user/ops,admin\",true,true,false,false\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(report.root.mfa_active);
        assert_eq!(report.console_passwords, ConsolePasswords::Present);
    }

    /// A user's row that does not parse leaves only that user unread: the root row still
    /// reads, and whether any user has a console password is unknown.
    #[test]
    fn a_malformed_user_row_is_unreadable_for_that_user_only() {
        let report = parse_report(
            format!(
                "{HEADER}{ROOT}ops,admin,arn:aws:iam::111122223333:user/ops,admin,false,false,false,false\n\
                 priya,arn:aws:iam::111122223333:user/priya,false,false,false,false\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(report.root.password_enabled);
        assert!(report.root.mfa_active);
        assert_eq!(report.console_passwords, ConsolePasswords::Unknown);
        // A malformed root row leaves the report unreadable.
        assert!(
            parse_report(
                format!("{HEADER}<root_account>,arn:aws:iam::111122223333:root,true\n").as_bytes()
            )
            .is_none()
        );
    }

    /// The columns are found by their header names, in whatever order the report gives them.
    #[test]
    fn the_report_columns_are_read_by_header_name() {
        let report = parse_report(
            b"access_key_2_active,mfa_active,user,password_enabled,arn,access_key_1_active\n\
false,false,<root_account>,false,arn:aws:iam::111122223333:root,true\n\
false,true,priya,false,arn:aws:iam::111122223333:user/priya,false\n",
        )
        .unwrap();
        assert!(!report.root.mfa_active);
        assert!(!report.root.password_enabled);
        assert!(report.root.access_key_1_active);
        assert!(!report.root.access_key_2_active);
        assert_eq!(report.console_passwords, ConsolePasswords::Absent);
    }
}
