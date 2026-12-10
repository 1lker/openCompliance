//! Live AWS SDK reads and permission probes for Amazon GuardDuty runtime coverage
//! (`aws-guardduty-runtime-and-server-coverage`) and GuardDuty + Security Hub threat-finding
//! timely triage (`aws-security-findings-timely-triage`).
//!
//! All calls are strictly read-only. Page sizes, batch ceilings, and rate limits follow AWS's
//! published API reference bounds in [`crate::aws_connector::essential_eight_constants`].

use std::{
    collections::BTreeMap,
    future::Future,
    sync::{Mutex, OnceLock, PoisonError},
    time::{Duration, Instant},
};

use aws_config::SdkConfig;
use aws_sdk_guardduty::{
    operation::{
        get_detector::GetDetectorOutput, get_findings::GetFindingsOutput,
        list_coverage::ListCoverageOutput, list_findings::ListFindingsOutput,
    },
    primitives::DateTime as SmithyDateTime,
    types::{
        Condition, CoverageFilterCondition, CoverageFilterCriteria, CoverageFilterCriterion,
        CoverageFilterCriterionKey, CoverageResource, Finding, FindingCriteria, Resource,
    },
};
use aws_sdk_securityhub::{
    config::{Builder as SecurityHubConfigBuilder, retry::RetryConfig},
    error::{ProvideErrorMetadata, SdkError},
    operation::get_findings::GetFindingsOutput as SecurityHubGetFindingsOutput,
    types::{
        AwsSecurityFinding, AwsSecurityFindingFilters, Resource as SecurityHubResource,
        StringFilter, StringFilterComparison,
    },
};
use chrono::{DateTime, Utc};

use super::{
    classify, named, next_page,
    resources::{PROBE_PAGE, granted_or_not_found},
    sigv4::{AWS_SDK_STANDARD_MAX_ATTEMPTS, retry_backoff, short_arn_id},
};
use crate::{
    aws_connector::{
        essential_eight_constants::{
            GUARDDUTY_GET_FINDINGS_BATCH_MAX, GUARDDUTY_LIST_MAX_RESULTS,
            SECURITYHUB_GET_FINDINGS_BURST, SECURITYHUB_GET_FINDINGS_RATE_PER_SEC,
        },
        source::{
            CallError, GuardDutyAdditionalConfig, GuardDutyCoverageResource, GuardDutyDetector,
            GuardDutyDetectorFeature, GuardDutyFinding, Page, SecurityHubThreatFinding,
        },
    },
    test_settings::SECURITYHUB_MAX_PRODUCT_FILTERS,
};

/// Largest page size AWS Security Hub `GetFindings` documents (`MaxResults`: 1 to 100).
///
/// Source: https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_GetFindings.html
pub(super) const SECURITYHUB_FINDINGS_PAGE: i32 = 100;

/// Syntactically valid 32-hex GuardDuty detector ID that names no real detector, used by
/// permission probes so AWS checks IAM authorization and returns `BadRequestException` when
/// granted. Matches `Probe::Detector` in `sdk.rs`.
const GUARDDUTY_PROBE_DETECTOR_ID: &str = "00000000000000000000000000000000";

/// Syntactically valid 32-hex GuardDuty finding ID that names no real finding, used for the
/// `guardduty:GetFindings` permission probe.
const GUARDDUTY_PROBE_FINDING_ID: &str = "00000000000000000000000000000000";

/// Documented GuardDuty error code returned when a caller holds permission for `ListCoverage`,
/// `ListFindings`, or `GetFindings` against a nonexistent detector ID.
///
/// Sources:
/// - https://docs.aws.amazon.com/guardduty/latest/APIReference/API_ListCoverage.html
/// - https://docs.aws.amazon.com/guardduty/latest/APIReference/API_ListFindings.html
/// - https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetFindings.html
const GUARDDUTY_MISSING_DETECTOR: &[&str] = &["BadRequestException"];

/// Default Security Hub `ProductName` values excluded when the operator leaves
/// `securityhub_threat_products` unset or empty, so CSPM posture findings emitted directly by
/// Security Hub are not fetched as threat findings.
const SECURITY_HUB_PRODUCT_NAME: &str = "Security Hub";
const SECURITY_HUB_CSPM_PRODUCT_NAME: &str = "Security Hub CSPM";

/// Maximum cached per-`(account_id, region)` bucket entries before idle refilled entries are
/// pruned to avoid unbounded memory growth on long-lived servers.
const MAX_IDLE_BUCKET_ENTRIES: usize = 256;

/// Per-`(account_id, region)` token bucket enforcing AWS Security Hub `GetFindings` documented
/// steady-state rate limit (`3` req/s) and burst limit (`6` req/s).
///
/// Source: https://docs.aws.amazon.com/securityhub/1.0/APIReference/Welcome.html
#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
    rate_per_sec: f64,
    burst: f64,
}

impl TokenBucket {
    fn new(now: Instant, rate_per_sec: u32, burst: u32) -> Self {
        let rate = f64::from(rate_per_sec.max(1));
        let cap = f64::from(burst.max(1));
        Self {
            tokens: cap,
            last_refill: now,
            rate_per_sec: rate,
            burst: cap,
        }
    }

    /// Reserves one request token at `now` and returns the duration the caller must wait before
    /// sending the request. Never returns a negative or NaN duration.
    fn reserve(&mut self, now: Instant) -> Duration {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 && elapsed.is_finite() {
            self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.burst);
            self.last_refill = now;
        }
        self.tokens -= 1.0;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            let wait_secs = (-self.tokens) / self.rate_per_sec;
            if wait_secs.is_finite() && wait_secs > 0.0 {
                Duration::from_secs_f64(wait_secs)
            } else {
                Duration::ZERO
            }
        }
    }
}

fn security_hub_buckets() -> &'static Mutex<BTreeMap<(String, String), TokenBucket>> {
    static BUCKETS: OnceLock<Mutex<BTreeMap<(String, String), TokenBucket>>> = OnceLock::new();
    BUCKETS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn reserve_security_hub_token(
    buckets: &mut BTreeMap<(String, String), TokenBucket>,
    account_id: &str,
    region: &str,
    now: Instant,
) -> Duration {
    if buckets.len() >= MAX_IDLE_BUCKET_ENTRIES {
        buckets.retain(|_, bucket| {
            let elapsed = now
                .saturating_duration_since(bucket.last_refill)
                .as_secs_f64();
            !elapsed.is_finite() || bucket.tokens + elapsed * bucket.rate_per_sec < bucket.burst
        });
    }
    let bucket = buckets
        .entry((account_id.to_owned(), region.to_owned()))
        .or_insert_with(|| {
            TokenBucket::new(
                now,
                SECURITYHUB_GET_FINDINGS_RATE_PER_SEC,
                SECURITYHUB_GET_FINDINGS_BURST,
            )
        });
    bucket.reserve(now)
}

/// Paces AWS Security Hub `GetFindings` calls per `(account_id, region)` against AWS's
/// documented 3 req/s steady-state and 6 req/s burst limits.
pub(super) async fn pace_security_hub_get_findings(account_id: &str, region: &str) {
    let wait = {
        let now = Instant::now();
        let mut map = security_hub_buckets()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        reserve_security_hub_token(&mut map, account_id, region, now)
    };
    if !wait.is_zero() {
        tokio::time::sleep(wait).await;
    }
}

/// Executes an async read operation with bounded retries while `is_retryable` holds, stopping
/// after [`AWS_SDK_STANDARD_MAX_ATTEMPTS`] attempts with AWS's documented exponential backoff.
async fn retry_throttled<T, E, F, Fut>(
    mut call: F,
    is_retryable: impl Fn(&E) -> bool,
    mut delay_fn: impl FnMut(u32) -> Duration,
) -> Result<T, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let max_attempts = AWS_SDK_STANDARD_MAX_ATTEMPTS.max(1);
    let mut attempt = 0;
    loop {
        match call().await {
            Ok(value) => return Ok(value),
            Err(error) if is_retryable(&error) && attempt + 1 < max_attempts => {
                let wait = delay_fn(attempt);
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

fn classify_security_hub_error<E>(error: &SdkError<E>) -> CallError
where
    SdkError<E>: ProvideErrorMetadata,
{
    let classified = classify(error);
    if classified == CallError::Unavailable
        && error
            .raw_response()
            .is_some_and(|raw| raw.status().as_u16() == 429)
    {
        CallError::Throttled
    } else {
        classified
    }
}

fn is_retryable_error_parts(
    classified: CallError,
    code: Option<&str>,
    http_status: Option<u16>,
    is_transport_or_timeout: bool,
) -> bool {
    classified == CallError::Throttled
        || is_transport_or_timeout
        || http_status.is_some_and(|status| status == 429 || (500..600).contains(&status))
        || matches!(
            code,
            Some("InternalException" | "InternalServerException" | "ServiceUnavailable")
        )
}

fn is_retryable_security_hub_error<E>(error: &SdkError<E>) -> bool
where
    SdkError<E>: ProvideErrorMetadata,
{
    is_retryable_error_parts(
        classify_security_hub_error(error),
        error.code(),
        error.raw_response().map(|raw| raw.status().as_u16()),
        matches!(
            error,
            SdkError::TimeoutError(_) | SdkError::DispatchFailure(_)
        ),
    )
}

fn security_hub_no_retry_config(config: &SdkConfig) -> aws_sdk_securityhub::Config {
    SecurityHubConfigBuilder::from(config)
        .retry_config(RetryConfig::disabled())
        .build()
}

fn smithy_datetime(dt: &SmithyDateTime) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(dt.secs(), dt.subsec_nanos())
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Redacts AWS IAM access key identifiers (`AKIA...`, `ASIA...`, or `AWS::IAM::AccessKey:...`)
/// anywhere inside an identifier so credentials never survive into observations or receipts.
fn redact_access_key_id(raw: &str) -> String {
    if contains_ascii_case_insensitive(raw, "aws::iam::accesskey:") {
        return "iam-access-key".to_owned();
    }
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        let starts_key = (bytes[i..].starts_with(b"AKIA") || bytes[i..].starts_with(b"ASIA"))
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric());
        if starts_key {
            let mut end = i + 4;
            while end < bytes.len()
                && (bytes[end].is_ascii_uppercase() || bytes[end].is_ascii_digit())
            {
                end += 1;
            }
            if end - (i + 4) >= 12 {
                out.push_str("redacted-access-key");
                i = end;
                continue;
            }
        }
        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Strips account-bearing ARN prefixes and redacts IAM access key identifiers so neither
/// account IDs nor credentials survive into parsed finding or resource identifiers.
fn sanitize_short_identifier(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if contains_ascii_case_insensitive(trimmed, "aws::iam::accesskey:") {
        return "iam-access-key".to_owned();
    }
    let shortened = short_arn_id(trimmed);
    redact_access_key_id(&shortened)
}

/// Parses an RFC-3339 timestamp field from GuardDuty or Security Hub.
/// Returns `(Some(dt), false)` when valid, `(None, false)` when omitted/blank, and
/// `(None, true)` when present but unparseable so callers never silently ignore corrupt dates.
fn parse_rfc3339_field(raw: Option<&str>) -> (Option<DateTime<Utc>>, bool) {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, false);
    };
    match DateTime::parse_from_rfc3339(trimmed) {
        Ok(dt) => (Some(dt.with_timezone(&Utc)), false),
        Err(_) => (None, true),
    }
}

fn non_empty_trimmed(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Parses `guardduty:GetDetector` output into [`GuardDutyDetector`].
fn parse_guardduty_detector(
    detector: &str,
    output: &GetDetectorOutput,
) -> Result<GuardDutyDetector, CallError> {
    let mut features = Vec::with_capacity(output.features().len());
    for feat in output.features() {
        let name = named(feat.name().map(|n| n.as_str()))?;
        let mut additional_configuration =
            Vec::with_capacity(feat.additional_configuration().len());
        for cfg in feat.additional_configuration() {
            let cfg_name = named(cfg.name().map(|n| n.as_str()))?;
            additional_configuration.push(GuardDutyAdditionalConfig {
                name: cfg_name,
                status: cfg.status().map(|s| s.as_str().to_owned()),
            });
        }
        features.push(GuardDutyDetectorFeature {
            name,
            status: feat.status().map(|s| s.as_str().to_owned()),
            additional_configuration,
        });
    }
    Ok(GuardDutyDetector {
        id: detector.to_owned(),
        status: output.status().map(|s| s.as_str().to_owned()),
        features,
    })
}

/// Parses one `guardduty:ListCoverage` resource entry into [`GuardDutyCoverageResource`].
fn parse_guardduty_coverage_resource(
    res: &CoverageResource,
) -> Result<GuardDutyCoverageResource, CallError> {
    let details = res.resource_details();
    let raw_id = details
        .and_then(|d| {
            d.ec2_instance_details()
                .and_then(|e| e.instance_id())
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    d.eks_cluster_details()
                        .and_then(|e| e.cluster_name())
                        .filter(|s| !s.trim().is_empty())
                })
                .or_else(|| {
                    d.ecs_cluster_details()
                        .and_then(|e| e.cluster_name())
                        .filter(|s| !s.trim().is_empty())
                })
        })
        .or_else(|| res.resource_id().filter(|s| !s.trim().is_empty()));
    let resource_id = raw_id
        .map(sanitize_short_identifier)
        .filter(|id| !id.is_empty())
        .ok_or(CallError::Unavailable)?;
    let resource_type = details
        .and_then(|d| d.resource_type())
        .map(|t| t.as_str().to_owned());
    let ecs_is_fargate = details
        .and_then(|d| d.ecs_cluster_details())
        .and_then(|e| e.fargate_details())
        .is_some();
    let agent_version = details
        .and_then(|d| {
            d.ec2_instance_details()
                .and_then(|e| e.agent_details())
                .and_then(|a| a.version())
                .or_else(|| {
                    d.eks_cluster_details()
                        .and_then(|e| e.addon_details())
                        .and_then(|a| a.addon_version())
                })
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Ok(GuardDutyCoverageResource {
        resource_id,
        resource_type,
        ecs_is_fargate,
        coverage_status: res.coverage_status().map(|s| s.as_str().to_owned()),
        agent_version,
        issue: non_empty_trimmed(res.issue()),
        updated_at: res.updated_at().and_then(smithy_datetime),
    })
}

fn parse_guardduty_coverage_page(
    output: &ListCoverageOutput,
    account_id: &str,
) -> Result<Page<GuardDutyCoverageResource>, CallError> {
    let mut items = Vec::with_capacity(output.resources().len());
    for res in output.resources() {
        if res
            .account_id()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .is_some_and(|other| other != account_id)
        {
            continue;
        }
        items.push(parse_guardduty_coverage_resource(res)?);
    }
    Ok(Page {
        items,
        next: next_page(output.next_token()),
    })
}

fn parse_guardduty_finding_ids_page(output: &ListFindingsOutput) -> Page<String> {
    Page {
        items: output
            .finding_ids()
            .iter()
            .map(|id| id.trim().to_owned())
            .filter(|id| !id.is_empty())
            .collect(),
        next: next_page(output.next_token()),
    }
}

/// Extracts a safe short affected-resource identifier from a GuardDuty [`Resource`].
/// Never extracts IAM access key IDs, secrets, or raw account-bearing ARN prefixes.
fn extract_guardduty_resource_id(resource: &Resource) -> Option<String> {
    let raw = resource
        .instance_details()
        .and_then(|i| i.instance_id())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            resource
                .eks_cluster_details()
                .and_then(|e| e.name())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            resource
                .ecs_cluster_details()
                .and_then(|e| e.name().or_else(|| e.arn()))
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            resource
                .s3_bucket_details()
                .first()
                .and_then(|b| b.name())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            resource
                .lambda_details()
                .and_then(|l| l.function_name())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            resource
                .rds_db_instance_details()
                .and_then(|r| r.db_instance_identifier())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            resource
                .access_key_details()
                .and_then(|k| k.user_name())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| resource.resource_type().filter(|s| !s.trim().is_empty()))?;
    let safe = sanitize_short_identifier(raw);
    (!safe.is_empty()).then_some(safe)
}

pub(crate) fn parse_guardduty_finding(finding: &Finding) -> Result<GuardDutyFinding, CallError> {
    let id = redact_access_key_id(&named(finding.id())?);
    let (created_at, created_at_unparseable) = parse_rfc3339_field(finding.created_at());
    Ok(GuardDutyFinding {
        id,
        finding_type: non_empty_trimmed(finding.r#type()),
        title: non_empty_trimmed(finding.title()),
        severity: finding.severity(),
        archived: finding.service().and_then(|s| s.archived()),
        resource_id: finding.resource().and_then(extract_guardduty_resource_id),
        created_at,
        updated_at: parse_rfc3339_field(finding.updated_at()).0,
        created_at_unparseable,
    })
}

fn parse_guardduty_findings_output(
    output: &GetFindingsOutput,
    account_id: &str,
) -> Result<Vec<GuardDutyFinding>, CallError> {
    let mut findings = Vec::with_capacity(output.findings().len());
    for finding in output.findings() {
        if finding
            .account_id()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .is_some_and(|other| other != account_id)
        {
            continue;
        }
        findings.push(parse_guardduty_finding(finding)?);
    }
    Ok(findings)
}

/// Builds the GuardDuty `ListCoverage` filter criteria scoped to `account_id`.
fn build_guardduty_coverage_filter(account_id: &str) -> CoverageFilterCriteria {
    CoverageFilterCriteria::builder()
        .filter_criterion(
            CoverageFilterCriterion::builder()
                .criterion_key(CoverageFilterCriterionKey::AccountId)
                .filter_condition(
                    CoverageFilterCondition::builder()
                        .equals(account_id)
                        .build(),
                )
                .build(),
        )
        .build()
}

/// Builds the GuardDuty `ListFindings` criteria filtering strictly to unarchived findings
/// (`service.archived == "false"`) belonging to `account_id` (`accountId == account_id`).
fn build_guardduty_finding_criteria(account_id: &str) -> FindingCriteria {
    FindingCriteria::builder()
        .criterion(
            "service.archived",
            Condition::builder().equals("false").build(),
        )
        .criterion("accountId", Condition::builder().equals(account_id).build())
        .build()
}

/// Builds AWS Security Hub `GetFindings` filters for active, un-triaged (`WorkflowStatus == NEW`)
/// threat findings scoped to `(account_id, region)`, applying optional operator `ProductName`
/// filters (at most [`SECURITYHUB_MAX_PRODUCT_FILTERS`]) or excluding Security Hub's own CSPM
/// posture generators when no product filter is configured.
fn build_security_hub_threat_filters(
    account_id: &str,
    region: &str,
    products: &[String],
) -> Result<AwsSecurityFindingFilters, CallError> {
    let normalized_products: Vec<&str> = products
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    if normalized_products.len() > SECURITYHUB_MAX_PRODUCT_FILTERS {
        return Err(CallError::Unavailable);
    }
    let eq = |value: &str| {
        StringFilter::builder()
            .comparison(StringFilterComparison::Equals)
            .value(value)
            .build()
    };
    let not_eq = |value: &str| {
        StringFilter::builder()
            .comparison(StringFilterComparison::NotEquals)
            .value(value)
            .build()
    };
    let mut filters = AwsSecurityFindingFilters::builder()
        .aws_account_id(eq(account_id))
        .region(eq(region))
        .record_state(eq("ACTIVE"))
        .workflow_status(eq("NEW"));
    if normalized_products.is_empty() {
        filters = filters
            .product_name(not_eq(SECURITY_HUB_PRODUCT_NAME))
            .product_name(not_eq(SECURITY_HUB_CSPM_PRODUCT_NAME));
    } else {
        for product in normalized_products {
            filters = filters.product_name(eq(product));
        }
    }
    Ok(filters.build())
}

/// Extracts a safe short resource identifier from a Security Hub [`SecurityHubResource`].
/// For `AwsIamAccessKey` resources (or any resource carrying `Details.AwsIamAccessKey`),
/// `Resource.Id` is never read because it commonly embeds the IAM access key ID; instead the
/// principal or user name is extracted, falling back to `"iam-access-key"`.
fn extract_security_hub_resource_id(resource: &SecurityHubResource) -> Option<String> {
    let access_key_details = resource.details().and_then(|d| d.aws_iam_access_key());
    let is_iam_access_key = resource
        .r#type()
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("AwsIamAccessKey"))
        || access_key_details.is_some();
    if is_iam_access_key {
        let principal = access_key_details
            .and_then(|k| {
                k.principal_name()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        #[allow(deprecated)]
                        let legacy_user = k.user_name();
                        legacy_user.map(str::trim).filter(|s| !s.is_empty())
                    })
            })
            .map(sanitize_short_identifier)
            .filter(|id| !id.is_empty());
        return Some(principal.unwrap_or_else(|| "iam-access-key".to_owned()));
    }
    resource
        .id()
        .map(sanitize_short_identifier)
        .filter(|id| !id.is_empty())
}

pub(crate) fn parse_security_hub_threat_finding(
    finding: &AwsSecurityFinding,
) -> Result<SecurityHubThreatFinding, CallError> {
    let raw_id = named(finding.id())?;
    let id = sanitize_short_identifier(&raw_id);
    if id.is_empty() {
        return Err(CallError::Unavailable);
    }
    let (created_at, created_at_unparseable) = parse_rfc3339_field(finding.created_at());
    let has_compliance_control = finding.compliance().is_some_and(|c| {
        c.security_control_id()
            .is_some_and(|control_id| !control_id.trim().is_empty())
            || c.status().is_some()
            || !c.associated_standards().is_empty()
    });
    let resource_id = finding
        .resources()
        .first()
        .and_then(extract_security_hub_resource_id);
    let finding_type = finding
        .types()
        .first()
        .map(String::as_str)
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned);
    Ok(SecurityHubThreatFinding {
        id,
        product_name: non_empty_trimmed(finding.product_name()),
        title: non_empty_trimmed(finding.title()),
        finding_type,
        severity_label: finding
            .severity()
            .and_then(|s| s.label())
            .map(|l| l.as_str().to_owned()),
        record_state: finding.record_state().map(|s| s.as_str().to_owned()),
        workflow_status: finding
            .workflow()
            .and_then(|w| w.status())
            .map(|s| s.as_str().to_owned()),
        has_compliance_control,
        resource_id,
        created_at,
        updated_at: parse_rfc3339_field(finding.updated_at()).0,
        created_at_unparseable,
    })
}

fn parse_security_hub_threat_page(
    output: &SecurityHubGetFindingsOutput,
    account_id: &str,
    region: &str,
) -> Result<Page<SecurityHubThreatFinding>, CallError> {
    let mut items = Vec::with_capacity(output.findings().len());
    for finding in output.findings() {
        if finding
            .aws_account_id()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .is_some_and(|other| other != account_id)
        {
            continue;
        }
        if finding
            .region()
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .is_some_and(|other| other != region)
        {
            continue;
        }
        items.push(parse_security_hub_threat_finding(finding)?);
    }
    Ok(Page {
        items,
        next: next_page(output.next_token()),
    })
}

/// Reads GuardDuty detector status and `features[]` (`FLOW_LOGS`, `DNS_LOGS`, `RUNTIME_MONITORING`,
/// and additional configurations such as `EC2_AGENT_MANAGEMENT`).
pub(super) async fn guardduty_detector(
    config: &SdkConfig,
    detector: &str,
) -> Result<GuardDutyDetector, CallError> {
    let output = aws_sdk_guardduty::Client::new(config)
        .get_detector()
        .detector_id(detector)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    parse_guardduty_detector(detector, &output)
}

/// Reads one page of GuardDuty Runtime Monitoring server coverage (`maxResults = 50`) scoped to
/// `account_id`.
pub(super) async fn guardduty_coverage(
    config: &SdkConfig,
    account_id: &str,
    detector: &str,
    token: Option<String>,
) -> Result<Page<GuardDutyCoverageResource>, CallError> {
    let output = aws_sdk_guardduty::Client::new(config)
        .list_coverage()
        .detector_id(detector)
        .filter_criteria(build_guardduty_coverage_filter(account_id))
        .max_results(GUARDDUTY_LIST_MAX_RESULTS)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    parse_guardduty_coverage_page(&output, account_id)
}

/// Reads one page of unarchived GuardDuty finding IDs (`service.archived == "false"`,
/// `accountId == account_id`, `maxResults = 50`).
pub(super) async fn guardduty_finding_ids(
    config: &SdkConfig,
    account_id: &str,
    detector: &str,
    token: Option<String>,
) -> Result<Page<String>, CallError> {
    let output = aws_sdk_guardduty::Client::new(config)
        .list_findings()
        .detector_id(detector)
        .finding_criteria(build_guardduty_finding_criteria(account_id))
        .max_results(GUARDDUTY_LIST_MAX_RESULTS)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    Ok(parse_guardduty_finding_ids_page(&output))
}

/// Reads GuardDuty finding details for `finding_ids`, chunking defensively into batches of at
/// most [`GUARDDUTY_GET_FINDINGS_BATCH_MAX`] (50) IDs per request and skipping any cross-account
/// findings that do not match `account_id`.
pub(super) async fn guardduty_findings(
    config: &SdkConfig,
    account_id: &str,
    detector: &str,
    finding_ids: &[String],
) -> Result<Vec<GuardDutyFinding>, CallError> {
    if finding_ids.is_empty() {
        return Ok(Vec::new());
    }
    let client = aws_sdk_guardduty::Client::new(config);
    let mut findings = Vec::with_capacity(finding_ids.len());
    for chunk in finding_ids.chunks(GUARDDUTY_GET_FINDINGS_BATCH_MAX) {
        let output = client
            .get_findings()
            .detector_id(detector)
            .set_finding_ids(Some(chunk.to_vec()))
            .send()
            .await
            .map_err(|error| classify(&error))?;
        findings.extend(parse_guardduty_findings_output(&output, account_id)?);
    }
    Ok(findings)
}

/// Reads one page of active `NEW` Security Hub threat findings (`MaxResults = 100`) scoped to
/// `(account_id, region)`, disabling AWS SDK internal retries so every attempt (at most 3 total)
/// is paced through the shared `(account_id, region)` token bucket and retried on throttling,
/// 5xx/`InternalException`/`InternalServerException`, and transport errors.
pub(super) async fn security_hub_threat_findings(
    config: &SdkConfig,
    account_id: &str,
    region: &str,
    products: &[String],
    token: Option<String>,
) -> Result<Page<SecurityHubThreatFinding>, CallError> {
    let filters = build_security_hub_threat_filters(account_id, region, products)?;
    let client = aws_sdk_securityhub::Client::from_conf(security_hub_no_retry_config(config));
    let output = retry_throttled(
        || {
            let next = token.clone();
            let filters = filters.clone();
            let client = client.clone();
            async move {
                pace_security_hub_get_findings(account_id, region).await;
                client
                    .get_findings()
                    .filters(filters)
                    .max_results(SECURITYHUB_FINDINGS_PAGE)
                    .set_next_token(next)
                    .send()
                    .await
            }
        },
        is_retryable_security_hub_error,
        retry_backoff,
    )
    .await
    .map_err(|error| classify_security_hub_error(&error))?;
    parse_security_hub_threat_page(&output, account_id, region)
}

/// Probes `guardduty:ListCoverage` against a nonexistent placeholder detector ID.
pub(super) async fn probe_guardduty_coverage(config: &SdkConfig) -> Result<(), CallError> {
    aws_sdk_guardduty::Client::new(config)
        .list_coverage()
        .detector_id(GUARDDUTY_PROBE_DETECTOR_ID)
        .max_results(PROBE_PAGE)
        .send()
        .await
        .map(drop)
        .or_else(|err| granted_or_not_found(&err, GUARDDUTY_MISSING_DETECTOR))
}

/// Probes `guardduty:ListFindings` against a nonexistent placeholder detector ID.
pub(super) async fn probe_guardduty_list_findings(config: &SdkConfig) -> Result<(), CallError> {
    aws_sdk_guardduty::Client::new(config)
        .list_findings()
        .detector_id(GUARDDUTY_PROBE_DETECTOR_ID)
        .max_results(PROBE_PAGE)
        .send()
        .await
        .map(drop)
        .or_else(|err| granted_or_not_found(&err, GUARDDUTY_MISSING_DETECTOR))
}

/// Probes `guardduty:GetFindings` against nonexistent placeholder detector and finding IDs.
pub(super) async fn probe_guardduty_get_findings(config: &SdkConfig) -> Result<(), CallError> {
    aws_sdk_guardduty::Client::new(config)
        .get_findings()
        .detector_id(GUARDDUTY_PROBE_DETECTOR_ID)
        .finding_ids(GUARDDUTY_PROBE_FINDING_ID)
        .send()
        .await
        .map(drop)
        .or_else(|err| granted_or_not_found(&err, GUARDDUTY_MISSING_DETECTOR))
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        sync::{
            Arc,
            atomic::{AtomicU32, Ordering},
        },
        time::{Duration, Instant},
    };

    use aws_config::SdkConfig;
    use aws_sdk_guardduty::{
        error::ErrorMetadata,
        operation::{
            get_detector::GetDetectorOutput,
            get_findings::GetFindingsOutput,
            list_coverage::{ListCoverageError, ListCoverageOutput},
            list_findings::ListFindingsOutput,
        },
        primitives::DateTime as SmithyDateTime,
        types::{
            AccessKeyDetails, AddonDetails, AgentDetails, ContainerInstanceDetails,
            CoverageEc2InstanceDetails, CoverageEcsClusterDetails, CoverageEksClusterDetails,
            CoverageFilterCriterionKey, CoverageResource, CoverageResourceDetails, CoverageStatus,
            DetectorAdditionalConfigurationResult, DetectorFeatureConfigurationResult,
            DetectorFeatureResult, DetectorStatus, FargateDetails, FeatureAdditionalConfiguration,
            FeatureStatus, Finding, InstanceDetails, Resource, ResourceType, Service,
        },
    };
    use aws_sdk_securityhub::{
        operation::get_findings::GetFindingsOutput as SecurityHubGetFindingsOutput,
        types::{
            AssociatedStandard, AwsIamAccessKeyDetails, AwsSecurityFinding, Compliance,
            ComplianceStatus, RecordState, Resource as SecurityHubResource, ResourceDetails,
            Severity, SeverityLabel, StringFilterComparison, Workflow, WorkflowStatus,
        },
    };
    use chrono::{DateTime, TimeZone, Utc};

    use super::{
        GUARDDUTY_MISSING_DETECTOR, SECURITY_HUB_CSPM_PRODUCT_NAME, SECURITY_HUB_PRODUCT_NAME,
        TokenBucket, build_guardduty_coverage_filter, build_guardduty_finding_criteria,
        build_security_hub_threat_filters, is_retryable_error_parts, parse_guardduty_coverage_page,
        parse_guardduty_detector, parse_guardduty_finding, parse_guardduty_finding_ids_page,
        parse_guardduty_findings_output, parse_security_hub_threat_finding,
        parse_security_hub_threat_page, reserve_security_hub_token, retry_throttled,
        security_hub_no_retry_config, security_hub_threat_findings,
    };
    use crate::{
        aws_connector::{
            essential_eight_constants::{
                GUARDDUTY_GET_FINDINGS_BATCH_MAX, SECURITYHUB_GET_FINDINGS_BURST,
                SECURITYHUB_GET_FINDINGS_RATE_PER_SEC,
            },
            sdk::resources::granted_or_not_found,
            source::CallError,
        },
        test_settings::SECURITYHUB_MAX_PRODUCT_FILTERS,
    };

    #[test]
    fn parse_guardduty_detector_reads_features_and_additional_configs() {
        let output = GetDetectorOutput::builder()
            .status(DetectorStatus::from("ENABLED"))
            .features(
                DetectorFeatureConfigurationResult::builder()
                    .name(DetectorFeatureResult::from("FLOW_LOGS"))
                    .status(FeatureStatus::from("ENABLED"))
                    .build(),
            )
            .features(
                DetectorFeatureConfigurationResult::builder()
                    .name(DetectorFeatureResult::from("RUNTIME_MONITORING"))
                    .status(FeatureStatus::from("ENABLED"))
                    .additional_configuration(
                        DetectorAdditionalConfigurationResult::builder()
                            .name(FeatureAdditionalConfiguration::from("EC2_AGENT_MANAGEMENT"))
                            .status(FeatureStatus::from("ENABLED"))
                            .build(),
                    )
                    .build(),
            )
            .build();

        let parsed = parse_guardduty_detector("det-123", &output).unwrap();
        assert_eq!(parsed.id, "det-123");
        assert_eq!(parsed.status.as_deref(), Some("ENABLED"));
        assert_eq!(parsed.features.len(), 2);
        assert_eq!(parsed.features[1].name, "RUNTIME_MONITORING");
        assert_eq!(parsed.features[1].additional_configuration.len(), 1);
        assert_eq!(
            parsed.features[1].additional_configuration[0].name,
            "EC2_AGENT_MANAGEMENT"
        );
        assert_eq!(
            parsed.features[1].additional_configuration[0]
                .status
                .as_deref(),
            Some("ENABLED")
        );

        let missing_feature_name = GetDetectorOutput::builder()
            .status(DetectorStatus::from("ENABLED"))
            .features(
                DetectorFeatureConfigurationResult::builder()
                    .status(FeatureStatus::from("ENABLED"))
                    .build(),
            )
            .build();
        assert_eq!(
            parse_guardduty_detector("det-bad", &missing_feature_name),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn parse_guardduty_coverage_extracts_ec2_eks_ecs_and_strips_arns() {
        let ts = SmithyDateTime::from_secs(1_796_558_400);
        let output = ListCoverageOutput::builder()
            .resources(
                CoverageResource::builder()
                    .account_id("111122223333")
                    .resource_id("arn:aws:ec2:us-east-1:111122223333:instance/i-0abc123")
                    .coverage_status(CoverageStatus::from("HEALTHY"))
                    .updated_at(ts)
                    .resource_details(
                        CoverageResourceDetails::builder()
                            .resource_type(ResourceType::from("EC2"))
                            .ec2_instance_details(
                                CoverageEc2InstanceDetails::builder()
                                    .instance_id("i-0abc123")
                                    .agent_details(AgentDetails::builder().version("1.9.1").build())
                                    .build(),
                            )
                            .build(),
                    )
                    .build(),
            )
            .resources(
                CoverageResource::builder()
                    .account_id("111122223333")
                    .resource_id("arn:aws:eks:us-east-1:111122223333:cluster/prod-eks")
                    .coverage_status(CoverageStatus::from("UNHEALTHY"))
                    .issue("Addon version outdated")
                    .resource_details(
                        CoverageResourceDetails::builder()
                            .resource_type(ResourceType::from("EKS"))
                            .eks_cluster_details(
                                CoverageEksClusterDetails::builder()
                                    .cluster_name("prod-eks")
                                    .addon_details(
                                        AddonDetails::builder().addon_version("1.5.0").build(),
                                    )
                                    .build(),
                            )
                            .build(),
                    )
                    .build(),
            )
            .resources(
                CoverageResource::builder()
                    .account_id("111122223333")
                    .resource_id("arn:aws:ecs:us-east-1:111122223333:cluster/prod-ecs-ec2")
                    .coverage_status(CoverageStatus::from("HEALTHY"))
                    .resource_details(
                        CoverageResourceDetails::builder()
                            .resource_type(ResourceType::from("ECS"))
                            .ecs_cluster_details(
                                CoverageEcsClusterDetails::builder()
                                    .cluster_name("prod-ecs-ec2")
                                    .container_instance_details(
                                        ContainerInstanceDetails::builder()
                                            .covered_container_instances(2)
                                            .compatible_container_instances(2)
                                            .build(),
                                    )
                                    .build(),
                            )
                            .build(),
                    )
                    .build(),
            )
            .resources(
                CoverageResource::builder()
                    .account_id("111122223333")
                    .resource_id("arn:aws:ecs:us-east-1:111122223333:cluster/prod-ecs-fargate")
                    .coverage_status(CoverageStatus::from("HEALTHY"))
                    .resource_details(
                        CoverageResourceDetails::builder()
                            .resource_type(ResourceType::from("ECS"))
                            .ecs_cluster_details(
                                CoverageEcsClusterDetails::builder()
                                    .cluster_name("prod-ecs-fargate")
                                    .fargate_details(FargateDetails::builder().build())
                                    .build(),
                            )
                            .build(),
                    )
                    .build(),
            )
            .next_token("next-cov")
            .build();

        let page = parse_guardduty_coverage_page(&output, "111122223333").unwrap();
        assert_eq!(page.next.as_deref(), Some("next-cov"));
        assert_eq!(page.items.len(), 4);
        assert_eq!(page.items[0].resource_id, "i-0abc123");
        assert_eq!(page.items[0].resource_type.as_deref(), Some("EC2"));
        assert!(!page.items[0].ecs_is_fargate);
        assert_eq!(page.items[0].agent_version.as_deref(), Some("1.9.1"));
        assert_eq!(
            page.items[0].updated_at,
            DateTime::from_timestamp(1_796_558_400, 0)
        );
        assert_eq!(page.items[1].resource_id, "prod-eks");
        assert!(!page.items[1].ecs_is_fargate);
        assert_eq!(page.items[1].agent_version.as_deref(), Some("1.5.0"));
        assert_eq!(
            page.items[1].issue.as_deref(),
            Some("Addon version outdated")
        );
        assert_eq!(page.items[2].resource_id, "prod-ecs-ec2");
        assert!(!page.items[2].ecs_is_fargate);
        assert_eq!(page.items[3].resource_id, "prod-ecs-fargate");
        assert!(page.items[3].ecs_is_fargate);
        assert!(
            !page
                .items
                .iter()
                .any(|r| r.resource_id.contains("111122223333"))
        );

        let unnamed = ListCoverageOutput::builder()
            .resources(CoverageResource::builder().build())
            .build();
        assert_eq!(
            parse_guardduty_coverage_page(&unnamed, "111122223333"),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn guardduty_finding_parser_handles_timestamps_never_leaks_access_keys_and_chunks_50() {
        let criteria = build_guardduty_finding_criteria("111122223333");
        let archived_cond = criteria
            .criterion()
            .and_then(|map| map.get("service.archived"))
            .unwrap();
        assert_eq!(archived_cond.equals(), &["false".to_owned()]);
        let account_cond = criteria
            .criterion()
            .and_then(|map| map.get("accountId"))
            .unwrap();
        assert_eq!(account_cond.equals(), &["111122223333".to_owned()]);

        let ids_page = parse_guardduty_finding_ids_page(
            &ListFindingsOutput::builder()
                .finding_ids("f-1")
                .finding_ids("   ")
                .finding_ids("f-2")
                .next_token("tok-2")
                .build(),
        );
        assert_eq!(ids_page.items, vec!["f-1".to_owned(), "f-2".to_owned()]);
        assert_eq!(ids_page.next.as_deref(), Some("tok-2"));

        let many_ids: Vec<String> = (0..123).map(|i| format!("finding-{i}")).collect();
        let batch_sizes: Vec<usize> = many_ids
            .chunks(GUARDDUTY_GET_FINDINGS_BATCH_MAX)
            .map(<[String]>::len)
            .collect();
        assert_eq!(
            batch_sizes,
            vec![
                GUARDDUTY_GET_FINDINGS_BATCH_MAX,
                GUARDDUTY_GET_FINDINGS_BATCH_MAX,
                23
            ]
        );

        let finding = Finding::builder()
            .id("gd-1")
            .account_id("111122223333")
            .r#type("UnauthorizedAccess:IAMUser/MaliciousIPCaller")
            .title("Malicious IP caller")
            .severity(8.0)
            .created_at("2026-12-05T10:00:00Z")
            .updated_at("2026-12-05T11:00:00Z")
            .service(Service::builder().archived(false).build())
            .resource(
                Resource::builder()
                    .access_key_details(
                        AccessKeyDetails::builder()
                            .access_key_id("AKIAIOSFODNN7EXAMPLE")
                            .user_name("deploy-bot")
                            .build(),
                    )
                    .build(),
            )
            .build();
        let parsed = parse_guardduty_finding(&finding).unwrap();
        assert_eq!(parsed.id, "gd-1");
        assert_eq!(parsed.severity, Some(8.0));
        assert_eq!(parsed.archived, Some(false));
        assert_eq!(parsed.resource_id.as_deref(), Some("deploy-bot"));
        assert!(!parsed.created_at_unparseable);
        assert_eq!(
            parsed.created_at,
            Some(Utc.with_ymd_and_hms(2026, 12, 5, 10, 0, 0).unwrap())
        );

        let bad_ts_finding = Finding::builder()
            .id("gd-bad-ts")
            .account_id("111122223333")
            .severity(7.5)
            .created_at("not-a-timestamp")
            .resource(
                Resource::builder()
                    .instance_details(InstanceDetails::builder().instance_id("i-0999").build())
                    .build(),
            )
            .build();
        let parsed_bad = parse_guardduty_findings_output(
            &GetFindingsOutput::builder()
                .findings(bad_ts_finding)
                .build(),
            "111122223333",
        )
        .unwrap();
        assert_eq!(parsed_bad[0].created_at, None);
        assert!(parsed_bad[0].created_at_unparseable);
        assert_eq!(parsed_bad[0].resource_id.as_deref(), Some("i-0999"));
    }

    #[test]
    fn threat_and_coverage_requests_filter_by_account_id_and_region() {
        let account_id = "111122223333";
        let other_account = "999988887777";
        let region = "ap-southeast-2";
        let other_region = "us-east-1";

        let sh_filters = build_security_hub_threat_filters(account_id, region, &[]).unwrap();
        assert_eq!(sh_filters.aws_account_id().len(), 1);
        assert_eq!(
            sh_filters.aws_account_id()[0].comparison(),
            Some(&StringFilterComparison::Equals)
        );
        assert_eq!(sh_filters.aws_account_id()[0].value(), Some(account_id));
        assert_eq!(sh_filters.region().len(), 1);
        assert_eq!(
            sh_filters.region()[0].comparison(),
            Some(&StringFilterComparison::Equals)
        );
        assert_eq!(sh_filters.region()[0].value(), Some(region));

        let gd_finding_criteria = build_guardduty_finding_criteria(account_id);
        let criteria_map = gd_finding_criteria.criterion().unwrap();
        assert_eq!(
            criteria_map.get("service.archived").unwrap().equals(),
            &["false".to_owned()]
        );
        assert_eq!(
            criteria_map.get("accountId").unwrap().equals(),
            &[account_id.to_owned()]
        );

        let gd_cov_filter = build_guardduty_coverage_filter(account_id);
        assert_eq!(gd_cov_filter.filter_criterion().len(), 1);
        assert_eq!(
            gd_cov_filter.filter_criterion()[0].criterion_key(),
            Some(&CoverageFilterCriterionKey::AccountId)
        );
        assert_eq!(
            gd_cov_filter.filter_criterion()[0]
                .filter_condition()
                .unwrap()
                .equals(),
            &[account_id.to_owned()]
        );

        // Defense-in-depth: parser drops cross-account GuardDuty coverage resources.
        let cov_output = ListCoverageOutput::builder()
            .resources(
                CoverageResource::builder()
                    .account_id(account_id)
                    .resource_id("i-own")
                    .build(),
            )
            .resources(
                CoverageResource::builder()
                    .account_id(other_account)
                    .resource_id("i-member")
                    .build(),
            )
            .resources(CoverageResource::builder().resource_id("i-omitted").build())
            .build();
        let cov_page = parse_guardduty_coverage_page(&cov_output, account_id).unwrap();
        let cov_ids: Vec<&str> = cov_page
            .items
            .iter()
            .map(|r| r.resource_id.as_str())
            .collect();
        assert_eq!(cov_ids, vec!["i-own", "i-omitted"]);

        // Defense-in-depth: parser drops cross-account GuardDuty findings.
        let gd_output = GetFindingsOutput::builder()
            .findings(
                Finding::builder()
                    .id("gd-own")
                    .account_id(account_id)
                    .build(),
            )
            .findings(
                Finding::builder()
                    .id("gd-member")
                    .account_id(other_account)
                    .build(),
            )
            .findings(Finding::builder().id("gd-omitted").build())
            .build();
        let gd_findings = parse_guardduty_findings_output(&gd_output, account_id).unwrap();
        let gd_ids: Vec<&str> = gd_findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(gd_ids, vec!["gd-own", "gd-omitted"]);

        // Defense-in-depth: parser drops cross-account and cross-Region Security Hub findings.
        let sh_output = SecurityHubGetFindingsOutput::builder()
            .findings(
                AwsSecurityFinding::builder()
                    .id("sh-match")
                    .aws_account_id(account_id)
                    .region(region)
                    .build(),
            )
            .findings(
                AwsSecurityFinding::builder()
                    .id("sh-other-account")
                    .aws_account_id(other_account)
                    .region(region)
                    .build(),
            )
            .findings(
                AwsSecurityFinding::builder()
                    .id("sh-other-region")
                    .aws_account_id(account_id)
                    .region(other_region)
                    .build(),
            )
            .findings(AwsSecurityFinding::builder().id("sh-omitted").build())
            .build();
        let sh_page = parse_security_hub_threat_page(&sh_output, account_id, region).unwrap();
        let sh_ids: Vec<&str> = sh_page.items.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(sh_ids, vec!["sh-match", "sh-omitted"]);
    }

    #[test]
    fn security_hub_filters_and_parser_separate_threat_and_posture_findings() {
        let default_filters =
            build_security_hub_threat_filters("111122223333", "us-east-1", &[]).unwrap();
        assert_eq!(default_filters.record_state().len(), 1);
        assert_eq!(default_filters.record_state()[0].value(), Some("ACTIVE"));
        assert_eq!(default_filters.workflow_status().len(), 1);
        assert_eq!(default_filters.workflow_status()[0].value(), Some("NEW"));
        assert_eq!(default_filters.product_name().len(), 2);
        assert_eq!(
            default_filters.product_name()[0].comparison(),
            Some(&StringFilterComparison::NotEquals)
        );
        assert_eq!(
            default_filters.product_name()[0].value(),
            Some(SECURITY_HUB_PRODUCT_NAME)
        );
        assert_eq!(
            default_filters.product_name()[1].comparison(),
            Some(&StringFilterComparison::NotEquals)
        );
        assert_eq!(
            default_filters.product_name()[1].value(),
            Some(SECURITY_HUB_CSPM_PRODUCT_NAME)
        );

        let filtered = build_security_hub_threat_filters(
            "111122223333",
            "us-east-1",
            &["GuardDuty".to_owned(), "  Macie ".to_owned(), String::new()],
        )
        .unwrap();
        assert_eq!(filtered.product_name().len(), 2);
        assert_eq!(
            filtered.product_name()[0].comparison(),
            Some(&StringFilterComparison::Equals)
        );
        assert_eq!(filtered.product_name()[0].value(), Some("GuardDuty"));
        assert_eq!(filtered.product_name()[1].value(), Some("Macie"));

        let output = SecurityHubGetFindingsOutput::builder()
            .findings(
                AwsSecurityFinding::builder()
                    .id("sh-threat-1")
                    .aws_account_id("111122223333")
                    .region("us-east-1")
                    .product_name("GuardDuty")
                    .title("Backdoor detected")
                    .types("TTPs/Command and Control")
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
                            .id("arn:aws:ec2:us-east-1:111122223333:instance/i-0abc123")
                            .build(),
                    )
                    .created_at("2026-12-05T08:00:00Z")
                    .updated_at("2026-12-05T09:00:00Z")
                    .build(),
            )
            .findings(
                AwsSecurityFinding::builder()
                    .id("sh-cspm-control-id")
                    .aws_account_id("111122223333")
                    .region("us-east-1")
                    .product_name("Security Hub")
                    .compliance(Compliance::builder().security_control_id("S3.8").build())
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
                    .created_at("bad-date")
                    .build(),
            )
            .findings(
                AwsSecurityFinding::builder()
                    .id("sh-cspm-status-only")
                    .aws_account_id("111122223333")
                    .region("us-east-1")
                    .product_name("Security Hub CSPM")
                    .compliance(
                        Compliance::builder()
                            .status(ComplianceStatus::Failed)
                            .build(),
                    )
                    .build(),
            )
            .findings(
                AwsSecurityFinding::builder()
                    .id("sh-cspm-standards-only")
                    .aws_account_id("111122223333")
                    .region("us-east-1")
                    .product_name("Security Hub CSPM")
                    .compliance(
                        Compliance::builder()
                            .associated_standards(
                                AssociatedStandard::builder()
                                    .standards_id("standards/cis-aws-foundations-benchmark/v/1.4.0")
                                    .build(),
                            )
                            .build(),
                    )
                    .build(),
            )
            .findings(
                AwsSecurityFinding::builder()
                    .id("sh-empty-compliance")
                    .aws_account_id("111122223333")
                    .region("us-east-1")
                    .product_name("Inspector")
                    .compliance(Compliance::builder().build())
                    .build(),
            )
            .next_token("sh-next")
            .build();

        let page = parse_security_hub_threat_page(&output, "111122223333", "us-east-1").unwrap();
        assert_eq!(page.next.as_deref(), Some("sh-next"));
        assert_eq!(page.items.len(), 5);
        assert!(!page.items[0].has_compliance_control);
        assert_eq!(page.items[0].resource_id.as_deref(), Some("i-0abc123"));
        assert_eq!(page.items[0].severity_label.as_deref(), Some("HIGH"));
        assert_eq!(page.items[0].workflow_status.as_deref(), Some("NEW"));
        assert!(page.items[1].has_compliance_control);
        assert!(page.items[1].created_at_unparseable);
        assert!(page.items[2].has_compliance_control);
        assert!(page.items[3].has_compliance_control);
        assert!(!page.items[4].has_compliance_control);
    }

    #[test]
    fn security_hub_parser_redacts_iam_access_keys_and_shortens_finding_arns() {
        #[allow(deprecated)]
        let with_principal_key = AwsIamAccessKeyDetails::builder()
            .access_key_id("AKIAIOSFODNN7EXAMPLE")
            .principal_name("deploy-bot")
            .user_name("fallback-user")
            .build();
        let with_principal = AwsSecurityFinding::builder()
            .id("arn:aws:securityhub:us-east-1:111122223333:finding/threat-42")
            .resources(
                SecurityHubResource::builder()
                    .r#type("AwsIamAccessKey")
                    .id("AWS::IAM::AccessKey:AKIAIOSFODNN7EXAMPLE")
                    .details(
                        ResourceDetails::builder()
                            .aws_iam_access_key(with_principal_key)
                            .build(),
                    )
                    .build(),
            )
            .build();
        let parsed = parse_security_hub_threat_finding(&with_principal).unwrap();
        assert_eq!(parsed.id, "threat-42");
        assert_eq!(parsed.resource_id.as_deref(), Some("deploy-bot"));
        assert!(!parsed.id.contains("111122223333"));

        #[allow(deprecated)]
        let fallback_user_key = AwsIamAccessKeyDetails::builder()
            .principal_name("   ")
            .user_name("ci-runner")
            .build();
        let fallback_to_user = AwsSecurityFinding::builder()
            .id("sh-key-2")
            .resources(
                SecurityHubResource::builder()
                    .r#type("awsiamaccesskey")
                    .id("AKIAIOSFODNN7EXAMPLE")
                    .details(
                        ResourceDetails::builder()
                            .aws_iam_access_key(fallback_user_key)
                            .build(),
                    )
                    .build(),
            )
            .build();
        let parsed_user = parse_security_hub_threat_finding(&fallback_to_user).unwrap();
        assert_eq!(parsed_user.resource_id.as_deref(), Some("ci-runner"));

        let no_details = AwsSecurityFinding::builder()
            .id("sh-key-3")
            .resources(
                SecurityHubResource::builder()
                    .r#type("AwsIamAccessKey")
                    .id("ASIAIOSFODNN7EXAMPLE")
                    .build(),
            )
            .build();
        let parsed_fallback = parse_security_hub_threat_finding(&no_details).unwrap();
        assert_eq!(
            parsed_fallback.resource_id.as_deref(),
            Some("iam-access-key")
        );

        let details_without_type = AwsSecurityFinding::builder()
            .id("sh-key-4")
            .resources(
                SecurityHubResource::builder()
                    .r#type("Other")
                    .id("AKIAIOSFODNN7EXAMPLE")
                    .details(
                        ResourceDetails::builder()
                            .aws_iam_access_key(AwsIamAccessKeyDetails::builder().build())
                            .build(),
                    )
                    .build(),
            )
            .build();
        let parsed_details_only = parse_security_hub_threat_finding(&details_without_type).unwrap();
        assert_eq!(
            parsed_details_only.resource_id.as_deref(),
            Some("iam-access-key")
        );

        let embedded_keys = AwsSecurityFinding::builder()
            .id("arn:aws:securityhub:us-east-1:111122223333:finding/AKIAIOSFODNN7EXAMPLE")
            .resources(
                SecurityHubResource::builder()
                    .r#type("Other")
                    .id("ASIAIOSFODNN7EXAMPLE")
                    .build(),
            )
            .build();
        let parsed_embedded = parse_security_hub_threat_finding(&embedded_keys).unwrap();
        assert!(!parsed_embedded.id.contains("AKIA"));
        assert!(!parsed_embedded.id.contains("111122223333"));
        let res_id = parsed_embedded.resource_id.as_deref().unwrap();
        assert!(!res_id.contains("ASIA"));
        assert!(!res_id.contains("AKIA"));

        let prefix_pattern = AwsSecurityFinding::builder()
            .id("sh-key-5")
            .resources(
                SecurityHubResource::builder()
                    .r#type("Other")
                    .id("AWS::IAM::AccessKey:ASIATESTSYNTHETICKEY1")
                    .build(),
            )
            .build();
        let parsed_prefix = parse_security_hub_threat_finding(&prefix_pattern).unwrap();
        assert_eq!(parsed_prefix.resource_id.as_deref(), Some("iam-access-key"));

        // Benign lowercase names containing "asia" are preserved unchanged.
        let benign = AwsSecurityFinding::builder()
            .id("sh-benign")
            .resources(
                SecurityHubResource::builder()
                    .r#type("AwsEc2Instance")
                    .id("asia-prod-web")
                    .build(),
            )
            .build();
        let parsed_benign = parse_security_hub_threat_finding(&benign).unwrap();
        assert_eq!(parsed_benign.resource_id.as_deref(), Some("asia-prod-web"));
    }

    #[tokio::test]
    async fn security_hub_threat_findings_rejects_more_than_20_products() {
        let mut exact_20: Vec<String> = (1..=SECURITYHUB_MAX_PRODUCT_FILTERS)
            .map(|i| format!("Product-{i}"))
            .collect();
        exact_20.push("   ".to_owned());
        let ok_filters =
            build_security_hub_threat_filters("111122223333", "us-east-1", &exact_20).unwrap();
        assert_eq!(
            ok_filters.product_name().len(),
            SECURITYHUB_MAX_PRODUCT_FILTERS
        );

        let too_many: Vec<String> = (1..=SECURITYHUB_MAX_PRODUCT_FILTERS + 1)
            .map(|i| format!("Product-{i}"))
            .collect();
        assert_eq!(
            build_security_hub_threat_filters("111122223333", "us-east-1", &too_many),
            Err(CallError::Unavailable)
        );
        let dummy_config = SdkConfig::builder().build();
        assert_eq!(
            security_hub_threat_findings(
                &dummy_config,
                "111122223333",
                "us-east-1",
                &too_many,
                None,
            )
            .await,
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn token_bucket_enforces_security_hub_3_rps_6_burst() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(
            start,
            SECURITYHUB_GET_FINDINGS_RATE_PER_SEC,
            SECURITYHUB_GET_FINDINGS_BURST,
        );
        for _ in 0..SECURITYHUB_GET_FINDINGS_BURST {
            assert_eq!(bucket.reserve(start), Duration::ZERO);
        }
        let seventh = bucket.reserve(start);
        assert!(
            seventh >= Duration::from_millis(330) && seventh <= Duration::from_millis(340),
            "expected ~333ms wait after 6-call burst at 3 RPS, got {seventh:?}"
        );
        let after_one_sec = bucket.reserve(start + Duration::from_secs(1));
        assert_eq!(after_one_sec, Duration::ZERO);
    }

    #[test]
    fn security_hub_token_buckets_isolate_by_account_and_region() {
        let start = Instant::now();
        let mut buckets = BTreeMap::new();
        for _ in 0..SECURITYHUB_GET_FINDINGS_BURST {
            assert_eq!(
                reserve_security_hub_token(&mut buckets, "111122223333", "us-east-1", start),
                Duration::ZERO
            );
        }
        let throttled =
            reserve_security_hub_token(&mut buckets, "111122223333", "us-east-1", start);
        assert!(throttled >= Duration::from_millis(330));
        // A different account in the same Region has its own un-depleted bucket.
        assert_eq!(
            reserve_security_hub_token(&mut buckets, "999988887777", "us-east-1", start),
            Duration::ZERO
        );
        // The same account in a different Region also has its own un-depleted bucket.
        assert_eq!(
            reserve_security_hub_token(&mut buckets, "111122223333", "ap-southeast-2", start),
            Duration::ZERO
        );
    }

    #[tokio::test]
    async fn retry_throttled_bounds_attempts_and_does_not_retry_denied() {
        let sh_conf = security_hub_no_retry_config(&SdkConfig::builder().build());
        assert_eq!(sh_conf.retry_config().unwrap().max_attempts(), 1);

        assert!(is_retryable_error_parts(
            CallError::Throttled,
            Some("TooManyRequestsException"),
            Some(429),
            false,
        ));
        assert!(is_retryable_error_parts(
            CallError::Unavailable,
            Some("InternalException"),
            Some(500),
            false,
        ));
        assert!(is_retryable_error_parts(
            CallError::Unavailable,
            Some("InternalServerException"),
            None,
            false,
        ));
        assert!(is_retryable_error_parts(
            CallError::Unavailable,
            None,
            Some(503),
            false,
        ));
        assert!(is_retryable_error_parts(
            CallError::Unavailable,
            None,
            None,
            true,
        ));
        assert!(!is_retryable_error_parts(
            CallError::Denied,
            Some("AccessDeniedException"),
            Some(403),
            false,
        ));
        assert!(!is_retryable_error_parts(
            CallError::Unavailable,
            Some("InvalidInputException"),
            Some(400),
            false,
        ));

        let attempts = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&attempts);
        let recovered = retry_throttled(
            || {
                let n = counter.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n < 2 {
                        Err(CallError::Throttled)
                    } else {
                        Ok(42_u32)
                    }
                }
            },
            |err| *err == CallError::Throttled,
            |_| Duration::ZERO,
        )
        .await;
        assert_eq!(recovered, Ok(42));
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        let exhausted_attempts = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&exhausted_attempts);
        let exhausted: Result<(), CallError> = retry_throttled(
            || {
                counter.fetch_add(1, Ordering::SeqCst);
                async { Err(CallError::Throttled) }
            },
            |err| *err == CallError::Throttled,
            |_| Duration::ZERO,
        )
        .await;
        assert_eq!(exhausted, Err(CallError::Throttled));
        assert_eq!(exhausted_attempts.load(Ordering::SeqCst), 3);

        let denied_attempts = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&denied_attempts);
        let denied: Result<(), CallError> = retry_throttled(
            || {
                counter.fetch_add(1, Ordering::SeqCst);
                async { Err(CallError::Denied) }
            },
            |err| *err == CallError::Throttled,
            |_| Duration::ZERO,
        )
        .await;
        assert_eq!(denied, Err(CallError::Denied));
        assert_eq!(denied_attempts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn guardduty_probe_error_classification_is_strict() {
        let err =
            |code: &str| ListCoverageError::generic(ErrorMetadata::builder().code(code).build());
        assert_eq!(
            granted_or_not_found(&err("BadRequestException"), GUARDDUTY_MISSING_DETECTOR),
            Ok(())
        );
        assert_eq!(
            granted_or_not_found(&err("AccessDeniedException"), GUARDDUTY_MISSING_DETECTOR),
            Err(CallError::Denied)
        );
        assert_eq!(
            granted_or_not_found(&err("TooManyRequestsException"), GUARDDUTY_MISSING_DETECTOR),
            Err(CallError::Throttled)
        );
        // Expired credentials and unknown codes never count as granted or missing-permission.
        assert_eq!(
            granted_or_not_found(&err("ExpiredTokenException"), GUARDDUTY_MISSING_DETECTOR),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            granted_or_not_found(
                &err("InternalServerErrorException"),
                GUARDDUTY_MISSING_DETECTOR
            ),
            Err(CallError::Unavailable)
        );
        let no_code = ListCoverageError::generic(ErrorMetadata::builder().build());
        assert_eq!(
            granted_or_not_found(&no_code, GUARDDUTY_MISSING_DETECTOR),
            Err(CallError::Unavailable)
        );
    }
}
