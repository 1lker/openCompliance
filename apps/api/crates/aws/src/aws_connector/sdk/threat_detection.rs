//! Live AWS SDK reads and permission probes for Amazon GuardDuty runtime coverage
//! (`aws-guardduty-runtime-and-server-coverage`) and GuardDuty + Security Hub threat-finding
//! timely triage (`aws-security-findings-timely-triage`).
//!
//! All calls are strictly read-only. Page sizes, batch ceilings, and rate limits follow AWS's
//! published API reference bounds in [`crate::aws_connector::essential_eight_constants`].

use std::{
    collections::BTreeMap,
    future::Future,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

use aws_config::SdkConfig;
use aws_sdk_guardduty::{
    operation::{
        get_detector::GetDetectorOutput, get_findings::GetFindingsOutput,
        list_coverage::ListCoverageOutput, list_findings::ListFindingsOutput,
    },
    primitives::DateTime as SmithyDateTime,
    types::{Condition, CoverageResource, Finding, FindingCriteria, Resource},
};
use aws_sdk_securityhub::{
    operation::get_findings::GetFindingsOutput as SecurityHubGetFindingsOutput,
    types::{AwsSecurityFinding, AwsSecurityFindingFilters, StringFilter, StringFilterComparison},
};
use chrono::{DateTime, Utc};

use super::{
    classify, named, next_page,
    resources::{PROBE_PAGE, granted_or_not_found},
    sigv4::{AWS_SDK_STANDARD_MAX_ATTEMPTS, retry_backoff},
};
use crate::aws_connector::{
    essential_eight_constants::{
        GUARDDUTY_GET_FINDINGS_BATCH_MAX, GUARDDUTY_LIST_MAX_RESULTS,
        SECURITYHUB_GET_FINDINGS_BURST, SECURITYHUB_GET_FINDINGS_RATE_PER_SEC,
    },
    source::{
        CallError, GuardDutyAdditionalConfig, GuardDutyCoverageResource, GuardDutyDetector,
        GuardDutyDetectorFeature, GuardDutyFinding, Page, SecurityHubThreatFinding,
    },
};

/// Largest page size AWS Security Hub `GetFindings` documents (`MaxResults`: 1 to 100).
///
/// Source: https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_GetFindings.html
const SECURITYHUB_FINDINGS_PAGE: i32 = 100;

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

/// Default Security Hub `ProductName` excluded when the operator leaves
/// `securityhub_threat_products` unset or empty, so CSPM posture findings emitted directly by
/// Security Hub are not fetched as threat findings.
const SECURITYHUB_CSPM_PRODUCT_NAME: &str = "Security Hub";

/// Per-Region token bucket enforcing AWS Security Hub `GetFindings` documented steady-state
/// rate limit (`3` req/s) and burst limit (`6` req/s).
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

fn security_hub_buckets() -> &'static Mutex<BTreeMap<String, TokenBucket>> {
    static BUCKETS: OnceLock<Mutex<BTreeMap<String, TokenBucket>>> = OnceLock::new();
    BUCKETS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

async fn pace_security_hub_get_findings(region: &str) {
    let wait = {
        let now = Instant::now();
        let mut map = security_hub_buckets()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let bucket = map.entry(region.to_owned()).or_insert_with(|| {
            TokenBucket::new(
                now,
                SECURITYHUB_GET_FINDINGS_RATE_PER_SEC,
                SECURITYHUB_GET_FINDINGS_BURST,
            )
        });
        bucket.reserve(now)
    };
    if !wait.is_zero() {
        tokio::time::sleep(wait).await;
    }
}

/// Executes an async read operation with bounded retries on [`CallError::Throttled`] (HTTP 429
/// / `TooManyRequestsException` / `ThrottlingException`), stopping after
/// [`AWS_SDK_STANDARD_MAX_ATTEMPTS`] attempts with AWS's documented exponential backoff.
async fn retry_throttled<T, F, Fut>(
    mut call: F,
    mut delay_fn: impl FnMut(u32) -> Duration,
) -> Result<T, CallError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, CallError>>,
{
    let max_attempts = AWS_SDK_STANDARD_MAX_ATTEMPTS.max(1);
    for attempt in 0..max_attempts {
        match call().await {
            Ok(value) => return Ok(value),
            Err(CallError::Throttled) if attempt + 1 < max_attempts => {
                let wait = delay_fn(attempt);
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
            }
            Err(error) => return Err(error),
        }
    }
    Err(CallError::Throttled)
}

fn smithy_datetime(dt: &SmithyDateTime) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(dt.secs(), dt.subsec_nanos())
}

/// Strips the account-bearing prefix from an AWS ARN so observations record only the short
/// resource identifier. Non-ARN identifiers are returned trimmed as-is.
fn short_arn_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("arn:") {
        trimmed
            .rsplit(['/', ':'])
            .next()
            .unwrap_or(trimmed)
            .to_owned()
    } else {
        trimmed.to_owned()
    }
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

fn parse_optional_rfc3339(raw: Option<&str>) -> Option<DateTime<Utc>> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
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
    let resource_id = raw_id.map(short_arn_id).ok_or(CallError::Unavailable)?;
    if resource_id.is_empty() {
        return Err(CallError::Unavailable);
    }
    let resource_type = details
        .and_then(|d| d.resource_type())
        .map(|t| t.as_str().to_owned());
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
        coverage_status: res.coverage_status().map(|s| s.as_str().to_owned()),
        agent_version,
        issue: non_empty_trimmed(res.issue()),
        updated_at: res.updated_at().and_then(smithy_datetime),
    })
}

fn parse_guardduty_coverage_page(
    output: &ListCoverageOutput,
) -> Result<Page<GuardDutyCoverageResource>, CallError> {
    let items = output
        .resources()
        .iter()
        .map(parse_guardduty_coverage_resource)
        .collect::<Result<Vec<_>, _>>()?;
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
    let safe = short_arn_id(raw);
    (!safe.is_empty()).then_some(safe)
}

fn parse_guardduty_finding(finding: &Finding) -> Result<GuardDutyFinding, CallError> {
    let id = named(finding.id())?;
    let (created_at, created_at_unparseable) = parse_rfc3339_field(finding.created_at());
    Ok(GuardDutyFinding {
        id,
        finding_type: non_empty_trimmed(finding.r#type()),
        title: non_empty_trimmed(finding.title()),
        severity: finding.severity(),
        archived: finding.service().and_then(|s| s.archived()),
        resource_id: finding.resource().and_then(extract_guardduty_resource_id),
        created_at,
        updated_at: parse_optional_rfc3339(finding.updated_at()),
        created_at_unparseable,
    })
}

fn parse_guardduty_findings_output(
    output: &GetFindingsOutput,
) -> Result<Vec<GuardDutyFinding>, CallError> {
    output
        .findings()
        .iter()
        .map(parse_guardduty_finding)
        .collect()
}

/// Splits `finding_ids` into GuardDuty `GetFindings` request batches respecting AWS's documented
/// maximum of 50 `findingIds` per call.
fn chunk_finding_ids(finding_ids: &[String]) -> impl Iterator<Item = &[String]> {
    finding_ids.chunks(GUARDDUTY_GET_FINDINGS_BATCH_MAX)
}

/// Builds the GuardDuty `ListFindings` criteria filtering strictly to unarchived findings
/// (`service.archived == "false"`).
fn unarchived_finding_criteria() -> FindingCriteria {
    FindingCriteria::builder()
        .criterion(
            "service.archived",
            Condition::builder().equals("false").build(),
        )
        .build()
}

/// Builds AWS Security Hub `GetFindings` filters for active, un-triaged (`WorkflowStatus == NEW`)
/// threat findings, applying optional operator `ProductName` filters or excluding Security Hub's
/// own CSPM posture generator when no product filter is configured.
fn build_security_hub_threat_filters(products: &[String]) -> AwsSecurityFindingFilters {
    let eq = |value: &str| {
        StringFilter::builder()
            .comparison(StringFilterComparison::Equals)
            .value(value)
            .build()
    };
    let mut filters = AwsSecurityFindingFilters::builder()
        .record_state(eq("ACTIVE"))
        .workflow_status(eq("NEW"));
    let normalized_products: Vec<&str> = products
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    if normalized_products.is_empty() {
        filters = filters.product_name(
            StringFilter::builder()
                .comparison(StringFilterComparison::NotEquals)
                .value(SECURITYHUB_CSPM_PRODUCT_NAME)
                .build(),
        );
    } else {
        for product in normalized_products {
            filters = filters.product_name(eq(product));
        }
    }
    filters.build()
}

fn parse_security_hub_threat_finding(
    finding: &AwsSecurityFinding,
) -> Result<SecurityHubThreatFinding, CallError> {
    let id = named(finding.id())?;
    let (created_at, created_at_unparseable) = parse_rfc3339_field(finding.created_at());
    let has_compliance_control = finding
        .compliance()
        .and_then(|c| c.security_control_id())
        .is_some_and(|control_id| !control_id.trim().is_empty());
    let resource_id = finding
        .resources()
        .first()
        .and_then(|r| r.id())
        .filter(|id| !id.trim().is_empty())
        .map(short_arn_id)
        .filter(|id| !id.is_empty());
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
        updated_at: parse_optional_rfc3339(finding.updated_at()),
        created_at_unparseable,
    })
}

fn parse_security_hub_threat_page(
    output: &SecurityHubGetFindingsOutput,
) -> Result<Page<SecurityHubThreatFinding>, CallError> {
    let items = output
        .findings()
        .iter()
        .map(parse_security_hub_threat_finding)
        .collect::<Result<Vec<_>, _>>()?;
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
    let client = aws_sdk_guardduty::Client::new(config);
    let output = retry_throttled(
        || {
            let client = client.clone();
            async move {
                client
                    .get_detector()
                    .detector_id(detector)
                    .send()
                    .await
                    .map_err(|error| classify(&error))
            }
        },
        retry_backoff,
    )
    .await?;
    parse_guardduty_detector(detector, &output)
}

/// Reads one page of GuardDuty Runtime Monitoring server coverage (`maxResults = 50`).
pub(super) async fn guardduty_coverage(
    config: &SdkConfig,
    detector: &str,
    token: Option<String>,
) -> Result<Page<GuardDutyCoverageResource>, CallError> {
    let client = aws_sdk_guardduty::Client::new(config);
    let output = retry_throttled(
        || {
            let next = token.clone();
            let client = client.clone();
            async move {
                client
                    .list_coverage()
                    .detector_id(detector)
                    .max_results(GUARDDUTY_LIST_MAX_RESULTS)
                    .set_next_token(next)
                    .send()
                    .await
                    .map_err(|error| classify(&error))
            }
        },
        retry_backoff,
    )
    .await?;
    parse_guardduty_coverage_page(&output)
}

/// Reads one page of unarchived GuardDuty finding IDs (`service.archived == "false"`,
/// `maxResults = 50`).
pub(super) async fn guardduty_finding_ids(
    config: &SdkConfig,
    detector: &str,
    token: Option<String>,
) -> Result<Page<String>, CallError> {
    let client = aws_sdk_guardduty::Client::new(config);
    let criteria = unarchived_finding_criteria();
    let output = retry_throttled(
        || {
            let next = token.clone();
            let criteria = criteria.clone();
            let client = client.clone();
            async move {
                client
                    .list_findings()
                    .detector_id(detector)
                    .finding_criteria(criteria)
                    .max_results(GUARDDUTY_LIST_MAX_RESULTS)
                    .set_next_token(next)
                    .send()
                    .await
                    .map_err(|error| classify(&error))
            }
        },
        retry_backoff,
    )
    .await?;
    Ok(parse_guardduty_finding_ids_page(&output))
}

/// Reads GuardDuty finding details for `finding_ids`, chunking defensively into batches of at
/// most [`GUARDDUTY_GET_FINDINGS_BATCH_MAX`] (50) IDs per request.
pub(super) async fn guardduty_findings(
    config: &SdkConfig,
    detector: &str,
    finding_ids: &[String],
) -> Result<Vec<GuardDutyFinding>, CallError> {
    if finding_ids.is_empty() {
        return Ok(Vec::new());
    }
    let client = aws_sdk_guardduty::Client::new(config);
    let mut findings = Vec::with_capacity(finding_ids.len());
    for chunk in chunk_finding_ids(finding_ids) {
        let output = retry_throttled(
            || {
                let ids = chunk.to_vec();
                let client = client.clone();
                async move {
                    client
                        .get_findings()
                        .detector_id(detector)
                        .set_finding_ids(Some(ids))
                        .send()
                        .await
                        .map_err(|error| classify(&error))
                }
            },
            retry_backoff,
        )
        .await?;
        findings.extend(parse_guardduty_findings_output(&output)?);
    }
    Ok(findings)
}

/// Reads one page of active `NEW` Security Hub threat findings (`MaxResults = 100`), paced to
/// AWS's documented 3 req/s steady-state / 6 req/s burst limits and retrying HTTP 429 throttling
/// with bounded exponential backoff.
pub(super) async fn security_hub_threat_findings(
    config: &SdkConfig,
    products: &[String],
    token: Option<String>,
) -> Result<Page<SecurityHubThreatFinding>, CallError> {
    let client = aws_sdk_securityhub::Client::new(config);
    let region = config
        .region()
        .map(|r| r.as_ref().to_owned())
        .unwrap_or_default();
    let filters = build_security_hub_threat_filters(products);
    let output = retry_throttled(
        || {
            let next = token.clone();
            let filters = filters.clone();
            let client = client.clone();
            let region = region.clone();
            async move {
                pace_security_hub_get_findings(&region).await;
                client
                    .get_findings()
                    .filters(filters)
                    .max_results(SECURITYHUB_FINDINGS_PAGE)
                    .set_next_token(next)
                    .send()
                    .await
                    .map_err(|error| classify(&error))
            }
        },
        retry_backoff,
    )
    .await?;
    parse_security_hub_threat_page(&output)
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
        sync::{
            Arc,
            atomic::{AtomicU32, Ordering},
        },
        time::{Duration, Instant},
    };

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
            AccessKeyDetails, AddonDetails, AgentDetails, CoverageEc2InstanceDetails,
            CoverageEcsClusterDetails, CoverageEksClusterDetails, CoverageResource,
            CoverageResourceDetails, CoverageStatus, DetectorAdditionalConfigurationResult,
            DetectorFeatureConfigurationResult, DetectorFeatureResult, DetectorStatus,
            FeatureAdditionalConfiguration, FeatureStatus, Finding, InstanceDetails, Resource,
            ResourceType, Service,
        },
    };
    use aws_sdk_securityhub::{
        operation::get_findings::GetFindingsOutput as SecurityHubGetFindingsOutput,
        types::{
            AwsSecurityFinding, Compliance, RecordState, Resource as SecurityHubResource, Severity,
            SeverityLabel, StringFilterComparison, Workflow, WorkflowStatus,
        },
    };
    use chrono::{DateTime, TimeZone, Utc};

    use super::{
        GUARDDUTY_MISSING_DETECTOR, SECURITYHUB_CSPM_PRODUCT_NAME, TokenBucket,
        build_security_hub_threat_filters, chunk_finding_ids, parse_guardduty_coverage_page,
        parse_guardduty_detector, parse_guardduty_finding, parse_guardduty_finding_ids_page,
        parse_guardduty_findings_output, parse_security_hub_threat_page, retry_throttled,
        unarchived_finding_criteria,
    };
    use crate::aws_connector::{
        essential_eight_constants::{
            GUARDDUTY_GET_FINDINGS_BATCH_MAX, SECURITYHUB_GET_FINDINGS_BURST,
            SECURITYHUB_GET_FINDINGS_RATE_PER_SEC,
        },
        sdk::resources::granted_or_not_found,
        source::CallError,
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
                    .resource_id("arn:aws:ecs:us-east-1:111122223333:cluster/prod-ecs")
                    .coverage_status(CoverageStatus::from("HEALTHY"))
                    .resource_details(
                        CoverageResourceDetails::builder()
                            .resource_type(ResourceType::from("ECS"))
                            .ecs_cluster_details(
                                CoverageEcsClusterDetails::builder()
                                    .cluster_name("prod-ecs")
                                    .build(),
                            )
                            .build(),
                    )
                    .build(),
            )
            .next_token("next-cov")
            .build();

        let page = parse_guardduty_coverage_page(&output).unwrap();
        assert_eq!(page.next.as_deref(), Some("next-cov"));
        assert_eq!(page.items.len(), 3);
        assert_eq!(page.items[0].resource_id, "i-0abc123");
        assert_eq!(page.items[0].resource_type.as_deref(), Some("EC2"));
        assert_eq!(page.items[0].agent_version.as_deref(), Some("1.9.1"));
        assert_eq!(
            page.items[0].updated_at,
            DateTime::from_timestamp(1_796_558_400, 0)
        );
        assert_eq!(page.items[1].resource_id, "prod-eks");
        assert_eq!(page.items[1].agent_version.as_deref(), Some("1.5.0"));
        assert_eq!(
            page.items[1].issue.as_deref(),
            Some("Addon version outdated")
        );
        assert_eq!(page.items[2].resource_id, "prod-ecs");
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
            parse_guardduty_coverage_page(&unnamed),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn guardduty_finding_parser_handles_timestamps_never_leaks_access_keys_and_chunks_50() {
        let criteria = unarchived_finding_criteria();
        let archived_cond = criteria
            .criterion()
            .and_then(|map| map.get("service.archived"))
            .unwrap();
        assert_eq!(archived_cond.equals(), &["false".to_owned()]);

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
        let batch_sizes: Vec<usize> = chunk_finding_ids(&many_ids).map(|b| b.len()).collect();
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
        )
        .unwrap();
        assert_eq!(parsed_bad[0].created_at, None);
        assert!(parsed_bad[0].created_at_unparseable);
        assert_eq!(parsed_bad[0].resource_id.as_deref(), Some("i-0999"));
    }

    #[test]
    fn security_hub_filters_and_parser_separate_threat_and_posture_findings() {
        let default_filters = build_security_hub_threat_filters(&[]);
        assert_eq!(default_filters.record_state().len(), 1);
        assert_eq!(default_filters.record_state()[0].value(), Some("ACTIVE"));
        assert_eq!(default_filters.workflow_status().len(), 1);
        assert_eq!(default_filters.workflow_status()[0].value(), Some("NEW"));
        assert_eq!(default_filters.product_name().len(), 1);
        assert_eq!(
            default_filters.product_name()[0].comparison(),
            Some(&StringFilterComparison::NotEquals)
        );
        assert_eq!(
            default_filters.product_name()[0].value(),
            Some(SECURITYHUB_CSPM_PRODUCT_NAME)
        );

        let filtered = build_security_hub_threat_filters(&[
            "GuardDuty".to_owned(),
            "  Macie ".to_owned(),
            String::new(),
        ]);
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
                    .id("sh-cspm-1")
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
            .next_token("sh-next")
            .build();

        let page = parse_security_hub_threat_page(&output).unwrap();
        assert_eq!(page.next.as_deref(), Some("sh-next"));
        assert_eq!(page.items.len(), 2);
        assert!(!page.items[0].has_compliance_control);
        assert_eq!(page.items[0].resource_id.as_deref(), Some("i-0abc123"));
        assert_eq!(page.items[0].severity_label.as_deref(), Some("HIGH"));
        assert_eq!(page.items[0].workflow_status.as_deref(), Some("NEW"));
        assert!(page.items[1].has_compliance_control);
        assert!(page.items[1].created_at_unparseable);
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

    #[tokio::test]
    async fn retry_throttled_bounds_attempts_and_does_not_retry_denied() {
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
