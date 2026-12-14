//! Focused AWS Signature Version 4 (SigV4) HTTPS client for read-only AWS APIs whose
//! dedicated `aws-sdk-*` crates are not in the locked workspace dependency set
//! (Amazon Inspector v2, Amazon CloudWatch Logs, and Amazon S3 bucket Object Lock).
//!
//! Signs every request with the assumed-role credentials of the active [`Session`], enforces
//! the connectors' per-request timeout with redirects disabled, and classifies AWS error
//! codes strictly: expired credentials never read as a missing permission, and unknown error
//! codes never grant a permission.

use std::{future::Future, time::Duration};

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use open_compliance_core::canonical_json::sha256_hex;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use sha2::Sha256;
use url::Url;

use super::{DENIED, Session, xml};
use crate::{
    aws_connector::{
        REPORT_BACKOFF_BASE, REPORT_BACKOFF_MAX,
        source::{CallError, Page, S3Bucket, S3ObjectLock},
    },
    oidc_provider::REQUEST_TIMEOUT,
};

/// AWS SDK standard retry mode maximum attempts (1 initial + 2 retries).
/// Source: https://docs.aws.amazon.com/sdkref/latest/guide/feature-retry-behavior.html
pub(super) const AWS_SDK_STANDARD_MAX_ATTEMPTS: u32 = 3;

/// AWS SDK documented exponential backoff with full jitter:
/// `random(0, 1) * min(20s, 1s * 2^retry)`.
/// Source: https://docs.aws.amazon.com/sdkref/latest/guide/feature-retry-behavior.html
pub(super) fn retry_backoff(retry: u32) -> Duration {
    let ceiling = REPORT_BACKOFF_BASE
        .checked_mul(2_u32.saturating_pow(retry))
        .map_or(REPORT_BACKOFF_MAX, |delay| delay.min(REPORT_BACKOFF_MAX));
    let fraction = getrandom::u32().map_or(1.0, |value| f64::from(value) / f64::from(u32::MAX));
    ceiling.mul_f64(fraction)
}

pub(super) fn is_valid_s3_bucket_name(bucket: &str) -> bool {
    let bytes = bucket.as_bytes();
    (3..=63).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && !bucket.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'.')
}

type HmacSha256 = Hmac<Sha256>;

/// Credential/session expiry or signing failures: these are never missing IAM permissions.
const EXPIRED_OR_SIGNING: &[&str] = &[
    "ExpiredToken",
    "ExpiredTokenException",
    "RequestExpired",
    "SignatureDoesNotMatch",
    "IncompleteSignature",
    "InvalidSignatureException",
];

/// Throttling error codes returned by Inspector2, CloudWatch Logs, S3, and shared AWS gateways.
const HTTP_THROTTLED: &[&str] = &[
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
    "RequestLimitExceeded",
    "SlowDown",
    "LimitExceededException",
    "ServiceUnavailable",
];

/// Credentials material taken from the active AWS [`Session`] for signing one request.
#[derive(Clone)]
pub(super) struct SigningCredentials {
    pub(super) access_key_id: String,
    pub(super) secret_access_key: String,
    pub(super) session_token: Option<String>,
}

/// An error answer from an AWS HTTPS endpoint, keeping the extracted service error code so
/// callers can recognize documented not-found / not-configured responses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AwsHttpError {
    pub(super) status: u16,
    pub(super) code: Option<String>,
}

impl AwsHttpError {
    pub(super) fn classify(&self) -> CallError {
        classify_http_error(self.status, self.code.as_deref())
    }
}

/// Detailed failure from one signed AWS HTTPS request, keeping the service error message (for
/// probes whose AWS contract distinguishes not-found inside `ValidationException`) and whether the
/// transport failed with an authoritative DNS host-not-found signal (`EAI_NONAME` / `EAI_NODATA`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AwsRequestError {
    pub(super) http: AwsHttpError,
    pub(super) message: Option<String>,
    pub(super) dns_not_found: bool,
}

impl AwsRequestError {
    pub(super) fn transport(dns_not_found: bool) -> Self {
        Self {
            http: AwsHttpError {
                status: 0,
                code: None,
            },
            message: None,
            dns_not_found,
        }
    }

    pub(super) fn classify(&self) -> CallError {
        self.http.classify()
    }

    pub(super) fn is_retryable(&self) -> bool {
        !self.dns_not_found && is_retryable_http_error(&self.http)
    }
}

/// Returns true iff an error message from the OS resolver indicates an authoritative DNS
/// host-not-found (`EAI_NONAME` / `EAI_NODATA` / `WSAHOST_NOT_FOUND`), excluding transient DNS
/// resolver failures (`EAI_AGAIN`), timeouts, TLS errors, and TCP connection errors.
pub(super) fn is_dns_not_found_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("temporary failure") || lower.contains("try again") {
        return false;
    }
    lower.contains("name or service not known")
        || lower.contains("nodename nor servname provided")
        || lower.contains("no address associated with hostname")
        || lower.contains("no such host is known")
        || lower.contains("nxdomain")
}

/// Returns true iff `err` is an authoritative DNS host-not-found connection error.
pub(super) fn is_dns_host_not_found(err: &reqwest::Error) -> bool {
    if !err.is_connect() || err.is_timeout() {
        return false;
    }
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(source) = current {
        if is_dns_not_found_message(&source.to_string()) {
            return true;
        }
        current = source.source();
    }
    false
}

/// Builds the shared HTTP client with the connectors' per-request timeout and no redirects.
pub(super) fn http_client() -> Result<reqwest::Client, CallError> {
    reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| CallError::Unavailable)
}

/// DNS suffix for an AWS Region, matching AWS's partition conventions.
pub(super) fn dns_suffix(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "amazonaws.com.cn"
    } else if region.starts_with("us-iso-") {
        "c2s.ic.gov"
    } else if region.starts_with("us-isob-") {
        "sc2s.sgov.gov"
    } else if region.starts_with("eu-isoe-") {
        "cloud.adc-e.uk"
    } else if region.starts_with("us-isof-") {
        "csp.hci.ic.gov"
    } else if region.starts_with("eusc-") {
        "amazonaws.eu"
    } else {
        "amazonaws.com"
    }
}

/// Validates an AWS Region identifier before interpolating it into a regional endpoint hostname.
pub(super) fn is_valid_aws_region(region: &str) -> bool {
    let bytes = region.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_lowercase()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && region.contains('-')
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Builds the regional CloudWatch Logs HTTPS endpoint URL (`https://logs.<region>.<suffix>/`).
pub(super) fn logs_url(region: &str) -> Result<Url, CallError> {
    if !is_valid_aws_region(region) {
        return Err(CallError::Unavailable);
    }
    Url::parse(&format!("https://logs.{region}.{}/", dns_suffix(region)))
        .map_err(|_| CallError::Unavailable)
}

/// Builds the HTTPS URL for an S3 bucket subresource (`object-lock`, `versioning`,
/// `publicAccessBlock`, `policyStatus`, or `policy`), using virtual-hosted style when the bucket
/// name contains no dots and path style otherwise so TLS certificate hostname validation succeeds.
///
/// Source: https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html
pub(super) fn s3_subresource_url(
    bucket: &str,
    region: &str,
    subresource: &str,
) -> Result<Url, CallError> {
    if !is_valid_aws_region(region) || !is_valid_s3_bucket_name(bucket) {
        return Err(CallError::Unavailable);
    }
    let suffix = dns_suffix(region);
    if !bucket.contains('.') {
        Url::parse(&format!(
            "https://{bucket}.s3.{region}.{suffix}/?{subresource}"
        ))
        .map_err(|_| CallError::Unavailable)
    } else {
        let mut url = Url::parse(&format!("https://s3.{region}.{suffix}/"))
            .map_err(|_| CallError::Unavailable)?;
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|()| CallError::Unavailable)?;
            segments.push(bucket);
        }
        url.set_query(Some(subresource));
        Ok(url)
    }
}

/// Strips the account-bearing prefix from an AWS ARN so observations record only the short
/// resource identifier. Non-ARN identifiers are returned trimmed as-is.
pub(super) fn short_arn_id(raw: &str) -> String {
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

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// AWS SigV4 URI encoding: unreserved characters stay literal; `/` stays literal when
/// `encode_slash` is false; every other byte becomes uppercase `%XX`.
pub(super) fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let keep = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && byte == b'/');
        if keep {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[usize::from(byte >> 4)] as char);
            out.push(HEX[usize::from(byte & 0x0f)] as char);
        }
    }
    out
}

fn canonical_uri_path(path: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    if path.is_empty() {
        return "/".to_owned();
    }
    let mut out = String::with_capacity(path.len());
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let hi = (bytes[i + 1] as char).to_ascii_uppercase();
            let lo = (bytes[i + 2] as char).to_ascii_uppercase();
            out.push('%');
            out.push(hi);
            out.push(lo);
            i += 3;
        } else {
            let byte = bytes[i];
            let keep =
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/');
            if keep {
                out.push(byte as char);
            } else {
                out.push('%');
                out.push(HEX[usize::from(byte >> 4)] as char);
                out.push(HEX[usize::from(byte & 0x0f)] as char);
            }
            i += 1;
        }
    }
    out
}

fn canonical_uri(url: &Url) -> String {
    canonical_uri_path(url.path())
}

fn canonical_query(url: &Url) -> String {
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (aws_uri_encode(&k, true), aws_uri_encode(&v, true)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Target endpoint and signing metadata for one AWS JSON `POST` request.
#[derive(Clone, Copy)]
pub(super) struct JsonPost<'a> {
    pub(super) url: &'a Url,
    pub(super) region: &'a str,
    pub(super) service: &'a str,
    pub(super) content_type: &'a str,
    pub(super) amz_target: Option<&'a str>,
}

/// Target endpoint and signing metadata for one AWS JSON 1.1 or REST-JSON request (`GET` or
/// `POST`, with optional JSON body, `Content-Type`, and `X-Amz-Target`).
#[derive(Clone)]
pub(super) struct JsonRequest<'a> {
    pub(super) method: reqwest::Method,
    pub(super) url: &'a Url,
    pub(super) region: &'a str,
    pub(super) service: &'a str,
    pub(super) content_type: Option<&'a str>,
    pub(super) amz_target: Option<&'a str>,
}

/// Request inputs signed by [`sign_headers`].
#[derive(Clone, Copy)]
pub(super) struct SignInput<'a> {
    pub(super) method: &'a str,
    pub(super) url: &'a Url,
    pub(super) region: &'a str,
    pub(super) service: &'a str,
    pub(super) body: &'a [u8],
    pub(super) extra_headers: &'a [(&'a str, &'a str)],
}

#[cfg(test)]
pub(super) fn test_signing_time() -> DateTime<Utc> {
    use chrono::TimeZone;
    Utc.with_ymd_and_hms(2026, 12, 11, 12, 0, 0).unwrap()
}

/// Computes the AWS SigV4 signing headers (`x-amz-date`, `x-amz-content-sha256`, optional
/// `x-amz-security-token`, and `authorization`) for one HTTPS request.
pub(super) fn sign_headers(
    input: &SignInput<'_>,
    creds: &SigningCredentials,
    now: DateTime<Utc>,
) -> Result<HeaderMap, CallError> {
    let SignInput {
        method,
        url,
        region,
        service,
        body,
        extra_headers,
    } = *input;
    let host = match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_owned(),
        (None, _) => return Err(CallError::Unavailable),
    };
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(body);

    let mut canonical: Vec<(String, String)> = vec![
        ("host".to_owned(), host),
        ("x-amz-content-sha256".to_owned(), payload_hash.clone()),
        ("x-amz-date".to_owned(), amz_date.clone()),
    ];
    if let Some(token) = &creds.session_token {
        canonical.push(("x-amz-security-token".to_owned(), token.trim().to_owned()));
    }
    for (name, value) in extra_headers {
        canonical.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    canonical.sort_by(|a, b| a.0.cmp(&b.0));

    let canonical_headers: String = canonical
        .iter()
        .map(|(k, v)| format!("{k}:{v}\n"))
        .collect();
    let signed_headers = canonical
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");

    let canonical_request = format!(
        "{method}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        canonical_uri(url),
        canonical_query(url),
    );
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes()),
    );

    let k_date = hmac_sha256(
        format!("AWS4{}", creds.secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-amz-date"),
        HeaderValue::from_str(&amz_date).map_err(|_| CallError::Unavailable)?,
    );
    headers.insert(
        HeaderName::from_static("x-amz-content-sha256"),
        HeaderValue::from_str(&payload_hash).map_err(|_| CallError::Unavailable)?,
    );
    if let Some(token) = &creds.session_token {
        headers.insert(
            HeaderName::from_static("x-amz-security-token"),
            HeaderValue::from_str(token.trim()).map_err(|_| CallError::Unavailable)?,
        );
    }
    headers.insert(
        reqwest::header::AUTHORIZATION,
        HeaderValue::from_str(&authorization).map_err(|_| CallError::Unavailable)?,
    );
    for (name, value) in extra_headers {
        let header_name =
            HeaderName::from_bytes(name.trim().as_bytes()).map_err(|_| CallError::Unavailable)?;
        let header_value =
            HeaderValue::from_str(value.trim()).map_err(|_| CallError::Unavailable)?;
        headers.insert(header_name, header_value);
    }
    Ok(headers)
}

/// Normalizes an AWS error code token by stripping protocol namespace prefixes (`foo#Code`)
/// and HTTP header suffixes (`Code:http://...`).
fn clean_error_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let without_suffix = trimmed.split(':').next().unwrap_or(trimmed);
    let without_ns = without_suffix
        .rsplit('#')
        .next()
        .unwrap_or(without_suffix)
        .trim();
    (!without_ns.is_empty()).then(|| without_ns.to_owned())
}

/// Extracts an AWS error code from HTTP response headers (`x-amzn-errortype`), JSON body
/// (`__type`, `code`, `Code`), or S3 XML body (`<Code>...</Code>`).
pub(super) fn extract_error_code(headers: &HeaderMap, body: &str) -> Option<String> {
    if let Some(code) = headers
        .get("x-amzn-errortype")
        .and_then(|value| value.to_str().ok())
        .and_then(clean_error_code)
    {
        return Some(code);
    }
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(body) {
        for key in ["__type", "code", "Code", "errorCode"] {
            if let Some(code) = json
                .get(key)
                .and_then(|v| v.as_str())
                .and_then(clean_error_code)
            {
                return Some(code);
            }
        }
    }
    xml::first_text(body, "Code")
        .ok()
        .flatten()
        .and_then(|code| clean_error_code(&code))
}

/// Extracts a human-readable AWS error message from a JSON (`message` / `Message` / `errorMessage`)
/// or XML (`<Message>`) error body.
pub(super) fn extract_error_message(body: &str) -> Option<String> {
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(body) {
        for key in ["message", "Message", "errorMessage"] {
            if let Some(msg) = json
                .get(key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(msg.to_owned());
            }
        }
    }
    xml::first_text(body, "Message").ok().flatten()
}

/// Classifies an AWS HTTP error strictly:
/// - Expired credentials / signing errors -> `CallError::Unavailable` (never `Denied`).
/// - Documented IAM/access denials -> `CallError::Denied`.
/// - Rate-limit codes or HTTP 429 -> `CallError::Throttled`.
/// - Everything else (unknown code, missing code, 5xx) -> `CallError::Unavailable`.
pub(super) fn classify_http_error(status: u16, code: Option<&str>) -> CallError {
    if let Some(code) = code {
        if EXPIRED_OR_SIGNING.contains(&code) {
            return CallError::Unavailable;
        }
        if DENIED.contains(&code) {
            return CallError::Denied;
        }
        if HTTP_THROTTLED.contains(&code) {
            return CallError::Throttled;
        }
    }
    if status == 429 {
        CallError::Throttled
    } else {
        CallError::Unavailable
    }
}

/// Maps a SigV4 HTTP error for a permission probe: returns `Ok(())` only when AWS reports one of
/// the documented `not_found` error codes (and the error is not a credential/signing failure or
/// access denial), otherwise returns `Err(err.classify())`.
pub(super) fn http_granted_or_not_found(
    err: &AwsHttpError,
    not_found: &[&str],
) -> Result<(), CallError> {
    match err.classify() {
        CallError::Unavailable
            if err
                .code
                .as_deref()
                .is_some_and(|code| not_found.contains(&code)) =>
        {
            Ok(())
        }
        other => Err(other),
    }
}

/// Returns true iff an HTTP error from AWS is retryable under AWS SDK standard retry mode:
/// throttling (429 / throttling error codes), 5xx server errors, `InternalServerException`, or
/// transient transport errors (`status == 0 && code.is_none()`).
/// Never retries IAM denials, expired credentials, or non-throttling 4xx client errors.
pub(super) fn is_retryable_http_error(error: &AwsHttpError) -> bool {
    error.classify() == CallError::Throttled
        || error.status >= 500
        || error.code.as_deref() == Some("InternalServerException")
        || (error.status == 0 && error.code.is_none())
}

/// Runs a SigV4 HTTPS operation with bounded AWS SDK standard retries (`max_attempts = 3`,
/// exponential backoff with full jitter) on [`is_retryable_http_error`] responses only.
pub(super) async fn execute_with_retry<T, F, Fut, S, SFut>(
    mut call: F,
    mut sleep: S,
) -> Result<T, AwsHttpError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, AwsHttpError>>,
    S: FnMut(Duration) -> SFut,
    SFut: Future<Output = ()>,
{
    let mut attempt: u32 = 0;
    loop {
        match call().await {
            Ok(value) => return Ok(value),
            Err(err)
                if is_retryable_http_error(&err)
                    && attempt.saturating_add(1) < AWS_SDK_STANDARD_MAX_ATTEMPTS =>
            {
                sleep(retry_backoff(attempt)).await;
                attempt = attempt.saturating_add(1);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Extracts a valid differing target Region from S3's `x-amz-bucket-region` response header on
/// HTTP 301 (`PermanentRedirect`), 307 (`TemporaryRedirect`), or 400
/// (`AuthorizationHeaderMalformed` / wrong-Region SigV4).
///
/// Sources:
/// - https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingRouting.html
/// - https://docs.aws.amazon.com/AmazonS3/latest/API/ErrorResponses.html
pub(super) fn extract_bucket_region_redirect(
    err: &AwsHttpError,
    headers: &HeaderMap,
    current_region: &str,
) -> Option<String> {
    if !matches!(err.status, 301 | 307 | 400) {
        return None;
    }
    let candidate = headers
        .get("x-amz-bucket-region")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)?;
    if candidate != current_region && is_valid_aws_region(candidate) {
        Some(candidate.to_owned())
    } else {
        None
    }
}

/// Runs an S3 bucket-subresource `GET` with at most one Region redirect (`x-amz-bucket-region` on
/// HTTP 301/307/400) and bounded retries (`AWS_SDK_STANDARD_MAX_ATTEMPTS = 3`) on
/// [`is_retryable_http_error`] responses.
pub(super) async fn s3_get_subresource_with<F, Fut, S, SFut>(
    bucket: &str,
    initial_region: &str,
    subresource: &str,
    mut call: F,
    mut sleep: S,
) -> Result<String, AwsHttpError>
where
    F: FnMut(Url, String) -> Fut,
    Fut: Future<Output = Result<String, (AwsHttpError, HeaderMap)>>,
    S: FnMut(Duration) -> SFut,
    SFut: Future<Output = ()>,
{
    let mut region = initial_region.to_owned();
    let mut redirected = false;
    let mut attempt: u32 = 0;

    loop {
        let url = s3_subresource_url(bucket, &region, subresource).map_err(|_| AwsHttpError {
            status: 0,
            code: None,
        })?;
        match call(url, region.clone()).await {
            Ok(body) => return Ok(body),
            Err((err, headers)) => {
                if !redirected
                    && let Some(target_region) =
                        extract_bucket_region_redirect(&err, &headers, &region)
                {
                    region = target_region;
                    redirected = true;
                    continue;
                }
                if is_retryable_http_error(&err)
                    && attempt.saturating_add(1) < AWS_SDK_STANDARD_MAX_ATTEMPTS
                {
                    sleep(retry_backoff(attempt)).await;
                    attempt = attempt.saturating_add(1);
                    continue;
                }
                return Err(err);
            }
        }
    }
}

/// Sends a SigV4-signed S3 `GET` for one bucket subresource with at most one Region redirect
/// (`x-amz-bucket-region`) and bounded retries up to [`AWS_SDK_STANDARD_MAX_ATTEMPTS`].
pub(super) async fn s3_get_subresource(
    session: &Session,
    bucket: &str,
    bucket_region: Option<&str>,
    subresource: &str,
) -> Result<String, AwsHttpError> {
    let creds = session
        .signing_credentials()
        .await
        .map_err(|_| AwsHttpError {
            status: 0,
            code: None,
        })?;
    let initial_region = bucket_region
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| session.home_region());
    let client = session.http();
    let creds_ref = &creds;
    s3_get_subresource_with(
        bucket,
        initial_region,
        subresource,
        |url, region| async move {
            get_text_with_headers(client, &url, &region, "s3", creds_ref).await
        },
        tokio::time::sleep,
    )
    .await
}

/// Sends a signed JSON `POST` request (REST-JSON for Inspector2, or AWS JSON 1.1 with
/// `X-Amz-Target` for CloudWatch Logs).
pub(super) async fn post_json(
    client: &reqwest::Client,
    request: &JsonPost<'_>,
    body: &serde_json::Value,
    creds: &SigningCredentials,
) -> Result<serde_json::Value, AwsHttpError> {
    let payload = serde_json::to_vec(body).map_err(|_| AwsHttpError {
        status: 0,
        code: None,
    })?;
    let mut extra = vec![(CONTENT_TYPE.as_str(), request.content_type)];
    if let Some(target) = request.amz_target {
        extra.push(("x-amz-target", target));
    }
    let sign_input = SignInput {
        method: "POST",
        url: request.url,
        region: request.region,
        service: request.service,
        body: &payload,
        extra_headers: &extra,
    };
    let headers = sign_headers(&sign_input, creds, Utc::now()).map_err(|_| AwsHttpError {
        status: 0,
        code: None,
    })?;
    let response = client
        .post(request.url.clone())
        .headers(headers)
        .body(payload)
        .send()
        .await
        .map_err(|_| AwsHttpError {
            status: 0,
            code: None,
        })?;
    let status = response.status().as_u16();
    let resp_headers = response.headers().clone();
    let text = response
        .text()
        .await
        .map_err(|_| AwsHttpError { status, code: None })?;
    if !(200..300).contains(&status) {
        return Err(AwsHttpError {
            status,
            code: extract_error_code(&resp_headers, &text),
        });
    }
    if text.trim().is_empty() {
        return Ok(serde_json::Value::Object(serde_json::Map::new()));
    }
    serde_json::from_str(&text).map_err(|_| AwsHttpError { status, code: None })
}

/// Sends a signed `GET` request (S3 REST-XML APIs) and returns the raw response body, or the
/// HTTP error alongside response headers (e.g. `x-amz-bucket-region` on 301/400 redirects).
pub(super) async fn get_text_with_headers(
    client: &reqwest::Client,
    url: &Url,
    region: &str,
    service: &str,
    creds: &SigningCredentials,
) -> Result<String, (AwsHttpError, HeaderMap)> {
    let sign_input = SignInput {
        method: "GET",
        url,
        region,
        service,
        body: b"",
        extra_headers: &[],
    };
    let headers = sign_headers(&sign_input, creds, Utc::now()).map_err(|_| {
        (
            AwsHttpError {
                status: 0,
                code: None,
            },
            HeaderMap::new(),
        )
    })?;
    let response = client
        .get(url.clone())
        .headers(headers)
        .send()
        .await
        .map_err(|_| {
            (
                AwsHttpError {
                    status: 0,
                    code: None,
                },
                HeaderMap::new(),
            )
        })?;
    let status = response.status().as_u16();
    let resp_headers = response.headers().clone();
    let text = response
        .text()
        .await
        .map_err(|_| (AwsHttpError { status, code: None }, resp_headers.clone()))?;
    if !(200..300).contains(&status) {
        return Err((
            AwsHttpError {
                status,
                code: extract_error_code(&resp_headers, &text),
            },
            resp_headers,
        ));
    }
    Ok(text)
}

/// Sends a signed `GET` request (S3 REST-XML APIs) and returns the raw response body.
pub(super) async fn get_text(
    client: &reqwest::Client,
    url: &Url,
    region: &str,
    service: &str,
    creds: &SigningCredentials,
) -> Result<String, AwsHttpError> {
    get_text_with_headers(client, url, region, service, creds)
        .await
        .map_err(|(err, _)| err)
}

/// Sends a signed AWS Query `POST` request (`application/x-www-form-urlencoded; charset=utf-8`)
/// and returns the raw XML response body (for services such as CloudWatch `DescribeAlarms`).
pub(super) async fn post_form(
    client: &reqwest::Client,
    url: &Url,
    region: &str,
    service: &str,
    form_body: &str,
    creds: &SigningCredentials,
) -> Result<String, AwsHttpError> {
    let payload = form_body.as_bytes();
    let extra = [(
        CONTENT_TYPE.as_str(),
        "application/x-www-form-urlencoded; charset=utf-8",
    )];
    let sign_input = SignInput {
        method: "POST",
        url,
        region,
        service,
        body: payload,
        extra_headers: &extra,
    };
    let headers = sign_headers(&sign_input, creds, Utc::now()).map_err(|_| AwsHttpError {
        status: 0,
        code: None,
    })?;
    let response = client
        .post(url.clone())
        .headers(headers)
        .body(payload.to_vec())
        .send()
        .await
        .map_err(|_| AwsHttpError {
            status: 0,
            code: None,
        })?;
    let status = response.status().as_u16();
    let resp_headers = response.headers().clone();
    let text = response
        .text()
        .await
        .map_err(|_| AwsHttpError { status, code: None })?;
    if !(200..300).contains(&status) {
        return Err(AwsHttpError {
            status,
            code: extract_error_code(&resp_headers, &text),
        });
    }
    Ok(text)
}

/// Sends a signed JSON `POST` request using the active [`Session`]'s credentials with bounded
/// AWS SDK standard retries (`max_attempts = 3`, exponential backoff with full jitter).
pub(super) async fn post_json_with_retry(
    session: &Session,
    request: &JsonPost<'_>,
    payload: &serde_json::Value,
) -> Result<serde_json::Value, AwsHttpError> {
    let creds = session
        .signing_credentials()
        .await
        .map_err(|_| AwsHttpError {
            status: 0,
            code: None,
        })?;
    execute_with_retry(
        || post_json(session.http(), request, payload, &creds),
        tokio::time::sleep,
    )
    .await
}

/// Sends a signed AWS Query form `POST` request using the active [`Session`]'s credentials with
/// bounded AWS SDK standard retries (`max_attempts = 3`, exponential backoff with full jitter).
pub(super) async fn post_form_with_retry(
    session: &Session,
    url: &Url,
    region: &str,
    service: &str,
    form_body: &str,
) -> Result<String, AwsHttpError> {
    let creds = session
        .signing_credentials()
        .await
        .map_err(|_| AwsHttpError {
            status: 0,
            code: None,
        })?;
    execute_with_retry(
        || post_form(session.http(), url, region, service, form_body, &creds),
        tokio::time::sleep,
    )
    .await
}

/// Sends a signed JSON 1.1 or REST-JSON request (`GET` or `POST`, with optional JSON body) and
/// returns the parsed JSON response or a detailed [`AwsRequestError`].
pub(super) async fn send_json_detailed(
    client: &reqwest::Client,
    request: &JsonRequest<'_>,
    body: Option<&serde_json::Value>,
    creds: &SigningCredentials,
) -> Result<serde_json::Value, AwsRequestError> {
    let payload = match body {
        Some(value) => serde_json::to_vec(value).map_err(|_| AwsRequestError::transport(false))?,
        None => Vec::new(),
    };
    let mut extra: Vec<(&str, &str)> = Vec::new();
    if let Some(ct) = request.content_type {
        extra.push((CONTENT_TYPE.as_str(), ct));
    }
    if let Some(target) = request.amz_target {
        extra.push(("x-amz-target", target));
    }
    let sign_input = SignInput {
        method: request.method.as_str(),
        url: request.url,
        region: request.region,
        service: request.service,
        body: &payload,
        extra_headers: &extra,
    };
    let headers = sign_headers(&sign_input, creds, Utc::now())
        .map_err(|_| AwsRequestError::transport(false))?;
    let mut builder = client
        .request(request.method.clone(), request.url.clone())
        .headers(headers);
    if !payload.is_empty() {
        builder = builder.body(payload);
    }
    let response = builder
        .send()
        .await
        .map_err(|err| AwsRequestError::transport(is_dns_host_not_found(&err)))?;
    let status = response.status().as_u16();
    let resp_headers = response.headers().clone();
    let text = response.text().await.map_err(|_| AwsRequestError {
        http: AwsHttpError { status, code: None },
        message: None,
        dns_not_found: false,
    })?;
    if !(200..300).contains(&status) {
        return Err(AwsRequestError {
            http: AwsHttpError {
                status,
                code: extract_error_code(&resp_headers, &text),
            },
            message: extract_error_message(&text),
            dns_not_found: false,
        });
    }
    if text.trim().is_empty() {
        return Ok(serde_json::Value::Object(serde_json::Map::new()));
    }
    serde_json::from_str(&text).map_err(|_| AwsRequestError {
        http: AwsHttpError { status, code: None },
        message: None,
        dns_not_found: false,
    })
}

/// Runs a detailed SigV4 HTTPS operation with bounded AWS SDK standard retries
/// (`max_attempts = 3`, exponential backoff with full jitter) on [`AwsRequestError::is_retryable`]
/// responses only. Authoritative DNS host-not-found (`dns_not_found = true`) is not retried.
pub(super) async fn execute_detailed_with_retry<T, F, Fut, S, SFut>(
    mut call: F,
    mut sleep: S,
) -> Result<T, AwsRequestError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, AwsRequestError>>,
    S: FnMut(Duration) -> SFut,
    SFut: Future<Output = ()>,
{
    let mut attempt: u32 = 0;
    loop {
        match call().await {
            Ok(value) => return Ok(value),
            Err(err)
                if err.is_retryable()
                    && attempt.saturating_add(1) < AWS_SDK_STANDARD_MAX_ATTEMPTS =>
            {
                sleep(retry_backoff(attempt)).await;
                attempt = attempt.saturating_add(1);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Sends a signed JSON 1.1 or REST-JSON request using the active [`Session`]'s credentials with
/// bounded AWS SDK standard retries (`max_attempts = 3`, exponential backoff with full jitter).
pub(super) async fn send_json_detailed_with_retry(
    session: &Session,
    request: &JsonRequest<'_>,
    body: Option<&serde_json::Value>,
) -> Result<serde_json::Value, AwsRequestError> {
    let creds = session
        .signing_credentials()
        .await
        .map_err(|_| AwsRequestError::transport(false))?;
    execute_detailed_with_retry(
        || send_json_detailed(session.http(), request, body, &creds),
        tokio::time::sleep,
    )
    .await
}

/// Parses an S3 `ListAllMyBucketsResult` XML page (`s3:ListAllMyBuckets`).
pub(super) fn parse_s3_buckets_xml(xml_body: &str) -> Result<Page<S3Bucket>, CallError> {
    let Some(root) = xml::single_direct_child(xml_body, "ListAllMyBucketsResult")
        .map_err(|()| CallError::Unavailable)?
    else {
        return Ok(Page {
            items: Vec::new(),
            next: None,
        });
    };
    let mut items = Vec::new();
    for buckets_xml in xml::direct_children(root, "Buckets")
        .map_err(|()| CallError::Unavailable)?
        .into_iter()
        .flatten()
    {
        for bucket_opt in
            xml::direct_children(buckets_xml, "Bucket").map_err(|()| CallError::Unavailable)?
        {
            let Some(block) = bucket_opt else {
                return Err(CallError::Unavailable);
            };
            let name = xml::direct_text(block, "Name")
                .map_err(|()| CallError::Unavailable)?
                .ok_or(CallError::Unavailable)?;
            let region =
                xml::direct_text(block, "BucketRegion").map_err(|()| CallError::Unavailable)?;
            items.push(S3Bucket { name, region });
        }
    }
    let next =
        xml::direct_raw_token(root, "ContinuationToken").map_err(|()| CallError::Unavailable)?;
    Ok(Page { items, next })
}

/// Parses an S3 `ObjectLockConfiguration` XML response (`s3:GetBucketObjectLockConfiguration`).
pub(super) fn parse_s3_object_lock_xml(xml_body: &str) -> Result<S3ObjectLock, CallError> {
    let Some(root) = xml::single_direct_child(xml_body, "ObjectLockConfiguration")
        .map_err(|()| CallError::Unavailable)?
    else {
        return Ok(S3ObjectLock {
            enabled: None,
            mode: None,
            days: None,
            years: None,
        });
    };
    let enabled =
        xml::direct_text(root, "ObjectLockEnabled").map_err(|()| CallError::Unavailable)?;
    let mode = xml::first_text(root, "Mode").map_err(|()| CallError::Unavailable)?;
    let days = match xml::first_text(root, "Days").map_err(|()| CallError::Unavailable)? {
        None => None,
        Some(raw) => Some(raw.parse::<i32>().map_err(|_| CallError::Unavailable)?),
    };
    let years = match xml::first_text(root, "Years").map_err(|()| CallError::Unavailable)? {
        None => None,
        Some(raw) => Some(raw.parse::<i32>().map_err(|_| CallError::Unavailable)?),
    };
    Ok(S3ObjectLock {
        enabled,
        mode,
        days,
        years,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use chrono::{TimeZone, Utc};
    use reqwest::header::{HeaderMap, HeaderValue};
    use url::Url;

    use super::{
        AWS_SDK_STANDARD_MAX_ATTEMPTS, AwsHttpError, SignInput, SigningCredentials, aws_uri_encode,
        canonical_query, canonical_uri, canonical_uri_path, classify_http_error,
        execute_with_retry, extract_bucket_region_redirect, extract_error_code,
        http_granted_or_not_found, is_retryable_http_error, logs_url, parse_s3_buckets_xml,
        parse_s3_object_lock_xml, s3_get_subresource_with, s3_subresource_url, short_arn_id,
        sign_headers,
    };
    use crate::aws_connector::source::{CallError, S3Bucket, S3ObjectLock};

    #[test]
    fn sigv4_signs_canonical_request_deterministically_with_session_token_and_sorted_query() {
        let url = Url::parse(
            "https://s3.ap-southeast-2.amazonaws.com/?max-buckets=50&continuation-token=tok%2F1",
        )
        .unwrap();
        assert_eq!(
            canonical_query(&url),
            "continuation-token=tok%2F1&max-buckets=50"
        );
        assert_eq!(aws_uri_encode("a/b c~-._", true), "a%2Fb%20c~-._");
        assert_eq!(aws_uri_encode("a/b c~-._", false), "a/b%20c~-._");

        let creds = SigningCredentials {
            access_key_id: "TESTACCESSKEY".to_owned(),
            secret_access_key: "test-secret-key-for-unit-test".to_owned(),
            session_token: Some("test-session-token".to_owned()),
        };
        let now = Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap();
        let get_input = SignInput {
            method: "GET",
            url: &url,
            region: "ap-southeast-2",
            service: "s3",
            body: b"",
            extra_headers: &[],
        };
        let headers = sign_headers(&get_input, &creds, now).unwrap();
        assert_eq!(headers["x-amz-date"].to_str().unwrap(), "20261206T120000Z");
        assert_eq!(
            headers["x-amz-content-sha256"].to_str().unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            headers["x-amz-security-token"].to_str().unwrap(),
            "test-session-token"
        );
        let auth = headers["authorization"].to_str().unwrap();
        assert!(
            auth.starts_with(
                "AWS4-HMAC-SHA256 Credential=TESTACCESSKEY/20261206/ap-southeast-2/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature="
            ),
            "{auth}"
        );
        // Same input produces an identical 64-hex-char signature; changing body changes it.
        let again = sign_headers(&get_input, &creds, now).unwrap();
        assert_eq!(auth, again["authorization"].to_str().unwrap());
        let diff_body = sign_headers(
            &SignInput {
                method: "POST",
                url: &url,
                region: "ap-southeast-2",
                service: "s3",
                body: b"{}",
                extra_headers: &[("content-type", "application/json")],
            },
            &creds,
            now,
        )
        .unwrap();
        assert_ne!(auth, diff_body["authorization"].to_str().unwrap());
    }

    #[test]
    fn http_error_classification_separates_expired_tokens_from_missing_permissions() {
        for expired in [
            "ExpiredToken",
            "ExpiredTokenException",
            "RequestExpired",
            "SignatureDoesNotMatch",
            "IncompleteSignature",
            "InvalidSignatureException",
        ] {
            assert_eq!(
                classify_http_error(403, Some(expired)),
                CallError::Unavailable,
                "{expired} must never read as MissingPermission"
            );
        }
        for denied in [
            "AccessDenied",
            "AccessDeniedException",
            "UnauthorizedOperation",
            "UnrecognizedClientException",
        ] {
            assert_eq!(
                classify_http_error(403, Some(denied)),
                CallError::Denied,
                "{denied}"
            );
        }
        assert_eq!(
            classify_http_error(429, Some("ThrottlingException")),
            CallError::Throttled
        );
        assert_eq!(classify_http_error(429, None), CallError::Throttled);
        assert_eq!(
            classify_http_error(403, Some("SomeUnknownFutureCode")),
            CallError::Unavailable
        );
        assert_eq!(classify_http_error(500, None), CallError::Unavailable);
    }

    #[test]
    fn error_code_extraction_handles_header_json_and_s3_xml() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amzn-errortype",
            HeaderValue::from_static("AccessDeniedException:http://internal.amazon.com/coral/"),
        );
        assert_eq!(
            extract_error_code(&headers, "{}").as_deref(),
            Some("AccessDeniedException")
        );

        let empty = HeaderMap::new();
        assert_eq!(
            extract_error_code(
                &empty,
                r#"{"__type":"com.amazonaws.logs#ResourceNotFoundException","message":"nope"}"#
            )
            .as_deref(),
            Some("ResourceNotFoundException")
        );
        assert_eq!(
            extract_error_code(
                &empty,
                "<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>"
            )
            .as_deref(),
            Some("ObjectLockConfigurationNotFoundError")
        );
    }

    #[test]
    fn s3_xml_parsers_read_buckets_and_object_lock_and_reject_malformed_xml() {
        let buckets_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Buckets>
    <Bucket>
      <Name>prod-backups-au</Name>
      <BucketRegion>ap-southeast-2</BucketRegion>
    </Bucket>
    <Bucket>
      <Name>dr-backups-us</Name>
      <BucketRegion>us-east-1</BucketRegion>
    </Bucket>
  </Buckets>
  <ContinuationToken>page-2</ContinuationToken>
</ListAllMyBucketsResult>"#;
        let page = parse_s3_buckets_xml(buckets_xml).unwrap();
        assert_eq!(
            page.items,
            vec![
                S3Bucket {
                    name: "prod-backups-au".to_owned(),
                    region: Some("ap-southeast-2".to_owned()),
                },
                S3Bucket {
                    name: "dr-backups-us".to_owned(),
                    region: Some("us-east-1".to_owned()),
                },
            ]
        );
        assert_eq!(page.next.as_deref(), Some("page-2"));
        assert_eq!(
            parse_s3_buckets_xml("<NotBuckets/>"),
            Err(CallError::Unavailable)
        );

        let lock_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <ObjectLockEnabled>Enabled</ObjectLockEnabled>
  <Rule>
    <DefaultRetention>
      <Mode>COMPLIANCE</Mode>
      <Days>90</Days>
    </DefaultRetention>
  </Rule>
</ObjectLockConfiguration>"#;
        assert_eq!(
            parse_s3_object_lock_xml(lock_xml).unwrap(),
            S3ObjectLock {
                enabled: Some("Enabled".to_owned()),
                mode: Some("COMPLIANCE".to_owned()),
                days: Some(90),
                years: None,
            }
        );
        assert_eq!(
            parse_s3_object_lock_xml(
                "<ObjectLockConfiguration><Days>not-a-number</Days></ObjectLockConfiguration>"
            ),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            parse_s3_object_lock_xml("<ObjectLockConfiguration><ObjectLockEnabled>Enabled"),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn canonical_uri_percent_encodes_non_ascii_utf8_bytes_and_preserves_hex_escapes() {
        assert_eq!(canonical_uri_path(""), "/");
        assert_eq!(
            canonical_uri_path("/café/v1+2/%2f/%zz"),
            "/caf%C3%A9/v1%2B2/%2F/%25zz"
        );
        assert_eq!(
            canonical_uri_path("/日本語/test~-._"),
            "/%E6%97%A5%E6%9C%AC%E8%AA%9E/test~-._"
        );
        let url = Url::parse("https://example.com/a/b%2fc+d").unwrap();
        assert_eq!(canonical_uri(&url), "/a/b%2Fc%2Bd");
    }

    #[test]
    fn shared_url_arn_and_probe_helpers_validate_inputs() {
        assert_eq!(
            logs_url("ap-southeast-2").unwrap().as_str(),
            "https://logs.ap-southeast-2.amazonaws.com/"
        );
        assert_eq!(
            logs_url("cn-northwest-1").unwrap().as_str(),
            "https://logs.cn-northwest-1.amazonaws.com.cn/"
        );
        assert_eq!(logs_url("bad region"), Err(CallError::Unavailable));

        assert_eq!(
            s3_subresource_url("northwind-logs", "us-east-1", "object-lock")
                .unwrap()
                .as_str(),
            "https://northwind-logs.s3.us-east-1.amazonaws.com/?object-lock"
        );
        assert_eq!(
            s3_subresource_url("logs.northwind.example", "ap-southeast-2", "versioning")
                .unwrap()
                .as_str(),
            "https://s3.ap-southeast-2.amazonaws.com/logs.northwind.example?versioning"
        );
        assert_eq!(
            s3_subresource_url("bad..bucket", "us-east-1", "object-lock"),
            Err(CallError::Unavailable)
        );

        assert_eq!(
            short_arn_id("arn:aws:inspector2:ap-southeast-2:111122223333:finding/abc123"),
            "abc123"
        );
        assert_eq!(
            short_arn_id("arn:aws:lambda:us-east-1:111122223333:function:my-fn"),
            "my-fn"
        );
        assert_eq!(
            short_arn_id("  i-0123456789abcdef0  "),
            "i-0123456789abcdef0"
        );

        assert!(is_retryable_http_error(&AwsHttpError {
            status: 429,
            code: Some("ThrottlingException".to_owned()),
        }));
        assert!(is_retryable_http_error(&AwsHttpError {
            status: 500,
            code: None,
        }));
        assert!(is_retryable_http_error(&AwsHttpError {
            status: 400,
            code: Some("InternalServerException".to_owned()),
        }));
        assert!(is_retryable_http_error(&AwsHttpError {
            status: 0,
            code: None,
        }));
        assert!(!is_retryable_http_error(&AwsHttpError {
            status: 403,
            code: Some("AccessDeniedException".to_owned()),
        }));
        assert!(!is_retryable_http_error(&AwsHttpError {
            status: 400,
            code: Some("ValidationException".to_owned()),
        }));

        let not_found = &["NoSuchBucket", "ResourceNotFoundException"];
        assert_eq!(
            http_granted_or_not_found(
                &AwsHttpError {
                    status: 404,
                    code: Some("NoSuchBucket".to_owned()),
                },
                not_found
            ),
            Ok(())
        );
        assert_eq!(
            http_granted_or_not_found(
                &AwsHttpError {
                    status: 403,
                    code: Some("AccessDenied".to_owned()),
                },
                not_found
            ),
            Err(CallError::Denied)
        );
        assert_eq!(
            http_granted_or_not_found(
                &AwsHttpError {
                    status: 403,
                    code: Some("ExpiredToken".to_owned()),
                },
                not_found
            ),
            Err(CallError::Unavailable)
        );
    }

    #[tokio::test]
    async fn execute_with_retry_recovers_mid_budget_exhausts_at_three_and_skips_403() {
        // Mid-budget recovery on attempt 2 (429 -> Ok).
        let mut seq = VecDeque::from(vec![
            Err(AwsHttpError {
                status: 429,
                code: Some("ThrottlingException".to_owned()),
            }),
            Ok("ok-attempt-2"),
        ]);
        let mut attempts = 0usize;
        let mut sleeps = 0usize;
        let recovered_2 = execute_with_retry(
            || {
                attempts += 1;
                let next = seq.pop_front().expect("next scripted response");
                async move { next }
            },
            |_| {
                sleeps += 1;
                async {}
            },
        )
        .await;
        assert_eq!(recovered_2, Ok("ok-attempt-2"));
        assert_eq!(attempts, 2);
        assert_eq!(sleeps, 1);

        // Mid-budget recovery on attempt 3 (429 -> 503 -> Ok).
        let mut seq = VecDeque::from(vec![
            Err(AwsHttpError {
                status: 429,
                code: Some("TooManyRequestsException".to_owned()),
            }),
            Err(AwsHttpError {
                status: 503,
                code: Some("ServiceUnavailable".to_owned()),
            }),
            Ok("ok-attempt-3"),
        ]);
        let mut attempts = 0usize;
        let mut sleeps = 0usize;
        let recovered_3 = execute_with_retry(
            || {
                attempts += 1;
                let next = seq.pop_front().expect("next scripted response");
                async move { next }
            },
            |_| {
                sleeps += 1;
                async {}
            },
        )
        .await;
        assert_eq!(recovered_3, Ok("ok-attempt-3"));
        assert_eq!(attempts, 3);
        assert_eq!(sleeps, 2);

        // Exhaustion after exactly 3 attempts on 429, 5xx, and transport errors.
        for retryable in [
            AwsHttpError {
                status: 429,
                code: Some("ThrottlingException".to_owned()),
            },
            AwsHttpError {
                status: 500,
                code: Some("InternalServerException".to_owned()),
            },
            AwsHttpError {
                status: 0,
                code: None,
            },
        ] {
            let mut attempts = 0usize;
            let mut sleeps = 0usize;
            let expected = retryable.clone();
            let result: Result<(), AwsHttpError> = execute_with_retry(
                || {
                    attempts += 1;
                    let err = retryable.clone();
                    async move { Err(err) }
                },
                |_| {
                    sleeps += 1;
                    async {}
                },
            )
            .await;
            assert_eq!(result, Err(expected));
            assert_eq!(attempts, AWS_SDK_STANDARD_MAX_ATTEMPTS as usize);
            assert_eq!(sleeps, (AWS_SDK_STANDARD_MAX_ATTEMPTS - 1) as usize);
        }

        // Zero retries on HTTP 403 AccessDenied and non-redirect HTTP 400 client errors.
        for non_retryable in [
            AwsHttpError {
                status: 403,
                code: Some("AccessDeniedException".to_owned()),
            },
            AwsHttpError {
                status: 400,
                code: Some("ValidationException".to_owned()),
            },
            AwsHttpError {
                status: 400,
                code: Some("ExpiredTokenException".to_owned()),
            },
        ] {
            let mut attempts = 0usize;
            let mut sleeps = 0usize;
            let expected = non_retryable.clone();
            let result: Result<(), AwsHttpError> = execute_with_retry(
                || {
                    attempts += 1;
                    let err = non_retryable.clone();
                    async move { Err(err) }
                },
                |_| {
                    sleeps += 1;
                    async {}
                },
            )
            .await;
            assert_eq!(result, Err(expected));
            assert_eq!(attempts, 1);
            assert_eq!(sleeps, 0);
        }
    }

    #[tokio::test]
    async fn s3_get_subresource_follows_single_region_redirect_and_retries_throttling() {
        let mut redirect_headers = HeaderMap::new();
        redirect_headers.insert("x-amz-bucket-region", HeaderValue::from_static("eu-west-1"));

        // Follows 1-hop x-amz-bucket-region redirect on 301, 307, and 400, re-targeting URL and
        // signing region.
        for (status, code) in [
            (301_u16, "PermanentRedirect"),
            (307_u16, "TemporaryRedirect"),
            (400_u16, "AuthorizationHeaderMalformed"),
        ] {
            let mut seen = Vec::new();
            let mut sleeps = 0usize;
            let mut seq = VecDeque::from(vec![
                Err((
                    AwsHttpError {
                        status,
                        code: Some(code.to_owned()),
                    },
                    redirect_headers.clone(),
                )),
                Ok("<ObjectLockConfiguration/>".to_owned()),
            ]);
            let body = s3_get_subresource_with(
                "northwind-cloudtrail-logs",
                "us-east-1",
                "object-lock",
                |url, region| {
                    seen.push((url.to_string(), region));
                    let next = seq.pop_front().expect("next scripted response");
                    async move { next }
                },
                |_| {
                    sleeps += 1;
                    async {}
                },
            )
            .await
            .expect("1-hop redirect should recover");
            assert_eq!(body, "<ObjectLockConfiguration/>");
            assert_eq!(sleeps, 0);
            assert_eq!(
                seen,
                vec![
                    (
                        "https://northwind-cloudtrail-logs.s3.us-east-1.amazonaws.com/?object-lock"
                            .to_owned(),
                        "us-east-1".to_owned(),
                    ),
                    (
                        "https://northwind-cloudtrail-logs.s3.eu-west-1.amazonaws.com/?object-lock"
                            .to_owned(),
                        "eu-west-1".to_owned(),
                    ),
                ],
                "status {status} ({code}) must redirect URL and signing region once"
            );
        }

        // Stops after at most 1 redirect hop (never loops on repeated 301 redirects).
        let mut second_hop_headers = HeaderMap::new();
        second_hop_headers.insert(
            "x-amz-bucket-region",
            HeaderValue::from_static("ap-southeast-2"),
        );
        let mut loop_seen = Vec::new();
        let mut loop_sleeps = 0usize;
        let mut loop_seq = VecDeque::from(vec![
            Err((
                AwsHttpError {
                    status: 301,
                    code: Some("PermanentRedirect".to_owned()),
                },
                redirect_headers.clone(),
            )),
            Err((
                AwsHttpError {
                    status: 301,
                    code: Some("PermanentRedirect".to_owned()),
                },
                second_hop_headers,
            )),
        ]);
        let loop_err = s3_get_subresource_with(
            "northwind-cloudtrail-logs",
            "us-east-1",
            "versioning",
            |url, region| {
                loop_seen.push((url.to_string(), region));
                let next = loop_seq.pop_front().expect("next scripted response");
                async move { next }
            },
            |_| {
                loop_sleeps += 1;
                async {}
            },
        )
        .await;
        assert_eq!(
            loop_err,
            Err(AwsHttpError {
                status: 301,
                code: Some("PermanentRedirect".to_owned()),
            })
        );
        assert_eq!(loop_seen.len(), 2);
        assert_eq!(loop_sleeps, 0);

        // Retries throttling, 5xx, and transport errors (including after a redirect) up to 3
        // attempts.
        let versioning_xml =
            "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
        let mut combo_seen = Vec::new();
        let mut combo_sleeps = 0usize;
        let mut combo_seq = VecDeque::from(vec![
            Err((
                AwsHttpError {
                    status: 301,
                    code: Some("PermanentRedirect".to_owned()),
                },
                redirect_headers.clone(),
            )),
            Err((
                AwsHttpError {
                    status: 503,
                    code: Some("SlowDown".to_owned()),
                },
                HeaderMap::new(),
            )),
            Err((
                AwsHttpError {
                    status: 0,
                    code: None,
                },
                HeaderMap::new(),
            )),
            Ok(versioning_xml.to_owned()),
        ]);
        let recovered = s3_get_subresource_with(
            "northwind-cloudtrail-logs",
            "us-east-1",
            "versioning",
            |url, region| {
                combo_seen.push((url.to_string(), region));
                let next = combo_seq.pop_front().expect("next scripted response");
                async move { next }
            },
            |_| {
                combo_sleeps += 1;
                async {}
            },
        )
        .await
        .expect("redirect + 2 transient errors should recover on 3rd attempt");
        assert!(recovered.contains("<Status>Enabled</Status>"));
        assert_eq!(combo_seen.len(), 4);
        assert_eq!(combo_seen[1].1, "eu-west-1");
        assert_eq!(combo_seen[3].1, "eu-west-1");
        assert_eq!(combo_sleeps, 2);

        // Exhausts after 3 throttled attempts with 2 sleeps.
        let mut throttled_attempts = 0usize;
        let mut throttled_sleeps = 0usize;
        let throttled = s3_get_subresource_with(
            "northwind-cloudtrail-logs",
            "us-east-1",
            "policy",
            |_, _| {
                throttled_attempts += 1;
                async {
                    Err((
                        AwsHttpError {
                            status: 503,
                            code: Some("SlowDown".to_owned()),
                        },
                        HeaderMap::new(),
                    ))
                }
            },
            |_| {
                throttled_sleeps += 1;
                async {}
            },
        )
        .await;
        assert_eq!(
            throttled.as_ref().map_err(AwsHttpError::classify),
            Err(CallError::Throttled)
        );
        assert_eq!(throttled_attempts, AWS_SDK_STANDARD_MAX_ATTEMPTS as usize);
        assert_eq!(
            throttled_sleeps,
            (AWS_SDK_STANDARD_MAX_ATTEMPTS - 1) as usize
        );

        // Zero retries and no redirect on HTTP 403 AccessDenied (even if region header is set) or
        // non-redirect HTTP 400.
        for (err, hdrs) in [
            (
                AwsHttpError {
                    status: 403,
                    code: Some("AccessDenied".to_owned()),
                },
                redirect_headers.clone(),
            ),
            (
                AwsHttpError {
                    status: 400,
                    code: Some("InvalidRequest".to_owned()),
                },
                HeaderMap::new(),
            ),
        ] {
            assert_eq!(
                extract_bucket_region_redirect(&err, &hdrs, "us-east-1"),
                None
            );
            let mut attempts = 0usize;
            let mut sleeps = 0usize;
            let expected = err.clone();
            let result = s3_get_subresource_with(
                "northwind-cloudtrail-logs",
                "us-east-1",
                "object-lock",
                |_, _| {
                    attempts += 1;
                    let e = err.clone();
                    let h = hdrs.clone();
                    async move { Err((e, h)) }
                },
                |_| {
                    sleeps += 1;
                    async {}
                },
            )
            .await;
            assert_eq!(result, Err(expected));
            assert_eq!(attempts, 1);
            assert_eq!(sleeps, 0);
        }
    }

    #[test]
    fn dns_not_found_and_error_message_helpers_distinguish_nxdomain_from_transient_errors() {
        assert!(super::is_dns_not_found_message(
            "dns error: failed to lookup address information: Name or service not known"
        ));
        assert!(super::is_dns_not_found_message(
            "failed to lookup address information: nodename nor servname provided, or not known"
        ));
        assert!(super::is_dns_not_found_message(
            "failed to lookup address information: No address associated with hostname"
        ));
        assert!(super::is_dns_not_found_message("No such host is known."));
        assert!(!super::is_dns_not_found_message(
            "dns error: failed to lookup address information: Temporary failure in name resolution"
        ));
        assert!(!super::is_dns_not_found_message("Connection refused"));
        assert!(!super::is_dns_not_found_message("operation timed out"));

        assert_eq!(
            super::extract_error_message(
                r#"{"__type":"ValidationException","Message":"RecordNotFound"}"#
            )
            .as_deref(),
            Some("RecordNotFound")
        );
        assert_eq!(
            super::extract_error_message(r#"{"message":"Unsupported region"}"#).as_deref(),
            Some("Unsupported region")
        );
        assert_eq!(
            super::extract_error_message("<Error><Message>Not found</Message></Error>").as_deref(),
            Some("Not found")
        );
        assert!(!super::AwsRequestError::transport(true).is_retryable());
        assert!(super::AwsRequestError::transport(false).is_retryable());
    }
}
