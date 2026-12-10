//! Focused AWS Signature Version 4 (SigV4) HTTPS client for read-only AWS APIs whose
//! dedicated `aws-sdk-*` crates are not in the locked workspace dependency set
//! (Amazon Inspector v2, Amazon CloudWatch Logs, and Amazon S3 bucket Object Lock).
//!
//! Signs every request with the assumed-role credentials of the active [`Session`], enforces
//! the connectors' per-request timeout with redirects disabled, and classifies AWS error
//! codes strictly: expired credentials never read as a missing permission, and unknown error
//! codes never grant a permission.

use std::time::Duration;

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use sha2::{Digest, Sha256};
use url::Url;

use super::DENIED;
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

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_lower(&hasher.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// AWS SigV4 URI encoding: unreserved characters stay literal; `/` stays literal when
/// `encode_slash` is false; every other byte becomes uppercase `%XX`.
fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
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
    xml_first_text(body, "Code").and_then(|code| clean_error_code(&code))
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

/// Decodes the five standard XML character entities.
fn xml_unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Finds all inner slices bounded by `<tag ...>...</tag>` (ignoring optional namespace
/// prefixes such as `<s3:Bucket>`). Returns `Err(())` if an opening tag is never closed.
pub(super) fn xml_blocks<'a>(xml: &'a str, tag: &str) -> Result<Vec<&'a str>, ()> {
    let mut blocks = Vec::new();
    let mut cursor = 0;
    let bytes = xml.as_bytes();
    while cursor < bytes.len() {
        let Some(rel_lt) = xml[cursor..].find('<') else {
            break;
        };
        let open_start = cursor + rel_lt;
        let Some(rel_gt) = xml[open_start..].find('>') else {
            return Err(());
        };
        let open_end = open_start + rel_gt;
        let tag_content = xml[open_start + 1..open_end].trim();
        if tag_content.starts_with('/')
            || tag_content.starts_with('?')
            || tag_content.starts_with('!')
        {
            cursor = open_end + 1;
            continue;
        }
        let self_closing = tag_content.ends_with('/');
        let raw_name = tag_content
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("");
        let local_name = raw_name.rsplit(':').next().unwrap_or(raw_name);
        if local_name != tag {
            cursor = open_end + 1;
            continue;
        }
        if self_closing {
            blocks.push("");
            cursor = open_end + 1;
            continue;
        }
        // Find matching closing tag `</raw_name>` (handles optional namespace prefix).
        let close_needle = format!("</{raw_name}>");
        let Some(rel_close) = xml[open_end + 1..].find(&close_needle) else {
            return Err(());
        };
        let body_start = open_end + 1;
        let body_end = body_start + rel_close;
        blocks.push(&xml[body_start..body_end]);
        cursor = body_end + close_needle.len();
    }
    Ok(blocks)
}

pub(super) fn xml_first_text(xml: &str, tag: &str) -> Option<String> {
    xml_blocks(xml, tag)
        .ok()?
        .into_iter()
        .next()
        .map(|s| xml_unescape(s.trim()))
}

/// Parses an S3 `ListAllMyBucketsResult` XML page (`s3:ListAllMyBuckets`).
pub(super) fn parse_s3_buckets_xml(xml: &str) -> Result<Page<S3Bucket>, CallError> {
    if !xml.contains("ListAllMyBucketsResult") {
        return Err(CallError::Unavailable);
    }
    let bucket_blocks = xml_blocks(xml, "Bucket").map_err(|()| CallError::Unavailable)?;
    let mut items = Vec::with_capacity(bucket_blocks.len());
    for block in bucket_blocks {
        let name = xml_first_text(block, "Name")
            .filter(|name| !name.is_empty())
            .ok_or(CallError::Unavailable)?;
        let region = xml_first_text(block, "BucketRegion").filter(|r| !r.is_empty());
        items.push(S3Bucket { name, region });
    }
    let next = xml_first_text(xml, "ContinuationToken").filter(|t| !t.is_empty());
    Ok(Page { items, next })
}

/// Parses an S3 `ObjectLockConfiguration` XML response (`s3:GetBucketObjectLockConfiguration`).
pub(super) fn parse_s3_object_lock_xml(xml: &str) -> Result<S3ObjectLock, CallError> {
    if !xml.contains("ObjectLockConfiguration") {
        return Err(CallError::Unavailable);
    }
    // Validate that well-formed tags close properly.
    let _ = xml_blocks(xml, "ObjectLockConfiguration").map_err(|()| CallError::Unavailable)?;
    let enabled = xml_first_text(xml, "ObjectLockEnabled").filter(|v| !v.is_empty());
    let mode = xml_first_text(xml, "Mode").filter(|v| !v.is_empty());
    let days = match xml_first_text(xml, "Days").filter(|v| !v.is_empty()) {
        None => None,
        Some(raw) => Some(raw.parse::<i32>().map_err(|_| CallError::Unavailable)?),
    };
    let years = match xml_first_text(xml, "Years").filter(|v| !v.is_empty()) {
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
    use chrono::{TimeZone, Utc};
    use reqwest::header::{HeaderMap, HeaderValue};
    use url::Url;

    use super::{
        SignInput, SigningCredentials, aws_uri_encode, canonical_query, canonical_uri,
        canonical_uri_path, classify_http_error, extract_error_code, parse_s3_buckets_xml,
        parse_s3_object_lock_xml, sign_headers,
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
}
