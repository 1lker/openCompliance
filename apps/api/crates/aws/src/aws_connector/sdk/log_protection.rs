//! Live S3 REST-XML SigV4 reads and permission probes for CloudTrail log-bucket protection
//! (`aws-cloudtrail-log-protection`, IAN-496):
//! - `s3:GetBucketVersioning` (`GET /?versioning`)
//! - `s3:GetBucketPublicAccessBlock` (`GET /?publicAccessBlock`)
//! - `s3:GetBucketPolicyStatus` (`GET /?policyStatus`)
//! - `s3:GetBucketPolicy` (`GET /?policy`)
//!
//! Handles S3 bucket-region redirects (`x-amz-bucket-region` on HTTP 301/307/400) with at most
//! one redirect hop, retries throttling (`SlowDown` / HTTP 429) up to the AWS SDK standard retry
//! budget (`AWS_SDK_STANDARD_MAX_ATTEMPTS = 3`), and never leaks credentials or treats expired
//! tokens or unknown error codes as granted permissions.

use reqwest::header::HeaderMap;
use url::Url;

use super::{
    PROBE_NAME, Session,
    sigv4::{self, AwsHttpError},
};
use crate::aws_connector::source::{
    CallError, PublicAccessBlock, S3BucketPolicyRead, S3BucketPolicyStatusRead,
    S3BucketPublicAccessBlockRead, S3BucketVersioning, S3BucketVersioningRead,
};

/// Documented S3 not-found error codes accepted by permission probes of [`PROBE_NAME`].
///
/// Sources:
/// - https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketVersioning.html
/// - https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPublicAccessBlock.html
/// - https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicyStatus.html
/// - https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicy.html
mod missing {
    pub(super) const BUCKET_VERSIONING: &[&str] = &["NoSuchBucket"];
    pub(super) const PUBLIC_ACCESS_BLOCK: &[&str] =
        &["NoSuchBucket", "NoSuchPublicAccessBlockConfiguration"];
    pub(super) const BUCKET_POLICY: &[&str] = &["NoSuchBucket", "NoSuchBucketPolicy"];
}

/// Builds the HTTPS URL for an S3 bucket subresource (`versioning`, `publicAccessBlock`,
/// `policyStatus`, or `policy`), using virtual-hosted style when the bucket name contains no
/// dots and path style otherwise so TLS certificate hostname validation succeeds.
///
/// Source: https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html
fn s3_subresource_url(bucket: &str, region: &str, subresource: &str) -> Result<Url, CallError> {
    if !sigv4::is_valid_aws_region(region) || !sigv4::is_valid_s3_bucket_name(bucket) {
        return Err(CallError::Unavailable);
    }
    let suffix = sigv4::dns_suffix(region);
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

/// Extracts a valid differing target Region from S3's `x-amz-bucket-region` response header on
/// HTTP 301 (`PermanentRedirect`), 307 (`TemporaryRedirect`), or 400 (`AuthorizationHeaderMalformed`
/// / wrong-Region SigV4).
///
/// Sources:
/// - https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingRouting.html
/// - https://docs.aws.amazon.com/AmazonS3/latest/API/ErrorResponses.html
fn extract_bucket_region_redirect(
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
    if candidate != current_region && sigv4::is_valid_aws_region(candidate) {
        Some(candidate.to_owned())
    } else {
        None
    }
}

/// Sends a SigV4-signed S3 `GET` for one bucket subresource with at most one Region redirect
/// (`x-amz-bucket-region`) and bounded throttling retries up to
/// [`sigv4::AWS_SDK_STANDARD_MAX_ATTEMPTS`].
async fn s3_get_subresource(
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
    let mut region = bucket_region
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| session.home_region())
        .to_owned();
    let mut redirected = false;
    let mut attempt: u32 = 0;

    loop {
        let url = s3_subresource_url(bucket, &region, subresource).map_err(|_| AwsHttpError {
            status: 0,
            code: None,
        })?;
        match sigv4::get_text_with_headers(session.http(), &url, &region, "s3", &creds).await {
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
                if err.classify() == CallError::Throttled
                    && attempt + 1 < sigv4::AWS_SDK_STANDARD_MAX_ATTEMPTS
                {
                    tokio::time::sleep(sigv4::retry_backoff(attempt)).await;
                    attempt += 1;
                    continue;
                }
                return Err(err);
            }
        }
    }
}

fn http_granted_or_not_found(err: &AwsHttpError, not_found: &[&str]) -> Result<(), CallError> {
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

fn xml_optional_text(xml: &str, tag: &str) -> Result<Option<String>, CallError> {
    let blocks = sigv4::xml_blocks(xml, tag).map_err(|()| CallError::Unavailable)?;
    if blocks.len() > 1 {
        return Err(CallError::Unavailable);
    }
    if blocks.is_empty() {
        return Ok(None);
    }
    Ok(sigv4::xml_first_text(xml, tag).filter(|value| !value.is_empty()))
}

fn parse_xml_bool(raw: &str) -> Result<bool, CallError> {
    if raw.eq_ignore_ascii_case("true") {
        Ok(true)
    } else if raw.eq_ignore_ascii_case("false") {
        Ok(false)
    } else {
        Err(CallError::Unavailable)
    }
}

fn xml_optional_bool(xml: &str, tag: &str) -> Result<bool, CallError> {
    let blocks = sigv4::xml_blocks(xml, tag).map_err(|()| CallError::Unavailable)?;
    if blocks.len() > 1 {
        return Err(CallError::Unavailable);
    }
    if blocks.is_empty() {
        return Ok(false);
    }
    let text = sigv4::xml_first_text(xml, tag).ok_or(CallError::Unavailable)?;
    parse_xml_bool(&text)
}

/// Parses an S3 `GetBucketVersioning` XML response.
///
/// Source: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketVersioning.html
fn parse_s3_bucket_versioning_xml(xml: &str) -> Result<S3BucketVersioning, CallError> {
    let blocks =
        sigv4::xml_blocks(xml, "VersioningConfiguration").map_err(|()| CallError::Unavailable)?;
    if blocks.len() != 1 {
        return Err(CallError::Unavailable);
    }
    let body = blocks[0];
    let status = xml_optional_text(body, "Status")?;
    let mfa_delete = xml_optional_text(body, "MfaDelete")?;
    Ok(S3BucketVersioning { status, mfa_delete })
}

/// Parses an S3 `GetPublicAccessBlock` XML response.
///
/// Source: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPublicAccessBlock.html
fn parse_s3_public_access_block_xml(xml: &str) -> Result<PublicAccessBlock, CallError> {
    let blocks = sigv4::xml_blocks(xml, "PublicAccessBlockConfiguration")
        .map_err(|()| CallError::Unavailable)?;
    if blocks.len() != 1 {
        return Err(CallError::Unavailable);
    }
    let body = blocks[0];
    Ok(PublicAccessBlock {
        block_public_acls: xml_optional_bool(body, "BlockPublicAcls")?,
        ignore_public_acls: xml_optional_bool(body, "IgnorePublicAcls")?,
        block_public_policy: xml_optional_bool(body, "BlockPublicPolicy")?,
        restrict_public_buckets: xml_optional_bool(body, "RestrictPublicBuckets")?,
    })
}

/// Parses an S3 `GetBucketPolicyStatus` XML response.
///
/// Source: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicyStatus.html
fn parse_s3_policy_status_xml(xml: &str) -> Result<bool, CallError> {
    let blocks = sigv4::xml_blocks(xml, "PolicyStatus").map_err(|()| CallError::Unavailable)?;
    if blocks.len() != 1 {
        return Err(CallError::Unavailable);
    }
    let body = blocks[0];
    let raw = xml_optional_text(body, "IsPublic")?.ok_or(CallError::Unavailable)?;
    parse_xml_bool(&raw)
}

/// Reads S3 `GetBucketVersioning` (`s3:GetBucketVersioning`) for `bucket`.
pub(super) async fn s3_bucket_versioning(
    session: &Session,
    bucket: &str,
    bucket_region: Option<&str>,
) -> Result<S3BucketVersioningRead, CallError> {
    match s3_get_subresource(session, bucket, bucket_region, "versioning").await {
        Ok(xml) => Ok(S3BucketVersioningRead::Configured(
            parse_s3_bucket_versioning_xml(&xml)?,
        )),
        Err(err) if err.code.as_deref() == Some("NoSuchBucket") => {
            Ok(S3BucketVersioningRead::BucketNotFound)
        }
        Err(err) => Err(err.classify()),
    }
}

/// Reads S3 `GetPublicAccessBlock` (`s3:GetBucketPublicAccessBlock`) for `bucket`.
pub(super) async fn s3_bucket_public_access_block(
    session: &Session,
    bucket: &str,
    bucket_region: Option<&str>,
) -> Result<S3BucketPublicAccessBlockRead, CallError> {
    match s3_get_subresource(session, bucket, bucket_region, "publicAccessBlock").await {
        Ok(xml) => Ok(S3BucketPublicAccessBlockRead::Configured(
            parse_s3_public_access_block_xml(&xml)?,
        )),
        Err(err) if err.code.as_deref() == Some("NoSuchPublicAccessBlockConfiguration") => {
            Ok(S3BucketPublicAccessBlockRead::NotConfigured)
        }
        Err(err) if err.code.as_deref() == Some("NoSuchBucket") => {
            Ok(S3BucketPublicAccessBlockRead::BucketNotFound)
        }
        Err(err) => Err(err.classify()),
    }
}

/// Reads S3 `GetBucketPolicyStatus` (`s3:GetBucketPolicyStatus`) for `bucket`.
pub(super) async fn s3_bucket_policy_status(
    session: &Session,
    bucket: &str,
    bucket_region: Option<&str>,
) -> Result<S3BucketPolicyStatusRead, CallError> {
    match s3_get_subresource(session, bucket, bucket_region, "policyStatus").await {
        Ok(xml) => Ok(S3BucketPolicyStatusRead::Status {
            is_public: parse_s3_policy_status_xml(&xml)?,
        }),
        Err(err) if err.code.as_deref() == Some("NoSuchBucketPolicy") => {
            Ok(S3BucketPolicyStatusRead::NoPolicy)
        }
        Err(err) if err.code.as_deref() == Some("NoSuchBucket") => {
            Ok(S3BucketPolicyStatusRead::BucketNotFound)
        }
        Err(err) => Err(err.classify()),
    }
}

/// Reads S3 `GetBucketPolicy` (`s3:GetBucketPolicy`) for `bucket`.
pub(super) async fn s3_bucket_policy(
    session: &Session,
    bucket: &str,
    bucket_region: Option<&str>,
) -> Result<S3BucketPolicyRead, CallError> {
    match s3_get_subresource(session, bucket, bucket_region, "policy").await {
        Ok(body) => {
            if body.trim().is_empty() {
                Err(CallError::Unavailable)
            } else {
                Ok(S3BucketPolicyRead::Policy(body))
            }
        }
        Err(err) if err.code.as_deref() == Some("NoSuchBucketPolicy") => {
            Ok(S3BucketPolicyRead::NoPolicy)
        }
        Err(err) if err.code.as_deref() == Some("NoSuchBucket") => {
            Ok(S3BucketPolicyRead::BucketNotFound)
        }
        Err(err) => Err(err.classify()),
    }
}

/// Harmless permission probe for `s3:GetBucketVersioning`.
pub(super) async fn probe_s3_bucket_versioning(
    session: &Session,
    region: &str,
) -> Result<(), CallError> {
    s3_get_subresource(session, PROBE_NAME, Some(region), "versioning")
        .await
        .map(drop)
        .or_else(|err| http_granted_or_not_found(&err, missing::BUCKET_VERSIONING))
}

/// Harmless permission probe for `s3:GetBucketPublicAccessBlock`.
pub(super) async fn probe_s3_bucket_public_access_block(
    session: &Session,
    region: &str,
) -> Result<(), CallError> {
    s3_get_subresource(session, PROBE_NAME, Some(region), "publicAccessBlock")
        .await
        .map(drop)
        .or_else(|err| http_granted_or_not_found(&err, missing::PUBLIC_ACCESS_BLOCK))
}

/// Harmless permission probe for `s3:GetBucketPolicyStatus`.
pub(super) async fn probe_s3_bucket_policy_status(
    session: &Session,
    region: &str,
) -> Result<(), CallError> {
    s3_get_subresource(session, PROBE_NAME, Some(region), "policyStatus")
        .await
        .map(drop)
        .or_else(|err| http_granted_or_not_found(&err, missing::BUCKET_POLICY))
}

/// Harmless permission probe for `s3:GetBucketPolicy`.
pub(super) async fn probe_s3_bucket_policy(
    session: &Session,
    region: &str,
) -> Result<(), CallError> {
    s3_get_subresource(session, PROBE_NAME, Some(region), "policy")
        .await
        .map(drop)
        .or_else(|err| http_granted_or_not_found(&err, missing::BUCKET_POLICY))
}

#[cfg(test)]
mod tests {
    use reqwest::header::{HeaderMap, HeaderValue};

    use super::{
        extract_bucket_region_redirect, http_granted_or_not_found, missing,
        parse_s3_bucket_versioning_xml, parse_s3_policy_status_xml,
        parse_s3_public_access_block_xml, s3_subresource_url,
    };
    use crate::aws_connector::{
        sdk::sigv4::AwsHttpError,
        source::{CallError, PublicAccessBlock, S3BucketVersioning},
    };

    #[test]
    fn s3_subresource_url_uses_virtual_host_or_path_style_and_rejects_invalid_inputs() {
        let vh = s3_subresource_url("northwind-cloudtrail-logs", "us-east-1", "versioning")
            .expect("valid virtual-hosted bucket URL");
        assert_eq!(
            vh.as_str(),
            "https://northwind-cloudtrail-logs.s3.us-east-1.amazonaws.com/?versioning"
        );

        let dotted = s3_subresource_url("logs.northwind.example", "ap-southeast-2", "policyStatus")
            .expect("valid path-style bucket URL");
        assert_eq!(
            dotted.as_str(),
            "https://s3.ap-southeast-2.amazonaws.com/logs.northwind.example?policyStatus"
        );

        let cn = s3_subresource_url("audit-bucket", "cn-northwest-1", "policy")
            .expect("valid China partition URL");
        assert_eq!(
            cn.as_str(),
            "https://audit-bucket.s3.cn-northwest-1.amazonaws.com.cn/?policy"
        );

        assert_eq!(
            s3_subresource_url("bad..bucket", "us-east-1", "versioning"),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            s3_subresource_url("valid-bucket", "not a region", "versioning"),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn bucket_region_redirect_accepts_documented_statuses_and_valid_regions_only() {
        let mut headers = HeaderMap::new();
        headers.insert("x-amz-bucket-region", HeaderValue::from_static("eu-west-1"));

        let err_301 = AwsHttpError {
            status: 301,
            code: Some("PermanentRedirect".to_owned()),
        };
        assert_eq!(
            extract_bucket_region_redirect(&err_301, &headers, "us-east-1"),
            Some("eu-west-1".to_owned())
        );

        let err_400 = AwsHttpError {
            status: 400,
            code: Some("AuthorizationHeaderMalformed".to_owned()),
        };
        assert_eq!(
            extract_bucket_region_redirect(&err_400, &headers, "us-east-1"),
            Some("eu-west-1".to_owned())
        );

        // Same region does not redirect.
        assert_eq!(
            extract_bucket_region_redirect(&err_301, &headers, "eu-west-1"),
            None
        );

        // 403 AccessDenied does not redirect.
        let err_403 = AwsHttpError {
            status: 403,
            code: Some("AccessDenied".to_owned()),
        };
        assert_eq!(
            extract_bucket_region_redirect(&err_403, &headers, "us-east-1"),
            None
        );

        // Invalid region header is rejected.
        let mut bad_headers = HeaderMap::new();
        bad_headers.insert(
            "x-amz-bucket-region",
            HeaderValue::from_static("evil.example.com"),
        );
        assert_eq!(
            extract_bucket_region_redirect(&err_301, &bad_headers, "us-east-1"),
            None
        );
    }

    #[test]
    fn versioning_xml_parser_handles_enabled_suspended_unversioned_and_malformed() {
        let enabled = r#"<?xml version="1.0" encoding="UTF-8"?>
<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Status>Enabled</Status>
  <MfaDelete>Enabled</MfaDelete>
</VersioningConfiguration>"#;
        assert_eq!(
            parse_s3_bucket_versioning_xml(enabled),
            Ok(S3BucketVersioning {
                status: Some("Enabled".to_owned()),
                mfa_delete: Some("Enabled".to_owned()),
            })
        );

        let unversioned = r#"<?xml version="1.0" encoding="UTF-8"?>
<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>"#;
        assert_eq!(
            parse_s3_bucket_versioning_xml(unversioned),
            Ok(S3BucketVersioning {
                status: None,
                mfa_delete: None,
            })
        );

        let suspended =
            r#"<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>"#;
        assert_eq!(
            parse_s3_bucket_versioning_xml(suspended),
            Ok(S3BucketVersioning {
                status: Some("Suspended".to_owned()),
                mfa_delete: None,
            })
        );

        assert_eq!(
            parse_s3_bucket_versioning_xml("<Other/>"),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            parse_s3_bucket_versioning_xml("<VersioningConfiguration><Status>Enabled"),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn public_access_block_xml_parser_validates_all_four_flags() {
        let full = r#"<PublicAccessBlockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <BlockPublicAcls>true</BlockPublicAcls>
  <IgnorePublicAcls>true</IgnorePublicAcls>
  <BlockPublicPolicy>true</BlockPublicPolicy>
  <RestrictPublicBuckets>true</RestrictPublicBuckets>
</PublicAccessBlockConfiguration>"#;
        assert_eq!(
            parse_s3_public_access_block_xml(full),
            Ok(PublicAccessBlock {
                block_public_acls: true,
                ignore_public_acls: true,
                block_public_policy: true,
                restrict_public_buckets: true,
            })
        );

        let partial = r#"<PublicAccessBlockConfiguration>
  <BlockPublicAcls>true</BlockPublicAcls>
  <BlockPublicPolicy>false</BlockPublicPolicy>
</PublicAccessBlockConfiguration>"#;
        assert_eq!(
            parse_s3_public_access_block_xml(partial),
            Ok(PublicAccessBlock {
                block_public_acls: true,
                ignore_public_acls: false,
                block_public_policy: false,
                restrict_public_buckets: false,
            })
        );

        let bad_bool = r#"<PublicAccessBlockConfiguration>
  <BlockPublicAcls>yes</BlockPublicAcls>
</PublicAccessBlockConfiguration>"#;
        assert_eq!(
            parse_s3_public_access_block_xml(bad_bool),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            parse_s3_public_access_block_xml("<WrongRoot/>"),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn policy_status_xml_parser_requires_valid_boolean() {
        let private_xml = r#"<PolicyStatus xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsPublic>false</IsPublic></PolicyStatus>"#;
        assert_eq!(parse_s3_policy_status_xml(private_xml), Ok(false));

        let public_xml = r#"<PolicyStatus><IsPublic>TRUE</IsPublic></PolicyStatus>"#;
        assert_eq!(parse_s3_policy_status_xml(public_xml), Ok(true));

        assert_eq!(
            parse_s3_policy_status_xml("<PolicyStatus/>"),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            parse_s3_policy_status_xml("<PolicyStatus><IsPublic>maybe</IsPublic></PolicyStatus>"),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn probe_error_classification_accepts_only_documented_not_found_codes() {
        assert_eq!(
            http_granted_or_not_found(
                &AwsHttpError {
                    status: 404,
                    code: Some("NoSuchBucket".to_owned()),
                },
                missing::BUCKET_VERSIONING,
            ),
            Ok(())
        );
        assert_eq!(
            http_granted_or_not_found(
                &AwsHttpError {
                    status: 404,
                    code: Some("NoSuchPublicAccessBlockConfiguration".to_owned()),
                },
                missing::PUBLIC_ACCESS_BLOCK,
            ),
            Ok(())
        );
        assert_eq!(
            http_granted_or_not_found(
                &AwsHttpError {
                    status: 404,
                    code: Some("NoSuchBucketPolicy".to_owned()),
                },
                missing::BUCKET_POLICY,
            ),
            Ok(())
        );
        // AccessDenied -> Denied
        assert_eq!(
            http_granted_or_not_found(
                &AwsHttpError {
                    status: 403,
                    code: Some("AccessDenied".to_owned()),
                },
                missing::BUCKET_POLICY,
            ),
            Err(CallError::Denied)
        );
        // ExpiredToken -> Unavailable (never Denied, never granted)
        assert_eq!(
            http_granted_or_not_found(
                &AwsHttpError {
                    status: 400,
                    code: Some("ExpiredToken".to_owned()),
                },
                missing::BUCKET_POLICY,
            ),
            Err(CallError::Unavailable)
        );
        // Unknown 404 code -> Unavailable (never granted)
        assert_eq!(
            http_granted_or_not_found(
                &AwsHttpError {
                    status: 404,
                    code: Some("SomeUnknownCode".to_owned()),
                },
                missing::BUCKET_POLICY,
            ),
            Err(CallError::Unavailable)
        );
        // SlowDown / 429 -> Throttled
        assert_eq!(
            http_granted_or_not_found(
                &AwsHttpError {
                    status: 503,
                    code: Some("SlowDown".to_owned()),
                },
                missing::BUCKET_POLICY,
            ),
            Err(CallError::Throttled)
        );
    }
}
