//! Live S3 REST-XML SigV4 reads and permission probes for CloudTrail log-bucket protection
//! (`aws-cloudtrail-log-protection`) and S3 public bucket checks (`aws-s3-buckets-not-public`):
//! - `s3:GetBucketVersioning` (`GET /?versioning`)
//! - `s3:GetBucketPublicAccessBlock` (`GET /?publicAccessBlock`)
//! - `s3:GetBucketPolicyStatus` (`GET /?policyStatus`)
//! - `s3:GetBucketPolicy` (`GET /?policy`)
//! - `s3:GetBucketAcl` (`GET /?acl`)
//!
//! Delegates S3 bucket-region redirect handling (`x-amz-bucket-region` on HTTP 301/307/400, max
//! one hop) and AWS SDK standard retries (`AWS_SDK_STANDARD_MAX_ATTEMPTS = 3`) to
//! [`super::sigv4::s3_get_subresource`], and never leaks credentials or treats expired tokens or
//! unknown error codes as granted permissions.

use super::{PROBE_NAME, Session, sigv4, xml};
use crate::aws_connector::source::{
    CallError, PublicAccessBlock, S3BucketAclGrant, S3BucketAclRead, S3BucketPolicyRead,
    S3BucketPolicyStatusRead, S3BucketPublicAccessBlockRead, S3BucketVersioning,
    S3BucketVersioningRead,
};

/// Documented S3 not-found error codes accepted by permission probes of [`PROBE_NAME`].
///
/// Sources:
/// - https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketVersioning.html
/// - https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPublicAccessBlock.html
/// - https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicyStatus.html
/// - https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicy.html
/// - https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketAcl.html
mod missing {
    pub(super) const BUCKET_VERSIONING: &[&str] = &["NoSuchBucket"];
    pub(super) const PUBLIC_ACCESS_BLOCK: &[&str] =
        &["NoSuchBucket", "NoSuchPublicAccessBlockConfiguration"];
    pub(super) const BUCKET_POLICY: &[&str] = &["NoSuchBucket", "NoSuchBucketPolicy"];
    pub(super) const BUCKET_ACL: &[&str] = &["NoSuchBucket"];
}

fn xml_optional_bool(xml_body: &str, tag: &str) -> Result<bool, CallError> {
    let children = xml::direct_children(xml_body, tag).map_err(|()| CallError::Unavailable)?;
    if children.len() > 1 {
        return Err(CallError::Unavailable);
    }
    let Some(first) = children.first() else {
        return Ok(false);
    };
    let Some(inner) = first else {
        return Err(CallError::Unavailable);
    };
    let text = xml::leaf_text(inner).map_err(|()| CallError::Unavailable)?;
    xml::parse_bool_ascii_case(text.trim()).map_err(|()| CallError::Unavailable)
}

/// Parses an S3 `GetBucketVersioning` XML response.
///
/// Source: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketVersioning.html
fn parse_s3_bucket_versioning_xml(xml_body: &str) -> Result<S3BucketVersioning, CallError> {
    let Some(body) = xml::single_direct_child(xml_body, "VersioningConfiguration")
        .map_err(|()| CallError::Unavailable)?
    else {
        return Ok(S3BucketVersioning {
            status: None,
            mfa_delete: None,
        });
    };
    let status = xml::unique_direct_text(body, "Status").map_err(|()| CallError::Unavailable)?;
    let mfa_delete =
        xml::unique_direct_text(body, "MfaDelete").map_err(|()| CallError::Unavailable)?;
    Ok(S3BucketVersioning { status, mfa_delete })
}

/// Parses an S3 `GetPublicAccessBlock` XML response.
///
/// Source: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPublicAccessBlock.html
fn parse_s3_public_access_block_xml(xml_body: &str) -> Result<PublicAccessBlock, CallError> {
    let Some(body) = xml::single_direct_child(xml_body, "PublicAccessBlockConfiguration")
        .map_err(|()| CallError::Unavailable)?
    else {
        return Ok(PublicAccessBlock {
            block_public_acls: false,
            ignore_public_acls: false,
            block_public_policy: false,
            restrict_public_buckets: false,
        });
    };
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
fn parse_s3_policy_status_xml(xml_body: &str) -> Result<bool, CallError> {
    let Some(body) =
        xml::single_direct_child(xml_body, "PolicyStatus").map_err(|()| CallError::Unavailable)?
    else {
        return Err(CallError::Unavailable);
    };
    let raw = xml::unique_direct_text(body, "IsPublic")
        .map_err(|()| CallError::Unavailable)?
        .ok_or(CallError::Unavailable)?;
    xml::parse_bool_ascii_case(&raw).map_err(|()| CallError::Unavailable)
}

/// Parses an S3 `GetBucketAcl` XML response (`AccessControlPolicy/AccessControlList/Grant`).
///
/// Source: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketAcl.html
fn parse_s3_bucket_acl_xml(xml_body: &str) -> Result<Vec<S3BucketAclGrant>, CallError> {
    let Some(policy) = xml::single_direct_child(xml_body, "AccessControlPolicy")
        .map_err(|()| CallError::Unavailable)?
    else {
        return Err(CallError::Unavailable);
    };
    let acl_lists =
        xml::direct_children(policy, "AccessControlList").map_err(|()| CallError::Unavailable)?;
    if acl_lists.len() > 1 {
        return Err(CallError::Unavailable);
    }
    let Some(Some(acl_body)) = acl_lists.first() else {
        return Ok(Vec::new());
    };
    let grant_nodes =
        xml::direct_children(acl_body, "Grant").map_err(|()| CallError::Unavailable)?;
    let mut grants = Vec::with_capacity(grant_nodes.len());
    for grant in grant_nodes {
        let Some(grant_body) = grant else {
            return Err(CallError::Unavailable);
        };
        let grantee =
            xml::single_direct_child(grant_body, "Grantee").map_err(|()| CallError::Unavailable)?;
        let grantee_uri = match grantee {
            Some(grantee_body) => {
                xml::unique_direct_text(grantee_body, "URI").map_err(|()| CallError::Unavailable)?
            }
            None => None,
        };
        let permission = xml::unique_direct_text(grant_body, "Permission")
            .map_err(|()| CallError::Unavailable)?;
        grants.push(S3BucketAclGrant {
            grantee_uri,
            permission,
        });
    }
    Ok(grants)
}

/// Reads S3 `GetBucketVersioning` (`s3:GetBucketVersioning`) for `bucket`.
pub(super) async fn s3_bucket_versioning(
    session: &Session,
    bucket: &str,
    bucket_region: Option<&str>,
) -> Result<S3BucketVersioningRead, CallError> {
    match sigv4::s3_get_subresource(session, bucket, bucket_region, "versioning").await {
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
    match sigv4::s3_get_subresource(session, bucket, bucket_region, "publicAccessBlock").await {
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
    match sigv4::s3_get_subresource(session, bucket, bucket_region, "policyStatus").await {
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
    match sigv4::s3_get_subresource(session, bucket, bucket_region, "policy").await {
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

/// Reads S3 `GetBucketAcl` (`s3:GetBucketAcl`) for `bucket`.
pub(super) async fn s3_bucket_acl(
    session: &Session,
    bucket: &str,
    bucket_region: Option<&str>,
) -> Result<S3BucketAclRead, CallError> {
    match sigv4::s3_get_subresource(session, bucket, bucket_region, "acl").await {
        Ok(xml) => Ok(S3BucketAclRead::Grants(parse_s3_bucket_acl_xml(&xml)?)),
        Err(err) if err.code.as_deref() == Some("NoSuchBucket") => {
            Ok(S3BucketAclRead::BucketNotFound)
        }
        Err(err) => Err(err.classify()),
    }
}

/// Harmless permission probe for `s3:GetBucketVersioning`.
pub(super) async fn probe_s3_bucket_versioning(
    session: &Session,
    region: &str,
) -> Result<(), CallError> {
    sigv4::s3_get_subresource(session, PROBE_NAME, Some(region), "versioning")
        .await
        .map(drop)
        .or_else(|err| sigv4::http_granted_or_not_found(&err, missing::BUCKET_VERSIONING))
}

/// Harmless permission probe for `s3:GetBucketPublicAccessBlock`.
pub(super) async fn probe_s3_bucket_public_access_block(
    session: &Session,
    region: &str,
) -> Result<(), CallError> {
    sigv4::s3_get_subresource(session, PROBE_NAME, Some(region), "publicAccessBlock")
        .await
        .map(drop)
        .or_else(|err| sigv4::http_granted_or_not_found(&err, missing::PUBLIC_ACCESS_BLOCK))
}

/// Harmless permission probe for `s3:GetBucketPolicyStatus`.
pub(super) async fn probe_s3_bucket_policy_status(
    session: &Session,
    region: &str,
) -> Result<(), CallError> {
    sigv4::s3_get_subresource(session, PROBE_NAME, Some(region), "policyStatus")
        .await
        .map(drop)
        .or_else(|err| sigv4::http_granted_or_not_found(&err, missing::BUCKET_POLICY))
}

/// Harmless permission probe for `s3:GetBucketPolicy`.
pub(super) async fn probe_s3_bucket_policy(
    session: &Session,
    region: &str,
) -> Result<(), CallError> {
    sigv4::s3_get_subresource(session, PROBE_NAME, Some(region), "policy")
        .await
        .map(drop)
        .or_else(|err| sigv4::http_granted_or_not_found(&err, missing::BUCKET_POLICY))
}

/// Harmless permission probe for `s3:GetBucketAcl`.
pub(super) async fn probe_s3_bucket_acl(session: &Session, region: &str) -> Result<(), CallError> {
    sigv4::s3_get_subresource(session, PROBE_NAME, Some(region), "acl")
        .await
        .map(drop)
        .or_else(|err| sigv4::http_granted_or_not_found(&err, missing::BUCKET_ACL))
}

#[cfg(test)]
mod tests {
    use reqwest::header::{HeaderMap, HeaderValue};

    use super::{
        missing, parse_s3_bucket_acl_xml, parse_s3_bucket_versioning_xml,
        parse_s3_policy_status_xml, parse_s3_public_access_block_xml,
    };
    use crate::aws_connector::{
        sdk::sigv4::{
            AwsHttpError, extract_bucket_region_redirect, http_granted_or_not_found,
            s3_subresource_url,
        },
        source::{CallError, PublicAccessBlock, S3BucketAclGrant, S3BucketVersioning},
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
        assert_eq!(
            http_granted_or_not_found(
                &AwsHttpError {
                    status: 404,
                    code: Some("NoSuchBucket".to_owned()),
                },
                missing::BUCKET_ACL,
            ),
            Ok(())
        );
    }

    #[test]
    fn bucket_acl_xml_parser_extracts_group_grants_and_rejects_malformed() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Owner>
    <ID>canonical-owner-id</ID>
  </Owner>
  <AccessControlList>
    <Grant>
      <Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser">
        <ID>canonical-owner-id</ID>
      </Grantee>
      <Permission>FULL_CONTROL</Permission>
    </Grant>
    <Grant>
      <Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group">
        <URI>http://acs.amazonaws.com/groups/global/AllUsers</URI>
      </Grantee>
      <Permission>READ</Permission>
    </Grant>
    <Grant>
      <Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group">
        <URI>http://acs.amazonaws.com/groups/s3/LogDelivery</URI>
      </Grantee>
      <Permission>WRITE</Permission>
    </Grant>
  </AccessControlList>
</AccessControlPolicy>"#;
        assert_eq!(
            parse_s3_bucket_acl_xml(xml),
            Ok(vec![
                S3BucketAclGrant {
                    grantee_uri: None,
                    permission: Some("FULL_CONTROL".to_owned()),
                },
                S3BucketAclGrant {
                    grantee_uri: Some("http://acs.amazonaws.com/groups/global/AllUsers".to_owned()),
                    permission: Some("READ".to_owned()),
                },
                S3BucketAclGrant {
                    grantee_uri: Some("http://acs.amazonaws.com/groups/s3/LogDelivery".to_owned()),
                    permission: Some("WRITE".to_owned()),
                },
            ])
        );
        assert_eq!(
            parse_s3_bucket_acl_xml(
                "<AccessControlPolicy><AccessControlList/></AccessControlPolicy>"
            ),
            Ok(Vec::new())
        );
        assert_eq!(
            parse_s3_bucket_acl_xml("<WrongRoot/>"),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            parse_s3_bucket_acl_xml(
                "<AccessControlPolicy><AccessControlList><Grant/></AccessControlList></AccessControlPolicy>"
            ),
            Err(CallError::Unavailable)
        );
    }
}
