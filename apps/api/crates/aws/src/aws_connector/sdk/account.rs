//! Live AWS Account Management `GetAlternateContact` (`POST /getAlternateContact`) client and
//! permission probe (`account:GetAlternateContact`), reusing [`super::sigv4`].
//!
//! References:
//! - https://docs.aws.amazon.com/accounts/latest/APIReference/API_GetAlternateContact.html
//! - https://docs.aws.amazon.com/accounts/latest/APIReference/API_AlternateContact.html
//! - https://docs.aws.amazon.com/general/latest/gr/account-management.html
//! - https://docs.aws.amazon.com/sdkref/latest/guide/feature-retry-behavior.html

use std::{future::Future, time::Duration};

use serde_json::{Map, Value, json};
use url::Url;

use super::{
    Session,
    sigv4::{self, AWS_SDK_STANDARD_MAX_ATTEMPTS, AwsHttpError, JsonPost},
};
use crate::aws_connector::source::{CallError, SecurityAlternateContact};

/// AWS Account Management SigV4 signing service name.
const ACCOUNT_SERVICE: &str = "account";
/// REST-JSON operation path for `account:GetAlternateContact`.
const GET_ALTERNATE_CONTACT_PATH: &str = "/getAlternateContact";
/// Alternate contact type read by `aws-account-security-contact`.
const SECURITY_CONTACT_TYPE: &str = "SECURITY";

/// Resolves the partition-aware AWS Account Management global endpoint and SigV4 signing region
/// from the session's home Region.
///
/// AWS Account Management is a global service hosted in `us-east-1` (commercial), `us-gov-west-1`
/// (GovCloud), and `cn-northwest-1` (China).
/// Source: https://docs.aws.amazon.com/general/latest/gr/account-management.html
fn account_endpoint(home_region: &str) -> Result<(&str, Url), CallError> {
    let (signing_region, host) = if home_region.starts_with("us-gov-") {
        (
            "us-gov-west-1",
            "account.us-gov-west-1.amazonaws.com".to_owned(),
        )
    } else if home_region.starts_with("cn-") {
        (
            "cn-northwest-1",
            "account.cn-northwest-1.amazonaws.com.cn".to_owned(),
        )
    } else if home_region.starts_with("us-iso-")
        || home_region.starts_with("us-isob-")
        || home_region.starts_with("eu-isoe-")
        || home_region.starts_with("us-isof-")
    {
        if !sigv4::is_valid_aws_region(home_region) {
            return Err(CallError::Unavailable);
        }
        (
            home_region,
            format!("account.{home_region}.{}", sigv4::dns_suffix(home_region)),
        )
    } else {
        ("us-east-1", "account.us-east-1.amazonaws.com".to_owned())
    };
    let url = Url::parse(&format!("https://{host}{GET_ALTERNATE_CONTACT_PATH}"))
        .map_err(|_| CallError::Unavailable)?;
    Ok((signing_region, url))
}

/// Request body for `POST /getAlternateContact` querying the caller's own `SECURITY` alternate
/// contact. Explicitly omits `AccountId`, as AWS documents that calling on the caller's own
/// account (including an Organizations management account) must omit `AccountId`.
fn get_alternate_contact_payload() -> Value {
    json!({ "AlternateContactType": SECURITY_CONTACT_TYPE })
}

/// Extracts an optional trimmed non-empty string field from a JSON object.
/// Rejects non-string JSON types (such as numbers or booleans) as malformed.
fn optional_trimmed_field(
    obj: &Map<String, Value>,
    key: &str,
) -> Result<Option<String>, CallError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
        Some(_) => Err(CallError::Unavailable),
    }
}

/// Parses an HTTP 200 `GetAlternateContact` JSON response into [`SecurityAlternateContact`].
///
/// Raw `Name` and `PhoneNumber` values are intentionally discarded immediately after checking
/// non-emptiness so personal phone numbers can never leak into logs, errors, or receipts.
fn parse_security_alternate_contact(body: &Value) -> Result<SecurityAlternateContact, CallError> {
    let contact = body
        .get("AlternateContact")
        .and_then(Value::as_object)
        .ok_or(CallError::Unavailable)?;
    let contact_type = optional_trimmed_field(contact, "AlternateContactType")?;
    let email_address = optional_trimmed_field(contact, "EmailAddress")?;
    let title = optional_trimmed_field(contact, "Title")?;
    let name_present = optional_trimmed_field(contact, "Name")?.is_some();
    let phone_number_present = optional_trimmed_field(contact, "PhoneNumber")?.is_some();
    Ok(SecurityAlternateContact {
        contact_type,
        email_address,
        title,
        name_present,
        phone_number_present,
    })
}

/// True only when AWS explicitly reports HTTP 404 `ResourceNotFoundException` (no `SECURITY`
/// alternate contact configured on the account).
fn is_contact_not_found(err: &AwsHttpError) -> bool {
    err.status == 404 && err.code.as_deref() == Some("ResourceNotFoundException")
}

/// True for transient throttling (HTTP 429 / `TooManyRequestsException`) and server-side errors
/// (HTTP 5xx / `InternalServerException`) eligible for AWS SDK standard retry mode.
fn is_retryable_http_error(err: &AwsHttpError) -> bool {
    err.classify() == CallError::Throttled
        || err.status >= 500
        || err.code.as_deref() == Some("InternalServerException")
}

/// Runs `GetAlternateContact` with bounded AWS SDK standard retries (`max_attempts = 3`,
/// exponential backoff with full jitter) on transient 429/5xx errors only.
async fn execute_with_retry<F, Fut, S, SFut>(
    mut call: F,
    mut sleep: S,
) -> Result<Option<SecurityAlternateContact>, CallError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Value, AwsHttpError>>,
    S: FnMut(Duration) -> SFut,
    SFut: Future<Output = ()>,
{
    let mut last_error = CallError::Unavailable;
    for attempt in 0..AWS_SDK_STANDARD_MAX_ATTEMPTS {
        match call().await {
            Ok(body) => return parse_security_alternate_contact(&body).map(Some),
            Err(err) if is_contact_not_found(&err) => return Ok(None),
            Err(err) => {
                last_error = err.classify();
                if is_retryable_http_error(&err)
                    && attempt.saturating_add(1) < AWS_SDK_STANDARD_MAX_ATTEMPTS
                {
                    sleep(sigv4::retry_backoff(attempt)).await;
                    continue;
                }
                return Err(last_error);
            }
        }
    }
    Err(last_error)
}

/// Reads the connected AWS account's `SECURITY` alternate contact (`account:GetAlternateContact`).
/// Returns `Ok(None)` when AWS answers HTTP 404 `ResourceNotFoundException`.
pub(super) async fn security_alternate_contact(
    session: &Session,
) -> Result<Option<SecurityAlternateContact>, CallError> {
    let (signing_region, url) = account_endpoint(session.home_region())?;
    let creds = session.signing_credentials().await?;
    let payload = get_alternate_contact_payload();
    let request = JsonPost {
        url: &url,
        region: signing_region,
        service: ACCOUNT_SERVICE,
        content_type: "application/json",
        amz_target: None,
    };
    execute_with_retry(
        || sigv4::post_json(session.http(), &request, &payload, &creds),
        tokio::time::sleep,
    )
    .await
}

/// Probes `account:GetAlternateContact` for **Verify connection**.
///
/// Both HTTP 200 (contact exists) and HTTP 404 `ResourceNotFoundException` (no `SECURITY` contact
/// configured yet) prove the permission is granted. `AccessDeniedException` reports missing
/// permission; expired credentials, throttling, server errors, and unknown codes never grant it.
pub(super) async fn probe_security_alternate_contact(session: &Session) -> Result<(), CallError> {
    security_alternate_contact(session).await.map(drop)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use serde_json::json;

    use super::{
        AWS_SDK_STANDARD_MAX_ATTEMPTS, AwsHttpError, account_endpoint, execute_with_retry,
        get_alternate_contact_payload, parse_security_alternate_contact,
    };
    use crate::aws_connector::source::{CallError, SecurityAlternateContact};

    #[test]
    fn request_payload_omits_account_id_and_targets_security_contact() {
        let payload = get_alternate_contact_payload();
        assert_eq!(payload, json!({ "AlternateContactType": "SECURITY" }));
        assert!(payload.get("AccountId").is_none());
    }

    #[test]
    fn endpoint_routes_commercial_govcloud_china_and_iso_partitions() {
        for commercial in ["us-east-1", "eu-west-1", "ap-southeast-2"] {
            let (region, url) = account_endpoint(commercial).unwrap();
            assert_eq!(region, "us-east-1", "{commercial}");
            assert_eq!(
                url.as_str(),
                "https://account.us-east-1.amazonaws.com/getAlternateContact"
            );
        }
        for gov in ["us-gov-west-1", "us-gov-east-1"] {
            let (region, url) = account_endpoint(gov).unwrap();
            assert_eq!(region, "us-gov-west-1", "{gov}");
            assert_eq!(
                url.as_str(),
                "https://account.us-gov-west-1.amazonaws.com/getAlternateContact"
            );
        }
        for china in ["cn-north-1", "cn-northwest-1"] {
            let (region, url) = account_endpoint(china).unwrap();
            assert_eq!(region, "cn-northwest-1", "{china}");
            assert_eq!(
                url.as_str(),
                "https://account.cn-northwest-1.amazonaws.com.cn/getAlternateContact"
            );
        }
        let (iso_region, iso_url) = account_endpoint("us-iso-east-1").unwrap();
        assert_eq!(iso_region, "us-iso-east-1");
        assert_eq!(
            iso_url.as_str(),
            "https://account.us-iso-east-1.c2s.ic.gov/getAlternateContact"
        );
        assert_eq!(
            account_endpoint("us-iso-east-1.evil.example"),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn parser_extracts_contact_metadata_without_retaining_phone_number_or_name() {
        let body = json!({
            "AlternateContact": {
                "AlternateContactType": " SECURITY ",
                "EmailAddress": "  CISO@Example.COM ",
                "Name": "Jane Confidential CISO",
                "PhoneNumber": "+61-400-555-123",
                "Title": " Chief Information Security Officer "
            }
        });
        let parsed = parse_security_alternate_contact(&body).unwrap();
        assert_eq!(
            parsed,
            SecurityAlternateContact {
                contact_type: Some("SECURITY".to_owned()),
                email_address: Some("CISO@Example.COM".to_owned()),
                title: Some("Chief Information Security Officer".to_owned()),
                name_present: true,
                phone_number_present: true,
            }
        );
        // Personal phone number and personal name must never survive into debug output.
        let debug = format!("{parsed:?}");
        assert!(!debug.contains("+61-400-555-123"), "{debug}");
        assert!(!debug.contains("400-555-123"), "{debug}");
        assert!(!debug.contains("Jane Confidential"), "{debug}");

        // Blank / whitespace-only fields decode as absent so the rule evaluates them as failed.
        let blank = parse_security_alternate_contact(&json!({
            "AlternateContact": {
                "AlternateContactType": "SECURITY",
                "EmailAddress": "   ",
                "Name": "",
                "PhoneNumber": " \t ",
                "Title": ""
            }
        }))
        .unwrap();
        assert_eq!(
            blank,
            SecurityAlternateContact {
                contact_type: Some("SECURITY".to_owned()),
                email_address: None,
                title: None,
                name_present: false,
                phone_number_present: false,
            }
        );

        // Missing AlternateContact wrapper or non-string field is malformed -> Unavailable.
        assert_eq!(
            parse_security_alternate_contact(&json!({})),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            parse_security_alternate_contact(&json!({
                "AlternateContact": { "EmailAddress": 42 }
            })),
            Err(CallError::Unavailable)
        );
    }

    #[tokio::test]
    async fn retry_and_error_classification_respect_404_403_429_500_and_expired_credentials() {
        // HTTP 404 ResourceNotFoundException -> Ok(None) immediately with zero retries.
        let mut attempts = 0usize;
        let mut sleeps = 0usize;
        let not_found = execute_with_retry(
            || {
                attempts += 1;
                async {
                    Err(AwsHttpError {
                        status: 404,
                        code: Some("ResourceNotFoundException".to_owned()),
                    })
                }
            },
            |_| {
                sleeps += 1;
                async {}
            },
        )
        .await;
        assert_eq!(not_found, Ok(None));
        assert_eq!(attempts, 1);
        assert_eq!(sleeps, 0);

        // HTTP 404 with an unknown or missing code never masquerades as ResourceNotFoundException.
        let unknown_404 = execute_with_retry(
            || async {
                Err(AwsHttpError {
                    status: 404,
                    code: None,
                })
            },
            |_| async {},
        )
        .await;
        assert_eq!(unknown_404, Err(CallError::Unavailable));

        // HTTP 403 AccessDeniedException -> Denied without retries.
        let mut denied_attempts = 0usize;
        let denied = execute_with_retry(
            || {
                denied_attempts += 1;
                async {
                    Err(AwsHttpError {
                        status: 403,
                        code: Some("AccessDeniedException".to_owned()),
                    })
                }
            },
            |_| async {},
        )
        .await;
        assert_eq!(denied, Err(CallError::Denied));
        assert_eq!(denied_attempts, 1);

        // Expired credentials / signing errors -> Unavailable (never Denied), without retries.
        for code in [
            "ExpiredToken",
            "ExpiredTokenException",
            "RequestExpired",
            "SignatureDoesNotMatch",
        ] {
            let err = execute_with_retry(
                || async {
                    Err(AwsHttpError {
                        status: 403,
                        code: Some(code.to_owned()),
                    })
                },
                |_| async {},
            )
            .await;
            assert_eq!(err, Err(CallError::Unavailable), "{code}");
        }

        // HTTP 429 TooManyRequestsException past retry budget -> Throttled after 3 attempts.
        let mut throttled_attempts = 0usize;
        let mut throttled_sleeps = 0usize;
        let throttled = execute_with_retry(
            || {
                throttled_attempts += 1;
                async {
                    Err(AwsHttpError {
                        status: 429,
                        code: Some("TooManyRequestsException".to_owned()),
                    })
                }
            },
            |_| {
                throttled_sleeps += 1;
                async {}
            },
        )
        .await;
        assert_eq!(throttled, Err(CallError::Throttled));
        assert_eq!(throttled_attempts, AWS_SDK_STANDARD_MAX_ATTEMPTS as usize);
        assert_eq!(
            throttled_sleeps,
            (AWS_SDK_STANDARD_MAX_ATTEMPTS - 1) as usize
        );

        // HTTP 500 InternalServerException past retry budget -> Unavailable after 3 attempts.
        let mut server_attempts = 0usize;
        let mut server_sleeps = 0usize;
        let server_err = execute_with_retry(
            || {
                server_attempts += 1;
                async {
                    Err(AwsHttpError {
                        status: 500,
                        code: Some("InternalServerException".to_owned()),
                    })
                }
            },
            |_| {
                server_sleeps += 1;
                async {}
            },
        )
        .await;
        assert_eq!(server_err, Err(CallError::Unavailable));
        assert_eq!(server_attempts, AWS_SDK_STANDARD_MAX_ATTEMPTS as usize);
        assert_eq!(server_sleeps, (AWS_SDK_STANDARD_MAX_ATTEMPTS - 1) as usize);

        // Transient 429 then 500 then 200 succeeds within the 3-attempt budget.
        let mut sequence = VecDeque::from(vec![
            Err(AwsHttpError {
                status: 429,
                code: Some("TooManyRequestsException".to_owned()),
            }),
            Err(AwsHttpError {
                status: 500,
                code: Some("InternalServerException".to_owned()),
            }),
            Ok(json!({
                "AlternateContact": {
                    "AlternateContactType": "SECURITY",
                    "EmailAddress": "secops@example.com",
                    "Name": "SecOps",
                    "PhoneNumber": "+1-555-0100",
                    "Title": "Security Operations"
                }
            })),
        ]);
        let mut retry_attempts = 0usize;
        let mut retry_sleeps = 0usize;
        let recovered = execute_with_retry(
            || {
                retry_attempts += 1;
                let next = sequence.pop_front().expect("next scripted response");
                async move { next }
            },
            |_| {
                retry_sleeps += 1;
                async {}
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(retry_attempts, 3);
        assert_eq!(retry_sleeps, 2);
        assert_eq!(
            recovered.email_address.as_deref(),
            Some("secops@example.com")
        );
        assert!(recovered.name_present);
        assert!(recovered.phone_number_present);
    }
}
