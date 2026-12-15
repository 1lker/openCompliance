use chrono::{DateTime, Datelike, Utc};
use open_compliance_core::canonical_json::sha256_prefixed;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::prowler_imports::versions;

pub(super) const CHECK_ID: &str = "s3_account_level_public_access_blocks";
pub(super) const MAX_REPORT_BYTES: usize = 256 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ReportError {
    Invalid,
    Unsupported,
    Missing,
    Ambiguous,
    WrongScope,
    Suppressed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum ReportedVerdict {
    Pass,
    Fail,
}

#[derive(Debug)]
pub(super) struct Finding {
    pub(super) scanner_version: &'static str,
    pub(super) resource_id: String,
    pub(super) observed_at: DateTime<Utc>,
    pub(super) verdict: ReportedVerdict,
}

#[derive(Deserialize)]
struct OcsfFinding {
    class_uid: u16,
    status: String,
    status_id: u8,
    status_code: String,
    time: i64,
    cloud: Cloud,
    metadata: Metadata,
    resources: Vec<Resource>,
}

#[derive(Deserialize)]
struct Cloud {
    provider: String,
    account: Account,
}

#[derive(Deserialize)]
struct Account {
    uid: String,
}

#[derive(Deserialize)]
struct Metadata {
    event_code: String,
    product: Product,
}

#[derive(Deserialize)]
struct Product {
    uid: String,
    version: String,
}

#[derive(Deserialize)]
struct Resource {
    uid: String,
}

pub(super) fn valid_account_id(account_id: &str) -> bool {
    account_id.len() == 12 && account_id.bytes().all(|byte| byte.is_ascii_digit())
}

pub(super) fn source_digest(report: &str) -> Result<String, ReportError> {
    if report.is_empty() || report.len() > MAX_REPORT_BYTES {
        return Err(ReportError::Invalid);
    }
    Ok(sha256_prefixed(report.as_bytes()))
}

pub(super) fn parse(report: &str, expected_account: &str) -> Result<Finding, ReportError> {
    if report.is_empty() || report.len() > MAX_REPORT_BYTES {
        return Err(ReportError::Invalid);
    }
    let mut rows: Vec<OcsfFinding> =
        serde_json::from_str(report).map_err(|_| ReportError::Invalid)?;
    let row = match rows.len() {
        0 => return Err(ReportError::Missing),
        1 => rows.pop().ok_or(ReportError::Missing)?,
        _ => return Err(ReportError::Ambiguous),
    };
    let Some(release) = versions::find_release(&row.metadata.product.version) else {
        return Err(ReportError::Unsupported);
    };
    if row.class_uid != 2004
        || row.metadata.product.uid != "prowler"
        || row.metadata.event_code != CHECK_ID
        || row.cloud.provider != "aws"
    {
        return Err(ReportError::Unsupported);
    }
    let [resource] = row.resources.as_slice() else {
        return Err(if row.resources.is_empty() {
            ReportError::Missing
        } else {
            ReportError::Ambiguous
        });
    };
    if row.cloud.account.uid != expected_account
        || !is_expected_resource(&resource.uid, expected_account)
    {
        return Err(ReportError::WrongScope);
    }
    if row.status == "Suppressed" || row.status_id == 3 {
        return Err(ReportError::Suppressed);
    }
    if row.status != "New" || row.status_id != 1 {
        return Err(ReportError::Unsupported);
    }
    let verdict = match row.status_code.as_str() {
        "PASS" => ReportedVerdict::Pass,
        "FAIL" => ReportedVerdict::Fail,
        _ => return Err(ReportError::Unsupported),
    };
    // Verified Prowler releases emit epoch seconds and may also include a local display time.
    let observed_at = DateTime::from_timestamp(row.time, 0).ok_or(ReportError::Invalid)?;
    if !(1970..=9999).contains(&observed_at.year()) {
        return Err(ReportError::Invalid);
    }
    Ok(Finding {
        scanner_version: release.version,
        resource_id: resource.uid.clone(),
        observed_at,
        verdict,
    })
}

fn is_expected_resource(resource: &str, expected_account: &str) -> bool {
    let mut fields = resource.split(':');
    let region = match (fields.next(), fields.next(), fields.next(), fields.next()) {
        (Some("arn"), Some("aws"), Some("s3"), Some(region)) => region,
        _ => return false,
    };
    (1..=32).contains(&region.len())
        && region
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && fields.next() == Some(expected_account)
        && fields.next() == Some("account")
        && fields.next().is_none()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const ACCOUNT: &str = "111122223333";

    fn fixture_with_version(version: &str) -> Value {
        // Synthetic projection of a verified Prowler 5.51.0..=5.54.0 OCSF emitter.
        json!({
            "class_uid":2004,
            "status":"New",
            "status_id":1,
            "status_code":"PASS",
            "time":1767225600,
            "time_dt":"2026-01-01T03:00:00.000004",
            "cloud":{"provider":"aws","account":{"uid":ACCOUNT}},
            "metadata":{"event_code":CHECK_ID,"product":{"uid":"prowler","version":version}},
            "resources":[{"uid":"arn:aws:s3:us-east-1:111122223333:account"}],
            "unmapped":{"synthetic":"discarded"},
            "message":"Synthetic external text is discarded."
        })
    }

    fn fixture() -> Value {
        fixture_with_version("5.54.0")
    }

    fn report(row: Value) -> String {
        json!([row]).to_string()
    }

    #[test]
    fn accepts_exact_account_result_and_preserves_raw_source_hash() {
        let encoded = report(fixture());
        let finding = parse(&encoded, ACCOUNT).unwrap();
        assert_eq!(finding.scanner_version, "5.54.0");
        assert_eq!(
            finding.resource_id,
            "arn:aws:s3:us-east-1:111122223333:account"
        );
        assert_eq!(finding.observed_at.timestamp(), 1767225600);
        assert_eq!(finding.verdict, ReportedVerdict::Pass);
        let mut failed = fixture();
        failed["status_code"] = json!("FAIL");
        failed.as_object_mut().unwrap().remove("time_dt");
        let failed = parse(&report(failed), ACCOUNT).unwrap();
        assert_eq!(failed.verdict, ReportedVerdict::Fail);
        assert_eq!(failed.observed_at.timestamp_subsec_micros(), 0);
        assert_ne!(
            source_digest(&encoded).unwrap(),
            source_digest(&format!("{encoded}\n")).unwrap()
        );
    }

    #[test]
    fn accepts_supported_prowler_versions_and_rejects_out_of_range() {
        for version in ["5.51.0", "5.52.0", "5.53.0", "5.54.0"] {
            let finding = parse(&report(fixture_with_version(version)), ACCOUNT)
                .unwrap_or_else(|err| panic!("version {version} should be accepted: {err:?}"));
            assert_eq!(finding.scanner_version, version);
        }
        for unsupported in ["5.50.0", "5.55.0"] {
            assert_eq!(
                parse(&report(fixture_with_version(unsupported)), ACCOUNT).unwrap_err(),
                ReportError::Unsupported,
                "version {unsupported} must be rejected"
            );
        }
    }

    #[test]
    fn refuses_missing_duplicate_wrong_account_suppressed_and_inconsistent_data() {
        assert_eq!(parse("[]", ACCOUNT).unwrap_err(), ReportError::Missing);
        assert_eq!(
            parse(&json!([fixture(), fixture()]).to_string(), ACCOUNT).unwrap_err(),
            ReportError::Ambiguous
        );
        for (path, value, error) in [
            ("/class_uid", json!(2003), ReportError::Unsupported),
            ("/cloud/provider", json!("gcp"), ReportError::Unsupported),
            (
                "/cloud/account/uid",
                json!("000000000000"),
                ReportError::WrongScope,
            ),
            (
                "/resources/0/uid",
                json!("arn:aws:s3:us-east-1:000000000000:account"),
                ReportError::WrongScope,
            ),
            (
                "/resources/0/uid",
                json!("arn:aws:s3:us-east-1:111122223333:private-resource"),
                ReportError::WrongScope,
            ),
            ("/resources", json!([]), ReportError::Missing),
            (
                "/metadata/product/version",
                json!("5.50.0"),
                ReportError::Unsupported,
            ),
            (
                "/metadata/product/version",
                json!("5.55.0"),
                ReportError::Unsupported,
            ),
            (
                "/metadata/event_code",
                json!("unapproved_check"),
                ReportError::Unsupported,
            ),
            ("/status", json!("Suppressed"), ReportError::Suppressed),
            ("/status_id", json!(3), ReportError::Suppressed),
            ("/status_code", json!("MANUAL"), ReportError::Unsupported),
            ("/time", json!(1767225600000_i64), ReportError::Invalid),
        ] {
            let mut row = fixture();
            *row.pointer_mut(path).unwrap() = value;
            assert_eq!(parse(&report(row), ACCOUNT).unwrap_err(), error, "{path}");
        }
        assert_eq!(
            parse(&" ".repeat(MAX_REPORT_BYTES + 1), ACCOUNT).unwrap_err(),
            ReportError::Invalid
        );
    }
}
