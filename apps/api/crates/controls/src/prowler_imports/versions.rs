//! Single-source-of-truth registry of verified Prowler JSON-OCSF releases.
//!
//! Every supported release in [`SUPPORTED_RELEASES`] pins `py-ocsf-models==0.10.0`
//! (OCSF 1.5.0 Detection Finding), links directly to Prowler's own release notes and
//! reporting/mutelist documentation, and defines an explicit per-release schema check.

use std::fmt;

use chrono::{DateTime, Datelike};
use serde_json::Value;

use super::parser::{
    LooseMap, LooseResources, RawExtraResource, RawOcsfElement, contains_control_or_bidi,
    valid_account_id, valid_aws_region, valid_check_id, valid_service_name,
};
use crate::limits::TEXT_MAX;

/// Contiguous verified Prowler v5 release range accepted by the full scan importer.
pub const SUPPORTED_VERSION_RANGE: &str = "5.51.0..=5.54.0";

/// OCSF Detection Finding schema version emitted by all releases in [`SUPPORTED_RELEASES`].
pub(crate) const OCSF_SCHEMA_VERSION: &str = "1.5.0";

/// Authoritative OCSF 1.5.0 Detection Finding class reference.
pub(crate) const OCSF_DETECTION_FINDING_SCHEMA_URL: &str =
    "https://schema.ocsf.io/1.5.0/classes/detection_finding";

/// Authoritative `py-ocsf-models` release pinned by Prowler `5.51.0..=5.54.0`.
pub const PY_OCSF_MODELS_RELEASE_URL: &str =
    "https://github.com/prowler-cloud/py-ocsf-models/releases/tag/0.10.0";

/// Authoritative AWS regional endpoints documentation referenced by [`DOCUMENTED_AWS_REGIONS`].
pub const AWS_REGIONS_DOCS_URL: &str =
    "https://docs.aws.amazon.com/general/latest/gr/rande.html#regional-endpoints";

/// Documented AWS regional endpoints across commercial, GovCloud, China, ISO, and European
/// Sovereign Cloud partitions, sorted alphabetically for binary search.
pub(crate) const DOCUMENTED_AWS_REGIONS: &[&str] = &[
    "af-south-1",
    "ap-east-1",
    "ap-east-2",
    "ap-northeast-1",
    "ap-northeast-2",
    "ap-northeast-3",
    "ap-south-1",
    "ap-south-2",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-southeast-3",
    "ap-southeast-4",
    "ap-southeast-5",
    "ap-southeast-6",
    "ap-southeast-7",
    "ca-central-1",
    "ca-west-1",
    "cn-north-1",
    "cn-northwest-1",
    "eu-central-1",
    "eu-central-2",
    "eu-isoe-west-1",
    "eu-north-1",
    "eu-south-1",
    "eu-south-2",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "eusc-de-east-1",
    "il-central-1",
    "me-central-1",
    "me-south-1",
    "mx-central-1",
    "sa-east-1",
    "us-east-1",
    "us-east-2",
    "us-gov-east-1",
    "us-gov-west-1",
    "us-iso-east-1",
    "us-iso-west-1",
    "us-isob-east-1",
    "us-isob-west-1",
    "us-isof-east-1",
    "us-isof-south-1",
    "us-west-1",
    "us-west-2",
];

/// Returns `true` when `region` is one of the documented AWS regional endpoints in
/// [`DOCUMENTED_AWS_REGIONS`].
pub(crate) fn is_documented_aws_region(region: &str) -> bool {
    DOCUMENTED_AWS_REGIONS.binary_search(&region).is_ok()
}

/// A schema defect found while validating one JSON-OCSF finding against its Prowler release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaViolation {
    pub field: &'static str,
    pub detail: String,
}

impl SchemaViolation {
    pub(crate) fn new(field: &'static str, detail: impl Into<String>) -> Self {
        Self {
            field,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for SchemaViolation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.field, self.detail)
    }
}

impl std::error::Error for SchemaViolation {}

/// One verified Prowler release with its documentation links and schema validator.
#[derive(Clone, Copy, Debug)]
pub struct SupportedRelease {
    pub version: &'static str,
    pub release_date: &'static str,
    pub ocsf_version: &'static str,
    pub release_notes_url: &'static str,
    pub reporting_docs_url: &'static str,
    pub mutelist_docs_url: &'static str,
    pub ocsf_schema_url: &'static str,
    pub validate_finding: fn(&RawOcsfElement) -> Result<(), SchemaViolation>,
}

/// Every supported Prowler release, ordered oldest to newest.
pub(crate) const SUPPORTED_RELEASES: &[SupportedRelease] = &[
    SupportedRelease {
        version: "5.51.0",
        release_date: "2026-11-19",
        ocsf_version: OCSF_SCHEMA_VERSION,
        release_notes_url: "https://github.com/prowler-cloud/prowler/releases/tag/5.51.0",
        reporting_docs_url: "https://github.com/prowler-cloud/prowler/blob/5.51.0/docs/user-guide/cli/tutorials/reporting.mdx",
        mutelist_docs_url: "https://github.com/prowler-cloud/prowler/blob/5.51.0/docs/user-guide/cli/tutorials/mutelist.mdx",
        ocsf_schema_url: OCSF_DETECTION_FINDING_SCHEMA_URL,
        validate_finding: validate_5_51_0,
    },
    SupportedRelease {
        version: "5.52.0",
        release_date: "2026-11-23",
        ocsf_version: OCSF_SCHEMA_VERSION,
        release_notes_url: "https://github.com/prowler-cloud/prowler/releases/tag/5.52.0",
        reporting_docs_url: "https://github.com/prowler-cloud/prowler/blob/5.52.0/docs/user-guide/cli/tutorials/reporting.mdx",
        mutelist_docs_url: "https://github.com/prowler-cloud/prowler/blob/5.52.0/docs/user-guide/cli/tutorials/mutelist.mdx",
        ocsf_schema_url: OCSF_DETECTION_FINDING_SCHEMA_URL,
        validate_finding: validate_5_52_0,
    },
    SupportedRelease {
        version: "5.53.0",
        release_date: "2026-11-27",
        ocsf_version: OCSF_SCHEMA_VERSION,
        release_notes_url: "https://github.com/prowler-cloud/prowler/releases/tag/5.53.0",
        reporting_docs_url: "https://github.com/prowler-cloud/prowler/blob/5.53.0/docs/user-guide/cli/tutorials/reporting.mdx",
        mutelist_docs_url: "https://github.com/prowler-cloud/prowler/blob/5.53.0/docs/user-guide/cli/tutorials/mutelist.mdx",
        ocsf_schema_url: OCSF_DETECTION_FINDING_SCHEMA_URL,
        validate_finding: validate_5_53_0,
    },
    SupportedRelease {
        version: "5.54.0",
        release_date: "2026-12-04",
        ocsf_version: OCSF_SCHEMA_VERSION,
        release_notes_url: "https://github.com/prowler-cloud/prowler/releases/tag/5.54.0",
        reporting_docs_url: "https://github.com/prowler-cloud/prowler/blob/5.54.0/docs/user-guide/cli/tutorials/reporting.mdx",
        mutelist_docs_url: "https://github.com/prowler-cloud/prowler/blob/5.54.0/docs/user-guide/cli/tutorials/mutelist.mdx",
        ocsf_schema_url: OCSF_DETECTION_FINDING_SCHEMA_URL,
        validate_finding: validate_5_54_0,
    },
];

/// Looks up one verified release by its exact version string.
pub(crate) fn find_release(version: &str) -> Option<&'static SupportedRelease> {
    SUPPORTED_RELEASES
        .iter()
        .find(|release| release.version == version)
}

/// Lists every supported Prowler version string in release order.
pub fn supported_versions() -> Vec<&'static str> {
    SUPPORTED_RELEASES
        .iter()
        .map(|release| release.version)
        .collect()
}

/// Returns `true` when both `version` and `min_version` are strict `major.minor.patch`
/// triples and `version >= min_version`.
pub(crate) fn version_gte(version: &str, min_version: &str) -> bool {
    let Some(lhs) = parse_semver_triple(version) else {
        return false;
    };
    let Some(rhs) = parse_semver_triple(min_version) else {
        return false;
    };
    lhs >= rhs
}

fn parse_semver_triple(value: &str) -> Option<(u32, u32, u32)> {
    let mut parts = value.split('.');
    let major = parse_ascii_u32(parts.next()?)?;
    let minor = parse_ascii_u32(parts.next()?)?;
    let patch = parse_ascii_u32(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn parse_ascii_u32(part: &str) -> Option<u32> {
    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    part.parse::<u32>().ok()
}

fn validate_5_51_0(element: &RawOcsfElement) -> Result<(), SchemaViolation> {
    validate_ocsf_1_5_0(element, OCSF_SCHEMA_VERSION)
}

fn validate_5_52_0(element: &RawOcsfElement) -> Result<(), SchemaViolation> {
    validate_ocsf_1_5_0(element, OCSF_SCHEMA_VERSION)
}

fn validate_5_53_0(element: &RawOcsfElement) -> Result<(), SchemaViolation> {
    validate_ocsf_1_5_0(element, OCSF_SCHEMA_VERSION)
}

fn validate_5_54_0(element: &RawOcsfElement) -> Result<(), SchemaViolation> {
    validate_ocsf_1_5_0(element, OCSF_SCHEMA_VERSION)
}

fn validate_ocsf_1_5_0(
    element: &RawOcsfElement,
    expected_ocsf_version: &'static str,
) -> Result<(), SchemaViolation> {
    if element.class_uid.as_ref().and_then(Value::as_i64) != Some(2004) {
        return Err(SchemaViolation::new(
            "class_uid",
            "must be integer 2004 (Detection Finding)",
        ));
    }
    if element.type_uid.as_ref().and_then(Value::as_i64) != Some(200401) {
        return Err(SchemaViolation::new(
            "type_uid",
            "must be integer 200401 (Detection Finding: Create)",
        ));
    }
    if let Some(category_uid) = &element.category_uid
        && category_uid.as_i64() != Some(2)
    {
        return Err(SchemaViolation::new(
            "category_uid",
            "when present, must be integer 2 (Findings)",
        ));
    }
    if let Some(activity_id) = &element.activity_id
        && activity_id.as_i64() != Some(1)
    {
        return Err(SchemaViolation::new(
            "activity_id",
            "when present, must be integer 1 (Create)",
        ));
    }

    let LooseMap::Value(metadata) = &element.metadata else {
        return Err(SchemaViolation::new("metadata", "must be an object"));
    };
    if metadata.version.as_ref().and_then(Value::as_str) != Some(expected_ocsf_version) {
        return Err(SchemaViolation::new(
            "metadata.version",
            format!("must be \"{expected_ocsf_version}\""),
        ));
    }
    let LooseMap::Value(product) = &metadata.product else {
        return Err(SchemaViolation::new(
            "metadata.product",
            "must be an object",
        ));
    };
    if product.uid.as_ref().and_then(Value::as_str) != Some("prowler") {
        return Err(SchemaViolation::new(
            "metadata.product.uid",
            "must be \"prowler\"",
        ));
    }
    if let Some(profiles) = &metadata.profiles {
        let Some(items) = profiles.as_array() else {
            return Err(SchemaViolation::new(
                "metadata.profiles",
                "when present, must be an array of strings",
            ));
        };
        let mut has_cloud = false;
        let mut has_datetime = false;
        for item in items {
            let Some(profile) = item.as_str() else {
                return Err(SchemaViolation::new(
                    "metadata.profiles",
                    "every profile entry must be a string",
                ));
            };
            if profile == "cloud" {
                has_cloud = true;
            }
            if profile == "datetime" {
                has_datetime = true;
            }
        }
        if !has_cloud || !has_datetime {
            return Err(SchemaViolation::new(
                "metadata.profiles",
                "when present, must include \"cloud\" and \"datetime\"",
            ));
        }
    }
    let Some(event_code) = metadata.event_code.as_ref().and_then(Value::as_str) else {
        return Err(SchemaViolation::new(
            "metadata.event_code",
            "must be a non-empty string",
        ));
    };
    if !valid_check_id(event_code) {
        return Err(SchemaViolation::new(
            "metadata.event_code",
            "must contain 1..=128 lowercase ASCII letters, digits, or underscores",
        ));
    }

    let status = element.status.as_ref().and_then(Value::as_str);
    let status_id = element.status_id.as_ref().and_then(Value::as_i64);
    let status_code = element.status_code.as_ref().and_then(Value::as_str);
    match (status, status_id) {
        (Some("New"), Some(1)) => {
            if !matches!(status_code, Some("PASS" | "FAIL" | "MANUAL")) {
                return Err(SchemaViolation::new(
                    "status_code",
                    "unmuted finding must use status_code PASS, FAIL, or MANUAL",
                ));
            }
        }
        (Some("Suppressed"), Some(3)) => {
            if !matches!(status_code, Some("PASS" | "FAIL" | "MANUAL" | "MUTED")) {
                return Err(SchemaViolation::new(
                    "status_code",
                    "suppressed finding must use status_code PASS, FAIL, MANUAL, or MUTED",
                ));
            }
        }
        _ => {
            return Err(SchemaViolation::new(
                "status",
                "must be (\"New\", 1) or (\"Suppressed\", 3)",
            ));
        }
    }

    let Some(epoch_seconds) = element.time.as_ref().and_then(Value::as_i64) else {
        return Err(SchemaViolation::new(
            "time",
            "must be an integer Unix epoch timestamp in seconds",
        ));
    };
    let Some(observed_at) = DateTime::from_timestamp(epoch_seconds, 0) else {
        return Err(SchemaViolation::new(
            "time",
            "must represent a valid UTC timestamp in seconds",
        ));
    };
    if !(1970..=9999).contains(&observed_at.year()) {
        return Err(SchemaViolation::new(
            "time",
            "timestamp year must be within 1970..=9999 (seconds, not milliseconds)",
        ));
    }

    let LooseMap::Value(cloud) = &element.cloud else {
        return Err(SchemaViolation::new("cloud", "must be an object"));
    };
    if cloud.provider.as_ref().and_then(Value::as_str) != Some("aws") {
        return Err(SchemaViolation::new("cloud.provider", "must be \"aws\""));
    }
    let LooseMap::Value(account) = &cloud.account else {
        return Err(SchemaViolation::new("cloud.account", "must be an object"));
    };
    let Some(account_uid) = account.uid.as_ref().and_then(Value::as_str) else {
        return Err(SchemaViolation::new(
            "cloud.account.uid",
            "must be a 12-digit AWS account identifier",
        ));
    };
    if !valid_account_id(account_uid) {
        return Err(SchemaViolation::new(
            "cloud.account.uid",
            "must be a 12-digit AWS account identifier",
        ));
    }

    let LooseMap::Value(finding_info) = &element.finding_info else {
        return Err(SchemaViolation::new("finding_info", "must be an object"));
    };
    validate_bounded_text(finding_info.uid.as_ref(), "finding_info.uid")?;
    validate_bounded_text(finding_info.title.as_ref(), "finding_info.title")?;

    let LooseResources::Array {
        first,
        invalid_extra,
    } = &element.resources
    else {
        return Err(SchemaViolation::new(
            "resources",
            "must be a non-empty array",
        ));
    };
    let Some(first_resource) = first else {
        return Err(SchemaViolation::new(
            "resources",
            "must contain at least one resource",
        ));
    };
    let LooseMap::Value(resource) = first_resource else {
        return Err(SchemaViolation::new("resources[0]", "must be an object"));
    };
    validate_bounded_text(resource.uid.as_ref(), "resources[0].uid")?;
    let LooseMap::Value(group) = &resource.group else {
        return Err(SchemaViolation::new(
            "resources[0].group",
            "must be an object",
        ));
    };
    let Some(service) = group.name.as_ref().and_then(Value::as_str) else {
        return Err(SchemaViolation::new(
            "resources[0].group.name",
            "must be a non-empty AWS service name",
        ));
    };
    if !valid_service_name(service) {
        return Err(SchemaViolation::new(
            "resources[0].group.name",
            "must contain 1..=64 lowercase ASCII letters, digits, underscores, or hyphens",
        ));
    }
    if let Some(resource_type) = &resource.resource_type
        && !resource_type.is_null()
    {
        validate_optional_bounded_text(resource_type, "resources[0].type")?;
    }
    if let Some(violation) = invalid_extra {
        return Err(violation.clone());
    }

    let _region = resolve_finding_region(element)?;

    if let LooseMap::Value(unmapped) = &element.unmapped
        && let LooseMap::Value(compliance) = &unmapped.compliance
        && let Some(detail) = &compliance.invalid_text
    {
        return Err(SchemaViolation::new("unmapped.compliance", detail.clone()));
    }

    Ok(())
}

/// Shape-checks an additional resource element (`resources[1..]`) during streaming
/// deserialization without retaining it.
pub(crate) fn validate_extra_resource(
    index: usize,
    resource: &LooseMap<RawExtraResource>,
) -> Result<(), SchemaViolation> {
    let LooseMap::Value(resource) = resource else {
        return Err(SchemaViolation::new(
            "resources",
            format!("resources[{index}]: must be an object"),
        ));
    };
    if let Err(err) = validate_bounded_text(resource.uid.as_ref(), "resources") {
        return Err(SchemaViolation::new(
            "resources",
            format!("resources[{index}].uid: {}", err.detail),
        ));
    }
    if let Some(resource_type) = &resource.resource_type
        && !resource_type.is_null()
        && let Err(err) = validate_optional_bounded_text(resource_type, "resources")
    {
        return Err(SchemaViolation::new(
            "resources",
            format!("resources[{index}].type: {}", err.detail),
        ));
    }
    if let Some(region) = &resource.region
        && !region.is_null()
    {
        let Some(region_str) = region.as_str() else {
            return Err(SchemaViolation::new(
                "resources",
                format!("resources[{index}].region: when present, must be a string"),
            ));
        };
        if !region_str.is_empty()
            && !valid_aws_region(region_str)
            && !is_documented_aws_region(region_str)
            && region_str != "global"
        {
            let bounded = bound_region_detail(region_str);
            return Err(SchemaViolation::new(
                "resources",
                format!("resources[{index}].region: invalid AWS region \"{bounded}\""),
            ));
        }
    }
    if let Some(group) = &resource.group {
        let LooseMap::Value(group) = group else {
            return Err(SchemaViolation::new(
                "resources",
                format!("resources[{index}].group: when present, must be an object"),
            ));
        };
        if let Some(name) = &group.name
            && !name.is_null()
        {
            let Some(service) = name.as_str() else {
                return Err(SchemaViolation::new(
                    "resources",
                    format!(
                        "resources[{index}].group.name: when present, must be a non-empty AWS service name"
                    ),
                ));
            };
            if !valid_service_name(service) {
                return Err(SchemaViolation::new(
                    "resources",
                    format!(
                        "resources[{index}].group.name: must contain 1..=64 lowercase ASCII letters, digits, underscores, or hyphens"
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn validate_bounded_text(
    value: Option<&Value>,
    field: &'static str,
) -> Result<(), SchemaViolation> {
    let Some(text) = value.and_then(Value::as_str) else {
        return Err(SchemaViolation::new(field, "must be a non-empty string"));
    };
    if contains_control_or_bidi(text) {
        return Err(SchemaViolation::new(
            field,
            "must not contain control or bidirectional characters",
        ));
    }
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.chars().count() > TEXT_MAX {
        return Err(SchemaViolation::new(
            field,
            format!("must be non-empty and <= {TEXT_MAX} characters"),
        ));
    }
    Ok(())
}

fn validate_optional_bounded_text(
    value: &Value,
    field: &'static str,
) -> Result<(), SchemaViolation> {
    let Some(text) = value.as_str() else {
        return Err(SchemaViolation::new(
            field,
            "when present, must be a string",
        ));
    };
    if contains_control_or_bidi(text) {
        return Err(SchemaViolation::new(
            field,
            "must not contain control or bidirectional characters",
        ));
    }
    if text.trim().chars().count() > TEXT_MAX {
        return Err(SchemaViolation::new(
            field,
            format!("must be <= {TEXT_MAX} characters"),
        ));
    }
    Ok(())
}

/// Resolves and validates the finding's AWS region from `resources[0].region` and `cloud.region`.
pub(crate) fn resolve_finding_region(element: &RawOcsfElement) -> Result<&str, SchemaViolation> {
    let LooseMap::Value(cloud) = &element.cloud else {
        return Err(SchemaViolation::new("cloud", "must be an object"));
    };
    let LooseResources::Array {
        first: Some(LooseMap::Value(resource)),
        ..
    } = &element.resources
    else {
        return Err(SchemaViolation::new("resources[0]", "must be an object"));
    };

    let resource_region = match &resource.region {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) if value.is_empty() => None,
        Some(Value::String(value)) => Some(value.as_str()),
        Some(_) => {
            return Err(SchemaViolation::new(
                "resources[0].region",
                "when present, must be a string",
            ));
        }
    };
    let cloud_region = match &cloud.region {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) if value.is_empty() => None,
        Some(Value::String(value)) => Some(value.as_str()),
        Some(_) => {
            return Err(SchemaViolation::new(
                "cloud.region",
                "when present, must be a string",
            ));
        }
    };

    let resolved = match (resource_region, cloud_region) {
        (Some(res), Some(cld)) if res != cld => {
            let res = bound_region_detail(res);
            let cld = bound_region_detail(cld);
            return Err(SchemaViolation::new(
                "resources[0].region",
                format!("resources[0].region ({res}) does not match cloud.region ({cld})"),
            ));
        }
        (Some(region), _) | (None, Some(region)) => region,
        (None, None) => {
            return Err(SchemaViolation::new(
                "resources[0].region",
                "missing AWS region in resources[0].region and cloud.region",
            ));
        }
    };

    if !valid_aws_region(resolved) && !is_documented_aws_region(resolved) && resolved != "global" {
        let bounded = bound_region_detail(resolved);
        return Err(SchemaViolation::new(
            "resources[0].region",
            format!("invalid AWS region \"{bounded}\""),
        ));
    }
    Ok(resolved)
}

const MAX_REGION_DETAIL_CHARS: usize = 64;

fn bound_region_detail(value: &str) -> String {
    if value.chars().count() <= MAX_REGION_DETAIL_CHARS {
        value.to_owned()
    } else {
        let mut bounded: String = value.chars().take(MAX_REGION_DETAIL_CHARS - 1).collect();
        bounded.push('…');
        bounded
    }
}
