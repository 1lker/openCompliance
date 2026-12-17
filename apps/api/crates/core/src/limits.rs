//! Shared identifier, text, request body, and default remediation limits used across the API.

use serde::Serialize;
use utoipa::ToSchema;

/// Bounds for the model configuration and the workspace context sent per request.
pub const DRAFT_MODEL_BYTES: usize = 200;
pub const DRAFT_KEY_BYTES: usize = 4096;
pub const DRAFT_BASE_URL_BYTES: usize = 2048;
pub const DRAFT_QUESTION_BYTES: usize = 4000;
pub const DRAFT_OUTPUT_CHARS: usize = 16_000;
pub const DRAFT_SCOPE_ENTRIES: i64 = 16;
pub const DRAFT_MATCHES_PER_COLLECTION: i64 = 3;

/// Longest identifier accepted by [`crate::valid_id`] (workspace, member, or request ID), in bytes.
pub const ID_MAX: usize = 64;
/// Longest short record title or display name, in characters.
pub const TITLE_MAX: usize = 160;
/// Longest narrative text field (objective, scope, rationale, follow-up, note), in characters.
pub const TEXT_MAX: usize = 2000;
/// Reply templates must fit the shortest destination, a resolution note.
pub const REVIEW_MESSAGE_MAX: usize = 1000;
/// Longest optional external identifier or reference code, in characters.
pub const EXTERNAL_CODE_MAX: usize = 64;
/// Longest contact email address, in characters (RFC 5321 forward-path limit).
pub const EMAIL_MAX: usize = 254;
/// Maximum contacts in one vendor revision.
pub const VENDOR_CONTACTS_MAX: usize = 50;
/// Length of a formatted vendor phone number including punctuation.
pub const VENDOR_PHONE_MAX: usize = 40;
/// Longest text a follow-up request may carry, in characters.
pub const FOLLOW_UP_TEXT_LIMIT: usize = TEXT_MAX;

/// A signature request carries one base64 agreement plus the member list.
pub const SIGNATURE_BODY_BYTES: usize = 9 * 1024 * 1024;
/// Maximum source file size, leaving room for a completion certificate.
pub const SIGNATURE_SOURCE_BYTES: usize = 6 * 1024 * 1024;
/// Maximum recipients per signature request.
pub const SIGNATURE_SIGNERS: usize = 20;
/// Maximum pages before appending the certificate.
pub const SIGNATURE_PAGES: usize = 200;

/// Request body limit (1 KiB) for session, sign-in, switch, and minimal action payloads.
pub const BODY_LIMIT_1K: usize = 1024;
/// Request body limit (2 KiB) for compact action and schedule payloads.
pub const BODY_LIMIT_2K: usize = 2 * 1024;
/// Request body limit (8 KiB) for connector OAuth completion and domain requests.
pub const BODY_LIMIT_8K: usize = 8 * 1024;
/// Request body limit (16 KiB) for review, comment, follow-up, and trust-center payloads.
pub const BODY_LIMIT_16K: usize = 16 * 1024;
/// Standard JSON request body limit (32 KiB) for record creates and updates.
pub const BODY_LIMIT: usize = 32 * 1024;
/// Request body limit (64 KiB) for larger register writes (risks, audits, nonconformities).
pub const BODY_LIMIT_64K: usize = 64 * 1024;
/// Request body limit (256 KiB) for long-form document writes (policies, management reviews).
pub const BODY_LIMIT_256K: usize = 256 * 1024;
/// Request body limit (2 MiB), matching Axum's documented default request body limit, used
/// explicitly for custom framework pack imports and as the default control/change CSV import
/// request body limit.
pub const BODY_LIMIT_2M: usize = 2 * 1024 * 1024;
/// Request body limit (3 MiB) for applicability statement snapshots.
pub const BODY_LIMIT_3M: usize = 3 * 1024 * 1024;

// Default remediation timelines by severity, in calendar days after discovery. Source: FedRAMP,
// "Plan of Action and Milestones" (https://www.fedramp.gov/legacy/playbook/csp/authorization/poam/):
// Critical and High risks within 30 days of discovery, Moderate within 90 days, Low within 180
// days. The product calls FedRAMP's "Moderate" "Medium", after the CVSS qualitative scale.

/// Critical: FedRAMP POA&M, "Critical and High risks ... within 30 days of discovery".
pub const REMEDIATION_DUE_DAYS_CRITICAL: u64 = 30;
/// High: FedRAMP POA&M, "Critical and High risks ... within 30 days of discovery".
pub const REMEDIATION_DUE_DAYS_HIGH: u64 = 30;
/// Medium: FedRAMP POA&M, "Moderate risks within 90 days of discovery".
pub const REMEDIATION_DUE_DAYS_MEDIUM: u64 = 90;
/// Low: FedRAMP POA&M, "Low risks within 180 days of discovery".
pub const REMEDIATION_DUE_DAYS_LOW: u64 = 180;

/// OpenAPI top-level extension publishing the shared text and request body limits.
pub const API_LIMITS_EXTENSION: &str = "x-api-limits";

/// Shared text and request body limits published in the OpenAPI contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiLimits {
    /// Maximum length in bytes of a workspace, member, or request identifier (`64`).
    #[schema(minimum = 64, maximum = 64, default = 64)]
    pub id_max: usize,
    /// Maximum length in characters of a short record title or display name (`160`).
    #[schema(minimum = 160, maximum = 160, default = 160)]
    pub title_max: usize,
    /// Maximum length in characters of narrative text, rationale, or follow-up text (`2000`).
    #[schema(minimum = 2000, maximum = 2000, default = 2000)]
    pub text_max: usize,
    #[schema(minimum = 1000, maximum = 1000, default = 1000)]
    pub review_message_max: usize,
    /// Maximum length in characters of an optional external reference code (`64`).
    #[schema(minimum = 64, maximum = 64, default = 64)]
    pub external_code_max: usize,
    /// Maximum length in characters of a contact email address (`254`).
    #[schema(minimum = 254, maximum = 254, default = 254)]
    pub email_max: usize,
    /// Request body limit in bytes for minimal action payloads (`1024`).
    #[schema(minimum = 1024, maximum = 1024, default = 1024)]
    pub body_limit_1k: usize,
    /// Request body limit in bytes for compact action and schedule payloads (`2048`).
    #[schema(minimum = 2048, maximum = 2048, default = 2048)]
    pub body_limit_2k: usize,
    /// Request body limit in bytes for OAuth completion and domain requests (`8192`).
    #[schema(minimum = 8192, maximum = 8192, default = 8192)]
    pub body_limit_8k: usize,
    /// Request body limit in bytes for review, comment, and trust-center payloads (`16384`).
    #[schema(minimum = 16384, maximum = 16384, default = 16384)]
    pub body_limit_16k: usize,
    /// Standard JSON request body limit in bytes (`32768`).
    #[schema(minimum = 32768, maximum = 32768, default = 32768)]
    pub body_limit: usize,
    /// Request body limit in bytes for larger register writes (`65536`).
    #[schema(minimum = 65536, maximum = 65536, default = 65536)]
    pub body_limit_64k: usize,
    /// Request body limit in bytes for long-form policy and review writes (`262144`).
    #[schema(minimum = 262144, maximum = 262144, default = 262144)]
    pub body_limit_256k: usize,
    /// Request body limit in bytes for custom framework pack and default control/change CSV imports (`2097152`).
    #[schema(minimum = 2097152, maximum = 2097152, default = 2097152)]
    pub body_limit_2m: usize,
    /// Request body limit in bytes for applicability statement snapshots (`3145728`).
    #[schema(minimum = 3145728, maximum = 3145728, default = 3145728)]
    pub body_limit_3m: usize,
}

impl ApiLimits {
    pub const fn current() -> Self {
        Self {
            id_max: ID_MAX,
            title_max: TITLE_MAX,
            text_max: TEXT_MAX,
            review_message_max: REVIEW_MESSAGE_MAX,
            external_code_max: EXTERNAL_CODE_MAX,
            email_max: EMAIL_MAX,
            body_limit_1k: BODY_LIMIT_1K,
            body_limit_2k: BODY_LIMIT_2K,
            body_limit_8k: BODY_LIMIT_8K,
            body_limit_16k: BODY_LIMIT_16K,
            body_limit: BODY_LIMIT,
            body_limit_64k: BODY_LIMIT_64K,
            body_limit_256k: BODY_LIMIT_256K,
            body_limit_2m: BODY_LIMIT_2M,
            body_limit_3m: BODY_LIMIT_3M,
        }
    }
}

/// Publishes the shared text and request body limits on the OpenAPI document as
/// [`API_LIMITS_EXTENSION`]. The matching [`ApiLimits`] schema is registered in `components.schemas`.
pub fn document(contract: &mut utoipa::openapi::OpenApi) {
    use utoipa::openapi::extensions::ExtensionsBuilder;

    let value = serde_json::to_value(ApiLimits::current()).expect("ApiLimits serializes");
    let extension = ExtensionsBuilder::new()
        .add(API_LIMITS_EXTENSION, value)
        .build();
    match contract.extensions.as_mut() {
        Some(extensions) => extensions.merge(extension),
        None => contract.extensions = Some(extension),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_limits_schema_values_match_constants() {
        let limits = ApiLimits::current();
        assert_eq!(limits.id_max, ID_MAX);
        assert_eq!(limits.title_max, TITLE_MAX);
        assert_eq!(limits.text_max, TEXT_MAX);
        assert_eq!(limits.external_code_max, EXTERNAL_CODE_MAX);
        assert_eq!(limits.email_max, EMAIL_MAX);
        assert_eq!(limits.body_limit_1k, BODY_LIMIT_1K);
        assert_eq!(limits.body_limit_2k, BODY_LIMIT_2K);
        assert_eq!(limits.body_limit_8k, BODY_LIMIT_8K);
        assert_eq!(limits.body_limit_16k, BODY_LIMIT_16K);
        assert_eq!(limits.body_limit, BODY_LIMIT);
        assert_eq!(limits.body_limit_64k, BODY_LIMIT_64K);
        assert_eq!(limits.body_limit_256k, BODY_LIMIT_256K);
        assert_eq!(limits.body_limit_2m, BODY_LIMIT_2M);
        assert_eq!(limits.body_limit_3m, BODY_LIMIT_3M);
        assert_eq!(FOLLOW_UP_TEXT_LIMIT, TEXT_MAX);

        let schema = serde_json::to_value(<ApiLimits as utoipa::PartialSchema>::schema()).unwrap();
        let props = schema["properties"].as_object().unwrap();
        let current = serde_json::to_value(limits).unwrap();
        for (key, value) in current.as_object().unwrap() {
            assert_eq!(props[key]["default"], *value, "default mismatch for {key}");
            assert_eq!(props[key]["maximum"], *value, "maximum mismatch for {key}");
            assert_eq!(props[key]["minimum"], *value, "minimum mismatch for {key}");
        }
    }
}
