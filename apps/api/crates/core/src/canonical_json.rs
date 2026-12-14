//! Deterministic canonical JSON SHA-256 hashing shared across crates (for replay digests after
//! personal-data scrubbing and content-addressed evidence digests).

use std::fmt::Write as _;

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Lowercase hex of raw bytes, such as a digest or MAC output.
pub fn hex_lower(bytes: impl AsRef<[u8]>) -> String {
    let bytes = bytes.as_ref();
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Computes lowercase 64-char hex SHA-256 over raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(Sha256::digest(bytes))
}

/// Computes `sha256:<64-lowercase-hex>` over raw bytes.
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

/// Computes `sha256:<64-lowercase-hex>` over canonical key-sorted JSON bytes.
pub fn canonical_sha256_prefixed(value: &Value) -> String {
    let mut sorted = value.clone();
    sorted.sort_all_objects();
    let bytes = serde_json::to_vec(&sorted).expect("JSON value serializes deterministically");
    sha256_prefixed(&bytes)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn canonical_sha256_is_independent_of_object_key_order() {
        let a = json!({
            "b": 1,
            "a": { "y": "two", "x": "one" }
        });
        let b = json!({
            "a": { "x": "one", "y": "two" },
            "b": 1
        });
        assert_eq!(canonical_sha256_prefixed(&a), canonical_sha256_prefixed(&b));
        assert!(canonical_sha256_prefixed(&a).starts_with("sha256:"));
        assert_eq!(canonical_sha256_prefixed(&a).len(), 71);
    }
}
