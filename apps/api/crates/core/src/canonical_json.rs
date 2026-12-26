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

/// The 32 bytes a SHA-256 digest in hexadecimal stands for.
pub fn sha256_from_hex(digest: &str) -> Option<[u8; 32]> {
    let mut bytes = [0; 32];
    if digest.len() != 2 * bytes.len() || !digest.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return None;
    }
    for (at, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest[2 * at..2 * at + 2], 16).ok()?;
    }
    Some(bytes)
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
