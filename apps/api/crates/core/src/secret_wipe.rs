//! Volatile-write zeroization helpers and `Drop` guards backed by `zeroize` for in-memory
//! plaintext secrets across `open-compliance-core` and dependent crates.

use std::{
    fmt,
    ops::{Deref, DerefMut},
};

use zeroize::Zeroize;

/// Overwrites every byte in `bytes` with zero via `zeroize` so dead-store elimination cannot drop
/// the wipe on `Drop` or error paths.
pub fn wipe_bytes(bytes: &mut [u8]) {
    bytes.zeroize();
}

/// Overwrites every initialized byte and spare capacity byte of `bytes` with zero via `zeroize`,
/// in place and without reallocating.
pub fn wipe_vec(bytes: &mut Vec<u8>) {
    bytes.spare_capacity_mut().zeroize();
    bytes.as_mut_slice().zeroize();
}

/// Overwrites every byte of `value`'s buffer, spare capacity included, with zero via `zeroize`, in
/// place and without reallocating. Keeps the string's length as NUL bytes so callers and tests
/// can inspect the zeroed buffer without triggering reallocation.
pub fn wipe_string(value: &mut String) {
    let mut bytes = std::mem::take(value).into_bytes();
    wipe_vec(&mut bytes);
    *value = String::from_utf8(bytes).unwrap_or_default();
}

/// Owned byte buffer whose contents and spare capacity are wiped via `zeroize` on `Drop`
/// (including error returns and panic unwinds), and whose `Debug` output is redacted.
pub struct WipedBytes(Vec<u8>);

impl WipedBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl Deref for WipedBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for WipedBytes {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl fmt::Debug for WipedBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WipedBytes(..)")
    }
}

impl Drop for WipedBytes {
    fn drop(&mut self) {
        wipe_vec(&mut self.0);
    }
}

/// Owned UTF-8 secret buffer whose contents and spare capacity are wiped via `zeroize` on `Drop`
/// (including error returns and panic unwinds), and whose `Debug` output is redacted.
pub struct WipedString(String);

impl WipedString {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Truncates the string in place at a UTF-8 character boundary, wiping the removed tail bytes
    /// with `zeroize` first so no trimmed bytes remain in spare capacity.
    pub fn truncate_and_wipe_tail(&mut self, new_len: usize) {
        assert!(
            self.0.is_char_boundary(new_len),
            "truncate_and_wipe_tail requires a UTF-8 boundary"
        );
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        if new_len < bytes.len() {
            wipe_bytes(&mut bytes[new_len..]);
            bytes.truncate(new_len);
        }
        self.0 = String::from_utf8(bytes).expect("truncated at verified UTF-8 boundary");
    }

    /// Extracts the inner `String` without wiping it, for legacy callers that own a `String`.
    pub(crate) fn into_inner_unwiped(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

impl fmt::Debug for WipedString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WipedString(..)")
    }
}

impl Drop for WipedString {
    fn drop(&mut self) {
        wipe_string(&mut self.0);
    }
}

/// Scope guard that wipes a borrowed `Vec<u8>` (including spare capacity) via `zeroize` on `Drop`,
/// guaranteeing cleanup on normal exit, early `?` return, and panic unwind.
pub struct VecWipeGuard<'a>(&'a mut Vec<u8>);

impl<'a> VecWipeGuard<'a> {
    pub fn new(buffer: &'a mut Vec<u8>) -> Self {
        Self(buffer)
    }
}

impl Deref for VecWipeGuard<'_> {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        self.0
    }
}

impl DerefMut for VecWipeGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0
    }
}

impl Drop for VecWipeGuard<'_> {
    fn drop(&mut self) {
        wipe_vec(self.0);
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use super::*;

    #[test]
    fn wipe_bytes_and_wipe_string_zero_in_place() {
        let mut raw = b"plaintext-secret-bytes".to_vec();
        wipe_bytes(&mut raw);
        assert!(raw.iter().all(|&b| b == 0));

        let mut text = String::with_capacity(64);
        text.push_str("master-encryption-secret\r\n");
        let original = (text.as_ptr(), text.len(), text.capacity());
        wipe_string(&mut text);
        assert_eq!((text.as_ptr(), text.len(), text.capacity()), original);
        assert!(text.bytes().all(|b| b == 0));
    }

    #[test]
    fn wiped_wrappers_redact_debug_and_truncate_in_place() {
        let bytes = WipedBytes::new(b"raw-secret".to_vec());
        assert!(!format!("{bytes:?}").contains("raw-secret"));

        let mut secret = WipedString::new("top-secret-value\r\n".to_owned());
        let ptr_before = secret.as_bytes().as_ptr();
        let trimmed_len = secret.as_str().trim_end_matches(['\r', '\n']).len();
        secret.truncate_and_wipe_tail(trimmed_len);
        assert_eq!(secret.as_str(), "top-secret-value");
        assert_eq!(
            secret.as_bytes().as_ptr(),
            ptr_before,
            "truncating trailing line breaks must not reallocate and leave an unwiped copy"
        );
        assert!(!format!("{secret:?}").contains("top-secret-value"));
    }

    #[test]
    fn vec_wipe_guard_wipes_on_normal_drop_and_panic_unwind() {
        let mut normal_buf = b"normal-drop-secret".to_vec();
        {
            let guard = VecWipeGuard::new(&mut normal_buf);
            assert_eq!(guard.as_slice(), b"normal-drop-secret");
        }
        assert_eq!(normal_buf.len(), b"normal-drop-secret".len());
        assert!(normal_buf.iter().all(|&b| b == 0));

        let mut unwind_buf = b"unwind-drop-secret".to_vec();
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            let _guard = VecWipeGuard::new(&mut unwind_buf);
            panic!("simulated panic while holding decrypted secret");
        }));
        assert!(panicked.is_err());
        assert_eq!(unwind_buf.len(), b"unwind-drop-secret".len());
        assert!(
            unwind_buf.iter().all(|&b| b == 0),
            "VecWipeGuard must wipe bytes even when unwinding from a panic"
        );
    }
}
