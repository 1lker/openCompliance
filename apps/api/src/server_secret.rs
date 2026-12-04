//! The server encryption secret: one file the operator provides, from which each use derives its
//! own AES-256-GCM key with HKDF-SHA256 and an info string of its own. A key derived for one use
//! never opens what another use sealed. A new use adds a [`Purpose`] and its info string.

use std::io;

use ring::{
    aead::{AES_256_GCM, LessSafeKey, UnboundKey},
    digest::SHA256_OUTPUT_LEN,
    hkdf::{HKDF_SHA256, Prk, Salt},
};

use crate::{
    notifications::config::{Lookup, secret_file},
    oidc_routes::setting,
};

/// The setting naming the file that holds the server encryption secret.
pub(crate) const SETTING: &str = "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE";

/// What a derived key protects.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Purpose {
    /// The workspaces' private handoff signing keys.
    HandoffSigningKey,
}

impl Purpose {
    /// The HKDF info string that binds a derived key to this use.
    fn info(self) -> &'static [u8] {
        match self {
            Self::HandoffSigningKey => b"open-compliance/handoff-signing-key/v1",
        }
    }
}

/// The extracted secret. Its bytes never leave this value.
pub(crate) struct EncryptionSecret(Prk);

impl std::fmt::Debug for EncryptionSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EncryptionSecret(..)")
    }
}

impl EncryptionSecret {
    pub(crate) fn from_bytes(secret: &[u8]) -> Self {
        Self(Salt::new(HKDF_SHA256, &[]).extract(secret))
    }

    /// The AES-256-GCM key for `purpose`.
    pub(crate) fn key(&self, purpose: Purpose) -> LessSafeKey {
        let key = self
            .0
            .expand(&[purpose.info()], &AES_256_GCM)
            .map(UnboundKey::from)
            .expect("an AES-256 key length is a valid HKDF-SHA256 output length");
        LessSafeKey::new(key)
    }
}

/// Reads the secret at startup. `None` when unset: what needs it then answers that it is not set
/// up. A missing, unreadable, empty or short secret stops the server.
pub(crate) fn configure() -> io::Result<Option<EncryptionSecret>> {
    configure_with(&setting)
}

pub(crate) fn configure_with(lookup: Lookup<'_>) -> io::Result<Option<EncryptionSecret>> {
    if lookup(SETTING).is_none() {
        return Ok(None);
    }
    let secret = secret_file(lookup, SETTING)?;
    // HKDF-SHA256 needs input keying material at least as long as its output to give a full-strength key.
    if secret.len() < SHA256_OUTPUT_LEN {
        return Err(io::Error::other(format!(
            "{SETTING} must name a file holding at least {SHA256_OUTPUT_LEN} bytes"
        )));
    }
    Ok(Some(EncryptionSecret::from_bytes(secret.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_or_missing_secret_is_refused_and_unset_means_not_set_up() {
        let directory = tempfile::tempdir().unwrap();
        let short = directory.path().join("short");
        std::fs::write(&short, "too short\n").unwrap();
        let long = directory.path().join("long");
        std::fs::write(&long, format!("{}\n", "k".repeat(SHA256_OUTPUT_LEN))).unwrap();
        let path = |file: &std::path::Path| file.to_str().unwrap().to_owned();
        assert!(configure_with(&|_| None).unwrap().is_none());
        assert!(configure_with(&|_| Some(path(&short))).is_err());
        assert!(configure_with(&|_| Some(path(&directory.path().join("missing")))).is_err());
        assert!(configure_with(&|_| Some(path(&long))).unwrap().is_some());
    }

    #[test]
    fn the_secret_never_prints() {
        let secret = EncryptionSecret::from_bytes(&[3; SHA256_OUTPUT_LEN]);
        assert!(!format!("{secret:?}").contains('3'));
    }
}
