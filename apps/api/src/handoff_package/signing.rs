//! The workspace's handoff signing keys: generated on this server, stored sealed with a
//! key-encryption key derived from a server secret, and opened only to sign a manifest.
//!
//! The private key is never returned, logged or stored in clear. Retired keys keep their public
//! part so packages they signed still verify.

use std::{fmt, io, sync::Arc};

use chrono::{DateTime, Utc};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    digest::SHA256_OUTPUT_LEN,
    hkdf::{HKDF_SHA256, Salt},
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::manifest::fingerprint;
use crate::{
    access::{self, Member},
    notifications::config::{Lookup, secret_file},
    oidc_routes::setting,
    people::{PersonRef, person_sql},
};

/// The file holding the server secret the key-encryption key is derived from.
pub(crate) const SECRET_SETTING: &str = "OPEN_COMPLIANCE_HANDOFF_SIGNING_SECRET_FILE";
/// Binds the derived key to this one use.
const KEY_ENCRYPTION_LABEL: &[u8] = b"open-compliance handoff signing key-encryption key v1";
pub(crate) const KEY_CREATED: &str = "handoff_signing_key_created";
pub(crate) const KEY_ROTATED: &str = "handoff_signing_key_rotated";

/// The key-encryption key. Its bytes never leave this value.
pub(crate) struct SigningSecret(LessSafeKey);

impl fmt::Debug for SigningSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SigningSecret(..)")
    }
}

/// Reads the signing secret at startup. `None` when unset: export then answers that signing is
/// not set up. An unreadable or short secret stops the server.
pub(crate) fn configure() -> io::Result<Option<Arc<SigningSecret>>> {
    configure_with(&setting)
}

pub(crate) fn configure_with(lookup: Lookup<'_>) -> io::Result<Option<Arc<SigningSecret>>> {
    if lookup(SECRET_SETTING).is_none() {
        return Ok(None);
    }
    let secret = secret_file(lookup, SECRET_SETTING)?;
    // HKDF-SHA256 needs input keying material at least as long as its output to give a full-strength key.
    if secret.len() < SHA256_OUTPUT_LEN {
        return Err(io::Error::other(format!(
            "{SECRET_SETTING} must name a file holding at least {SHA256_OUTPUT_LEN} bytes"
        )));
    }
    Ok(Some(Arc::new(SigningSecret::derive(secret.as_bytes()))))
}

impl SigningSecret {
    pub(crate) fn derive(secret: &[u8]) -> Self {
        let key = Salt::new(HKDF_SHA256, &[])
            .extract(secret)
            .expand(&[KEY_ENCRYPTION_LABEL], &AES_256_GCM)
            .map(UnboundKey::from)
            .expect("an AES-256 key length is a valid HKDF-SHA256 output length");
        Self(LessSafeKey::new(key))
    }

    fn seal(&self, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, SigningError> {
        let mut nonce = [0; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| SigningError::Unavailable)?;
        let mut sealed = plain.to_vec();
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut sealed,
            )
            .map_err(|_| SigningError::Unavailable)?;
        let mut out = nonce.to_vec();
        out.append(&mut sealed);
        Ok(out)
    }

    fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Ed25519KeyPair, SigningError> {
        if sealed.len() < NONCE_LEN {
            return Err(SigningError::Unreadable);
        }
        let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
        let nonce =
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| SigningError::Unreadable)?;
        let mut buffer = ciphertext.to_vec();
        let pair = self
            .0
            .open_in_place(nonce, Aad::from(aad), &mut buffer)
            .map_err(|_| SigningError::Unreadable)
            .and_then(|plain| {
                Ed25519KeyPair::from_pkcs8(plain).map_err(|_| SigningError::Unreadable)
            });
        buffer.fill(0);
        pair
    }
}

/// Why a manifest cannot be signed.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum SigningError {
    /// The stored key cannot be opened with the configured secret, for example after the secret changed.
    Unreadable,
    Unavailable,
}

/// A signing key as operators see it: never the private part.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SigningKey {
    pub(crate) id: String,
    /// The raw Ed25519 public key, base64-encoded.
    pub(crate) public_key: String,
    /// SHA-256 of the raw public key, in groups for reading aloud.
    pub(crate) fingerprint: String,
    /// When the key started signing.
    pub(crate) activated_at: DateTime<Utc>,
    /// When the key stopped signing; packages it signed still verify with its public key.
    #[schema(required = true)]
    pub(crate) retired_at: Option<DateTime<Utc>>,
    /// Who created the key.
    #[sqlx(json)]
    pub(crate) created_by: PersonRef,
}

fn aad(workspace: &str, public_key: &[u8]) -> Vec<u8> {
    let mut aad = workspace.as_bytes().to_vec();
    aad.push(0);
    aad.extend_from_slice(public_key);
    aad
}

/// One page of the workspace's keys, newest first: the active key, then retired ones. The next
/// page starts after the key ID `after`.
pub(crate) async fn list(
    connection: &mut PgConnection,
    workspace: &str,
    after: Option<i64>,
    limit: i64,
) -> Result<Vec<SigningKey>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT k.id::text AS id, encode(k.public_key, 'base64') AS public_key, k.fingerprint,
                k.activated_at, k.retired_at, ",
        person_sql!("k.workspace_id", "k.created_by_member_id"),
        " AS created_by
         FROM handoff_signing_keys k
         WHERE k.workspace_id = $1 AND ($2::bigint IS NULL OR k.id < $2)
         ORDER BY k.id DESC LIMIT $3"
    ))
    .bind(workspace)
    .bind(after)
    .bind(limit)
    .fetch_all(connection)
    .await
}

/// Retires the active key, if any, and creates a new one that signs from now on.
pub(crate) async fn rotate(
    connection: &mut PgConnection,
    secret: &SigningSecret,
    member: &Member,
    request_id: &str,
) -> Result<(), RotateError> {
    let retired = sqlx::query(
        "UPDATE handoff_signing_keys SET retired_at = statement_timestamp(), retired_by_member_id = $2
         WHERE workspace_id = $1 AND retired_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await?
    .rows_affected();
    create(connection, secret, member, Some(request_id)).await?;
    let kind = if retired > 0 {
        KEY_ROTATED
    } else {
        KEY_CREATED
    };
    access::event(
        connection,
        &member.workspace_id,
        &member.member_id,
        kind,
        None,
    )
    .await?;
    Ok(())
}

#[derive(Debug)]
pub(crate) enum RotateError {
    Database(sqlx::Error),
    /// No key could be generated or sealed.
    Unavailable,
}

impl From<sqlx::Error> for RotateError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// Inserts a new active key unless another one became active first. Returns whether it did.
async fn create(
    connection: &mut PgConnection,
    secret: &SigningSecret,
    member: &Member,
    request_id: Option<&str>,
) -> Result<bool, RotateError> {
    let random = SystemRandom::new();
    let document = Ed25519KeyPair::generate_pkcs8(&random).map_err(|_| RotateError::Unavailable)?;
    let pair =
        Ed25519KeyPair::from_pkcs8(document.as_ref()).map_err(|_| RotateError::Unavailable)?;
    let public_key = pair.public_key().as_ref().to_vec();
    let sealed = secret
        .seal(&aad(&member.workspace_id, &public_key), document.as_ref())
        .map_err(|_| RotateError::Unavailable)?;
    let inserted = sqlx::query(
        "INSERT INTO handoff_signing_keys
         (workspace_id, public_key, fingerprint, sealed_private_key, created_by_member_id, request_id)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (workspace_id) WHERE retired_at IS NULL DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(&public_key)
    .bind(fingerprint(&public_key))
    .bind(&sealed)
    .bind(&member.member_id)
    .bind(request_id)
    .execute(connection)
    .await?
    .rows_affected();
    Ok(inserted > 0)
}

/// The active key, created first when the workspace has none, held for the rest of the transaction.
pub(crate) async fn active(
    connection: &mut PgConnection,
    secret: &SigningSecret,
    member: &Member,
) -> Result<ActiveKey, RotateError> {
    if create_first(connection, secret, member).await? {
        access::event(
            &mut *connection,
            &member.workspace_id,
            &member.member_id,
            KEY_CREATED,
            None,
        )
        .await?;
    }
    let (id, public_key, sealed) = sqlx::query_as::<_, (i64, Vec<u8>, Vec<u8>)>(
        "SELECT id, public_key, sealed_private_key FROM handoff_signing_keys
         WHERE workspace_id = $1 AND retired_at IS NULL FOR SHARE",
    )
    .bind(&member.workspace_id)
    .fetch_one(connection)
    .await?;
    Ok(ActiveKey {
        id,
        public_key,
        sealed,
    })
}

async fn create_first(
    connection: &mut PgConnection,
    secret: &SigningSecret,
    member: &Member,
) -> Result<bool, RotateError> {
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM handoff_signing_keys WHERE workspace_id = $1 AND retired_at IS NULL)",
    )
    .bind(&member.workspace_id)
    .fetch_one(&mut *connection)
    .await?;
    if exists {
        return Ok(false);
    }
    create(connection, secret, member, None).await
}

/// The key that signs the next package. Its private part stays sealed until [`ActiveKey::sign`].
pub(crate) struct ActiveKey {
    pub(crate) id: i64,
    pub(crate) public_key: Vec<u8>,
    sealed: Vec<u8>,
}

impl fmt::Debug for ActiveKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ActiveKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl ActiveKey {
    /// The detached signature over `message`.
    pub(crate) fn sign(
        &self,
        secret: &SigningSecret,
        workspace: &str,
        message: &[u8],
    ) -> Result<Vec<u8>, SigningError> {
        let pair = secret.open(&aad(workspace, &self.public_key), &self.sealed)?;
        if pair.public_key().as_ref() != self.public_key.as_slice() {
            return Err(SigningError::Unreadable);
        }
        Ok(pair.sign(message).as_ref().to_vec())
    }
}

/// A freshly generated key sealed for `workspace`, as the database would hold it.
#[cfg(test)]
pub(crate) fn test_key(secret: &SigningSecret, workspace: &str) -> ActiveKey {
    let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(document.as_ref()).unwrap();
    let public_key = pair.public_key().as_ref().to_vec();
    ActiveKey {
        id: 1,
        sealed: secret
            .seal(&aad(workspace, &public_key), document.as_ref())
            .unwrap(),
        public_key,
    }
}

#[cfg(test)]
mod tests {
    use ring::signature::{ED25519, UnparsedPublicKey};

    use super::*;

    fn secret() -> SigningSecret {
        SigningSecret::derive(&[3; SHA256_OUTPUT_LEN])
    }

    #[test]
    fn a_sealed_key_signs_only_with_the_same_secret_and_workspace() {
        let secret = secret();
        let key = test_key(&secret, "northwind");
        let signature = key.sign(&secret, "northwind", b"manifest").unwrap();
        UnparsedPublicKey::new(&ED25519, &key.public_key)
            .verify(b"manifest", &signature)
            .unwrap();
        assert_eq!(
            key.sign(
                &SigningSecret::derive(&[4; SHA256_OUTPUT_LEN]),
                "northwind",
                b"m"
            ),
            Err(SigningError::Unreadable)
        );
        assert_eq!(
            key.sign(&secret, "contoso", b"m"),
            Err(SigningError::Unreadable)
        );
    }

    #[test]
    fn the_sealed_key_holds_no_clear_private_bytes() {
        let secret = secret();
        let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let sealed = secret.seal(b"aad", document.as_ref()).unwrap();
        // The PKCS#8 document ends with the public key and starts its seed after a fixed prefix;
        // neither any 16-byte window of the document appears in what is stored.
        for window in document.as_ref().windows(16) {
            assert!(!sealed.windows(16).any(|stored| stored == window));
        }
        assert!(!format!("{:?}", secret).contains('3'));
    }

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
}
