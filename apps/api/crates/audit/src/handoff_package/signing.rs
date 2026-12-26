//! The workspace's handoff signing keys: generated on this server, stored sealed with a key
//! derived from the server encryption secret, and opened only to sign a manifest.
//!
//! The private key is never returned, logged or stored in clear. Retired keys keep their public
//! part so packages they signed still verify.

use std::{fmt, io, sync::Arc};

use aws_lc_rs::signature::{KeyPair as _, ML_DSA_65_SIGNING, PqdsaKeyPair};
use chrono::{DateTime, Utc};
use ring::{
    aead::LessSafeKey,
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::manifest::fingerprint;
use crate::{
    access::{self, Member},
    members::store,
    people::{PersonRef, person_sql},
    server_secret::{self, EncryptionSecret, Purpose},
};

pub const KEY_CREATED: &str = "handoff_signing_key_created";
pub const KEY_ROTATED: &str = "handoff_signing_key_rotated";

/// The key that seals the private signing keys. Its bytes never leave this value.
pub struct SigningSecret(LessSafeKey);

impl fmt::Debug for SigningSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SigningSecret(..)")
    }
}

/// Reads the server encryption secret at startup. `None` when unset: export then answers that
/// signing is not set up. An unreadable or short secret stops the server.
pub fn configure() -> io::Result<Option<Arc<SigningSecret>>> {
    Ok(server_secret::configure()?.map(|secret| Arc::new(SigningSecret::new(&secret))))
}

impl SigningSecret {
    pub(crate) fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::HandoffSigningKey))
    }

    /// The signing secret derived from raw server secret bytes.
    #[cfg(any(test, feature = "test-support"))]
    pub fn derive(secret: &[u8]) -> Self {
        Self::new(&EncryptionSecret::from_bytes(secret))
    }

    fn seal(&self, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, SigningError> {
        server_secret::seal(&self.0, aad, plain).map_err(|_| SigningError::Unavailable)
    }

    fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Ed25519KeyPair, SigningError> {
        server_secret::open(&self.0, aad, sealed, |plain| {
            Ed25519KeyPair::from_pkcs8(plain).ok()
        })
        .ok_or(SigningError::Unreadable)
    }
}

/// Why a manifest cannot be signed.
#[derive(Debug, Eq, PartialEq)]
pub enum SigningError {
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
    #[schema(required = true)]
    pub(crate) ml_dsa_fingerprint: Option<String>,
    #[schema(required = true)]
    pub(crate) ml_dsa_public_key: Option<String>,
    /// When the key started signing.
    pub(crate) activated_at: DateTime<Utc>,
    /// When the key stopped signing; packages it signed still verify with its public key.
    #[schema(required = true)]
    pub(crate) retired_at: Option<DateTime<Utc>>,
    /// The operator who created or rotated in the key; null when the server created the
    /// workspace's first key for an export.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub(crate) created_by: Option<PersonRef>,
    /// The export the server created the key for, when no operator created it.
    #[schema(required = true)]
    pub(crate) created_for_export_id: Option<String>,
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
                k.ml_dsa_fingerprint, replace(encode(k.ml_dsa_public_key, 'base64'), chr(10), '') AS ml_dsa_public_key,
                k.activated_at, k.retired_at, ",
        person_sql!("k.workspace_id", "k.created_by_member_id"),
        " AS created_by, k.created_by_export_id::text AS created_for_export_id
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

/// Retires the active key, if any, and creates a new one that signs from now on. The active key
/// is locked first, so a concurrent rotation waits and then rotates the key this one creates.
/// Activity records a creation or rotation only for a key this call inserted.
pub(crate) async fn rotate(
    connection: &mut PgConnection,
    secret: &SigningSecret,
    member: &Member,
    request_id: &str,
) -> Result<(), RotateError> {
    sqlx::query(
        "SELECT id FROM handoff_signing_keys
         WHERE workspace_id = $1 AND retired_at IS NULL FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .fetch_optional(&mut *connection)
    .await?;
    let retired = sqlx::query(
        "UPDATE handoff_signing_keys SET retired_at = statement_timestamp(), retired_by_member_id = $2
         WHERE workspace_id = $1 AND retired_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await?
    .rows_affected();
    if create(
        connection,
        secret,
        &member.workspace_id,
        Some((&member.member_id, request_id)),
    )
    .await?
    .is_none()
    {
        return Ok(());
    }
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
    InputDatabase(sqlx::Error),
    Database(sqlx::Error),
    /// No key could be generated or sealed.
    Unavailable,
}

impl From<sqlx::Error> for RotateError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

struct MlDsaKey {
    public: Vec<u8>,
    sealed: Vec<u8>,
}

impl MlDsaKey {
    fn generate(secret: &SigningSecret, workspace: &str) -> Result<Self, RotateError> {
        let pair =
            PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|_| RotateError::Unavailable)?;
        let document = pair.to_pkcs8v1().map_err(|_| RotateError::Unavailable)?;
        let public = pair.public_key().as_ref().to_vec();
        let sealed = secret
            .seal(&aad(workspace, &public), document.as_ref())
            .map_err(|_| RotateError::Unavailable)?;
        Ok(Self { public, sealed })
    }
}

/// Inserts a new active key unless another one became active first. Returns its ID when it did.
/// `operator` is the member and request ID of an operator's rotation; without it the server
/// creates the key for an export.
async fn create(
    connection: &mut PgConnection,
    secret: &SigningSecret,
    workspace: &str,
    operator: Option<(&str, &str)>,
) -> Result<Option<i64>, RotateError> {
    let random = SystemRandom::new();
    let document = Ed25519KeyPair::generate_pkcs8(&random).map_err(|_| RotateError::Unavailable)?;
    let pair =
        Ed25519KeyPair::from_pkcs8(document.as_ref()).map_err(|_| RotateError::Unavailable)?;
    let public_key = pair.public_key().as_ref().to_vec();
    let sealed = secret
        .seal(&aad(workspace, &public_key), document.as_ref())
        .map_err(|_| RotateError::Unavailable)?;
    let ml = MlDsaKey::generate(secret, workspace)?;
    let inserted = sqlx::query_scalar::<_, i64>(
        "INSERT INTO handoff_signing_keys
         (workspace_id, public_key, fingerprint, sealed_private_key, created_by_member_id, request_id,
          ml_dsa_public_key, ml_dsa_fingerprint, ml_dsa_sealed_private_key)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (workspace_id) WHERE retired_at IS NULL DO NOTHING
         RETURNING id",
    )
    .bind(workspace)
    .bind(&public_key)
    .bind(fingerprint(&public_key))
    .bind(&sealed)
    .bind(operator.map(|(member, _)| member))
    .bind(operator.map(|(_, request)| request))
    .bind(&ml.public)
    .bind(fingerprint(&ml.public))
    .bind(ml.sealed)
    .fetch_optional(connection)
    .await
    .map_err(|error| {
        if operator.is_some() {
            RotateError::InputDatabase(error)
        } else {
            RotateError::Database(error)
        }
    })?;
    Ok(inserted)
}

/// When the workspace has no signing key yet, takes the workspace lock that operator writes take,
/// so the export that creates the first key and an operator's rotation run one after the other.
/// Call it before the export takes any row lock, in the order operator writes lock.
pub(crate) async fn lock_before_first_key(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM handoff_signing_keys WHERE workspace_id = $1 AND retired_at IS NULL)",
    )
    .bind(workspace)
    .fetch_one(&mut *connection)
    .await?;
    if !exists {
        store::lock_workspace(connection, workspace).await?;
    }
    Ok(())
}

/// The active key, created by the server first when the workspace has none, held for the rest of
/// the transaction. Two exports that both find no key insert one: the second waits for the
/// first and then signs with its key.
pub(crate) async fn active(
    connection: &mut PgConnection,
    secret: &SigningSecret,
    workspace: &str,
) -> Result<ActiveKey, RotateError> {
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM handoff_signing_keys WHERE workspace_id = $1 AND retired_at IS NULL)",
    )
    .bind(workspace)
    .fetch_one(&mut *connection)
    .await?;
    let created = if exists {
        None
    } else {
        create(connection, secret, workspace, None).await?
    };
    // Only the upgrade path needs an exclusive lock. A concurrent exporter
    // rechecks the predicate after waiting and reads the winner's key below.
    let legacy = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM handoff_signing_keys WHERE workspace_id = $1
         AND retired_at IS NULL AND ml_dsa_public_key IS NULL FOR UPDATE",
    )
    .bind(workspace)
    .fetch_optional(&mut *connection)
    .await?;
    if let Some(id) = legacy {
        let ml = MlDsaKey::generate(secret, workspace)?;
        sqlx::query(
            "UPDATE handoff_signing_keys SET ml_dsa_public_key = $3, ml_dsa_fingerprint = $4,
             ml_dsa_sealed_private_key = $5 WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(id)
        .bind(&ml.public)
        .bind(fingerprint(&ml.public))
        .bind(ml.sealed)
        .execute(&mut *connection)
        .await?;
    }
    let mut key = sqlx::query_as::<_, ActiveKey>(
        "SELECT id, public_key, sealed_private_key AS sealed, ml_dsa_public_key,
                ml_dsa_sealed_private_key FROM handoff_signing_keys
         WHERE workspace_id = $1 AND retired_at IS NULL FOR SHARE",
    )
    .bind(workspace)
    .fetch_one(connection)
    .await?;
    key.created_here = created == Some(key.id);
    Ok(key)
}

/// Records which export the server created `key` for, in that export's transaction.
pub(crate) async fn record_created_for_export(
    connection: &mut PgConnection,
    workspace: &str,
    key: &ActiveKey,
    export: i64,
) -> Result<(), sqlx::Error> {
    if !key.created_here {
        return Ok(());
    }
    sqlx::query(
        "UPDATE handoff_signing_keys SET created_by_export_id = $3
         WHERE workspace_id = $1 AND id = $2 AND created_by_member_id IS NULL",
    )
    .bind(workspace)
    .bind(key.id)
    .bind(export)
    .execute(connection)
    .await?;
    Ok(())
}

/// The key that signs the next package. Its private part stays sealed until [`ActiveKey::sign`].
#[derive(FromRow)]
pub struct ActiveKey {
    pub ml_dsa_public_key: Vec<u8>,
    ml_dsa_sealed_private_key: Vec<u8>,
    pub(crate) id: i64,
    /// Whether this transaction created the key for its export.
    #[sqlx(skip)]
    created_here: bool,
    pub public_key: Vec<u8>,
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
    pub fn sign_ml_dsa(
        &self,
        secret: &SigningSecret,
        workspace: &str,
        message: &[u8],
    ) -> Result<Vec<u8>, SigningError> {
        let pair = server_secret::open(
            &secret.0,
            &aad(workspace, &self.ml_dsa_public_key),
            &self.ml_dsa_sealed_private_key,
            |plain| PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, plain).ok(),
        )
        .ok_or(SigningError::Unreadable)?;
        if pair.public_key().as_ref() != self.ml_dsa_public_key.as_slice() {
            return Err(SigningError::Unreadable);
        }
        let mut signature = vec![0; pair.algorithm().signature_len()];
        let len = pair
            .sign(message, &mut signature)
            .map_err(|_| SigningError::Unavailable)?;
        signature.truncate(len);
        Ok(signature)
    }

    /// The detached signature over `message`.
    pub fn sign(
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

/// The public key an export of `workspace` would sign with, found or created as the export does, in
/// its own transaction.
#[cfg(any(test, feature = "test-support"))]
pub async fn first_key(
    pool: sqlx::PgPool,
    secret: Arc<SigningSecret>,
    workspace: String,
) -> Vec<u8> {
    let mut tx = pool.begin().await.unwrap();
    lock_before_first_key(&mut tx, &workspace).await.unwrap();
    let key = active(&mut tx, &secret, &workspace).await.unwrap();
    tx.commit().await.unwrap();
    key.public_key
}

/// A freshly generated key sealed for `workspace`, as the database would hold it.
#[cfg(any(test, feature = "test-support"))]
pub fn test_key(secret: &SigningSecret, workspace: &str) -> ActiveKey {
    let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(document.as_ref()).unwrap();
    let public_key = pair.public_key().as_ref().to_vec();
    let ml = MlDsaKey::generate(secret, workspace).unwrap();
    ActiveKey {
        ml_dsa_public_key: ml.public,
        ml_dsa_sealed_private_key: ml.sealed,
        id: 1,
        created_here: false,
        sealed: secret
            .seal(&aad(workspace, &public_key), document.as_ref())
            .unwrap(),
        public_key,
    }
}

#[cfg(test)]
mod tests {
    use ring::{
        digest::SHA256_OUTPUT_LEN,
        signature::{ED25519, UnparsedPublicKey},
    };

    use super::*;

    fn secret() -> SigningSecret {
        SigningSecret::derive(&[3; SHA256_OUTPUT_LEN])
    }

    #[test]
    fn a_sealed_key_signs_only_with_the_same_secret_and_workspace() {
        let secret = secret();
        let key = test_key(&secret, "northwind");
        let signature = key.sign_ml_dsa(&secret, "northwind", b"manifest").unwrap();
        aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ML_DSA_65,
            &key.ml_dsa_public_key,
        )
        .verify(b"manifest", &signature)
        .unwrap();
        assert_eq!(
            key.sign_ml_dsa(&secret, "contoso", b"m"),
            Err(SigningError::Unreadable)
        );
        assert_eq!(
            key.sign_ml_dsa(
                &SigningSecret::derive(&[4; SHA256_OUTPUT_LEN]),
                "northwind",
                b"m"
            ),
            Err(SigningError::Unreadable)
        );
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
}
