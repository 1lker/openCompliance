use super::{AppError, PgConnection, db, unavailable};
use open_compliance_core::{
    canonical_json::{sha256_from_hex, sha256_hex},
    server_secret::{EncryptionSecret, Purpose},
};
use ring::{
    rand::SystemRandom,
    signature::{self, Ed25519KeyPair, KeyPair},
};

fn aad(workspace: &str, public: &[u8]) -> Vec<u8> {
    [workspace.as_bytes(), &[0], public].concat()
}

pub(super) async fn key(
    tx: &mut PgConnection,
    workspace: &str,
    secret: &EncryptionSecret,
) -> Result<Ed25519KeyPair, AppError> {
    let query = "SELECT public_key,sealed_private_key FROM document_seal_keys WHERE workspace_id=$1 FOR SHARE";
    let stored: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as(query)
        .bind(workspace)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
    let (public, sealed) = if let Some(row) = stored {
        row
    } else {
        let pkcs8 =
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| unavailable())?;
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| unavailable())?;
        let public = pair.public_key().as_ref();
        let sealed = secret
            .seal_for(
                Purpose::DocumentSealKey,
                &aad(workspace, public),
                pkcs8.as_ref(),
            )
            .map_err(|_| unavailable())?;
        sqlx::query("INSERT INTO document_seal_keys(workspace_id,public_key,sealed_private_key) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING")
        .bind(workspace).bind(public).bind(sealed).execute(&mut *tx).await.map_err(db)?;
        sqlx::query_as(query)
            .bind(workspace)
            .fetch_one(tx)
            .await
            .map_err(db)?
    };
    secret
        .open_for(
            Purpose::DocumentSealKey,
            &aad(workspace, &public),
            &sealed,
            |plain| Ed25519KeyPair::from_pkcs8(plain).ok(),
        )
        .filter(|k| k.public_key().as_ref() == public)
        .ok_or_else(unavailable)
}

/// Verifies the seal of the file with the digest `hash`, which the caller checked the file against.
pub(super) fn verify(
    hash: &str,
    id: &str,
    public: &[u8],
    signature: &[u8],
) -> Result<(), AppError> {
    if sha256_hex(public) != id {
        return Err(unavailable());
    }
    let digest = sha256_from_hex(hash).ok_or_else(unavailable)?;
    signature::UnparsedPublicKey::new(&signature::ED25519, public)
        .verify(&digest, signature)
        .map_err(|_| unavailable())
}
