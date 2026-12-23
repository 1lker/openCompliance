//! Seals, when the server starts, the sign-in secrets it kept before it had an encryption secret.
use super::sealed::COLUMNS;
use open_compliance_core::server_secret::EncryptionSecret;
use sqlx::{PgConnection, PgPool};

/// Where a server gets its encryption secret from.
const SETTINGS: &str = "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE, or the key service named in OPEN_COMPLIANCE_ENCRYPTION_SOURCE";

/// Seals what is not sealed yet, one row at a time: a start that is cut short or another server
/// starting beside this one leaves every row readable, and the next start does the rest. While a
/// sealed sign-in secret does not open, or the secret opens none of the values sealed earlier,
/// the rest stays as it is, because the server would otherwise need two secrets at once.
pub(crate) async fn seal_sign_in_secrets(
    pool: &PgPool,
    secret: Option<&EncryptionSecret>,
) -> Result<(), sqlx::Error> {
    let mut db = pool.acquire().await?;
    let unreadable = unreadable(&mut db, secret).await?;
    if unreadable > 0 {
        tracing::warn!(
            unreadable,
            "Sealed sign-in secrets do not open, because the encryption secret is missing or is not \
             the one they were sealed with. Codes from an authenticator app and connected sign-in \
             providers sign nobody in for them, and sign-in secrets kept without encryption stay \
             as they are. Put the earlier encryption secret back ({SETTINGS}) and restart. \
             Recovery codes and sign-in links still work"
        );
        return Ok(());
    }
    let Some(secret) = secret else {
        return Ok(());
    };
    let (mut sealed, mut checked) = (0_u64, false);
    for column in COLUMNS {
        for row in column.read_unsealed(&mut db).await? {
            if !checked && !belongs_here(&mut db, secret).await? {
                tracing::warn!(
                    "Sign-in secrets were not sealed: the encryption secret opens none of the \
                     values sealed earlier. Put the earlier one back ({SETTINGS}) and restart"
                );
                return Ok(());
            }
            checked = true;
            let Ok(value) = secret.seal_for(row.purpose, &row.aad, &row.sealed) else {
                tracing::warn!("A sign-in secret could not be sealed");
                continue;
            };
            sealed += column.replace_unsealed(&mut db, &row, value).await?;
        }
    }
    if sealed > 0 {
        tracing::info!(sealed, "Sealed sign-in secrets with the encryption secret");
    }
    Ok(())
}

/// How many sealed sign-in secrets `secret` does not open.
async fn unreadable(
    db: &mut PgConnection,
    secret: Option<&EncryptionSecret>,
) -> Result<usize, sqlx::Error> {
    let mut count = 0;
    for column in COLUMNS.iter().filter(|c| c.sealed_flag().is_some()) {
        count += column
            .read(db, true)
            .await?
            .iter()
            .filter(|row| {
                !secret.is_some_and(|secret| secret.can_open(row.purpose, &row.aad, &row.sealed))
            })
            .count();
    }
    Ok(count)
}

/// Whether `secret` opens a value this database holds sealed, or none is sealed yet.
async fn belongs_here(
    db: &mut PgConnection,
    secret: &EncryptionSecret,
) -> Result<bool, sqlx::Error> {
    let mut none_sealed = true;
    for column in COLUMNS {
        for row in column.read(db, true).await? {
            if secret.can_open(row.purpose, &row.aad, &row.sealed) {
                return Ok(true);
            }
            none_sealed = false;
        }
    }
    Ok(none_sealed)
}
