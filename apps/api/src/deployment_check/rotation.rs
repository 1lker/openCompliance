//! Offline only. The connection check cannot detect a disconnected worker about to reconnect.
use super::{Database, connect, inspect_ledger, sealed::COLUMNS};
use open_compliance_core::server_secret::{self, EncryptionSecret, Purpose};
use sqlx::{Connection, PgConnection};

const FAILED: &str = "Rotation failed. Keep servers stopped and check the database and both secrets before retrying.";
const BUSY: &str = "Stop all servers and disconnect other database clients before rotation.";

async fn require_exclusive(db: &mut PgConnection) -> Result<(), &'static str> {
    let busy: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_catalog.pg_stat_activity
          WHERE datname = current_database() AND pid <> pg_backend_pid()
          AND (backend_type = 'client backend' OR backend_type IS NULL))",
    )
    .fetch_one(db)
    .await
    .map_err(|_| FAILED)?;
    if busy {
        return Err(BUSY);
    }
    Ok(())
}

async fn verify(db: &mut PgConnection, secret: &EncryptionSecret) -> Result<(), &'static str> {
    for column in COLUMNS {
        for row in column.read(db, true).await.map_err(|_| FAILED)? {
            if !secret.can_open(row.purpose, &row.aad, &row.sealed) {
                return Err("Cannot verify every sealed value. No changes committed.");
            }
        }
    }
    Ok(())
}

pub(crate) async fn run() -> Result<(), &'static str> {
    let old = server_secret::configure()
        .ok()
        .flatten()
        .ok_or("Current encryption secret required.")?;
    let new = server_secret::replacement()
        .map_err(|_| "Valid OPEN_COMPLIANCE_NEW_ENCRYPTION_SECRET_FILE required.")?;
    let probe = old
        .seal_for(Purpose::ConnectorSetting, b"rotation", b"probe")
        .map_err(|_| FAILED)?;
    if new.can_open(Purpose::ConnectorSetting, b"rotation", &probe) {
        return Err("Replacement must differ from the current secret.");
    }

    let mut db = connect().await.ok_or(FAILED)?;
    let mut tx = db.begin().await.map_err(|_| FAILED)?;
    require_exclusive(&mut tx).await?;
    sqlx::query("SET LOCAL row_security = off")
        .execute(&mut *tx)
        .await
        .map_err(|_| FAILED)?;
    if !matches!(
        inspect_ledger(&mut tx).await.map_err(|_| FAILED)?,
        Database::Current
    ) {
        return Err("Rotation requires a current database schema.");
    }
    for column in COLUMNS {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "LOCK TABLE {} IN ACCESS EXCLUSIVE MODE NOWAIT",
            column.table
        )))
        .execute(&mut *tx)
        .await
        .map_err(|_| BUSY)?;
    }
    verify(&mut tx, &old).await?;
    for column in COLUMNS {
        // Each update changes ctid. Read locations afresh for each column under the table lock.
        let update = format!(
            "UPDATE {} SET {} = $1 WHERE ctid = $2::text::tid",
            column.table, column.name
        );
        for row in column.read(&mut tx, true).await.map_err(|_| FAILED)? {
            let sealed = old
                .open_for(row.purpose, &row.aad, &row.sealed, |plain| {
                    new.seal_for(row.purpose, &row.aad, plain).ok()
                })
                .ok_or(FAILED)?;
            let result = sqlx::query(sqlx::AssertSqlSafe(update.as_str()))
                .bind(sealed)
                .bind(row.location)
                .execute(&mut *tx)
                .await
                .map_err(|_| FAILED)?;
            if result.rows_affected() != 1 {
                return Err(FAILED);
            }
        }
    }
    verify(&mut tx, &new).await?;
    sqlx::query("SELECT pg_catalog.pg_stat_clear_snapshot()")
        .execute(&mut *tx)
        .await
        .map_err(|_| FAILED)?;
    require_exclusive(&mut tx).await?;
    tx.commit()
        .await
        .map_err(|_| "Commit outcome unknown. Keep servers stopped and verify both secrets.")
}
