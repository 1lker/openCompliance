use super::sealed::{self, SealedRecord};
use open_compliance_core::server_secret;
use sqlx::Connection;

use super::{DATABASE_CHECK_TIMEOUT, Database, connect, inspect_ledger, ledger_error};
use crate::{
    configured_evidence_store,
    installation_identity::{
        RecoveryDatabaseState, RecoveryEncryptionSecret, RecoveryPrivateEvidence,
        RecoveryTransientSignIn, RecoveryVerificationReport,
    },
};

pub(crate) type Report = RecoveryVerificationReport;

struct RecoverySnapshot {
    has_sign_in: bool,
    evidence_references: Vec<String>,
    sealed_records: Vec<SealedRecord>,
}

fn map_database(database: Database) -> RecoveryDatabaseState {
    match database {
        Database::Unavailable => RecoveryDatabaseState::Unavailable,
        Database::Empty => RecoveryDatabaseState::Empty,
        Database::Pending => RecoveryDatabaseState::Pending,
        Database::Incompatible => RecoveryDatabaseState::Incompatible,
        Database::Current => RecoveryDatabaseState::Current,
    }
}

pub(crate) async fn inspect() -> Report {
    let (database, snapshot) = tokio::time::timeout(DATABASE_CHECK_TIMEOUT, read_snapshot())
        .await
        .unwrap_or((Database::Unavailable, None));
    let Some(snapshot) = snapshot else {
        return Report {
            database: map_database(database),
            transient_sign_in: RecoveryTransientSignIn::NotChecked,
            private_evidence: RecoveryPrivateEvidence::NotChecked,
            encryption_secret: Some(RecoveryEncryptionSecret::NotChecked),
        };
    };
    Report {
        database: map_database(database),
        transient_sign_in: if snapshot.has_sign_in {
            RecoveryTransientSignIn::Present
        } else {
            RecoveryTransientSignIn::Absent
        },
        private_evidence: verify_private_evidence(&snapshot.evidence_references).await,
        encryption_secret: Some(verify_encryption_secret(&snapshot.sealed_records)),
    }
}

async fn read_snapshot() -> (Database, Option<RecoverySnapshot>) {
    let unavailable = (Database::Unavailable, None);
    let Some(mut connection) = connect().await else {
        return unavailable;
    };
    let Ok(mut tx) = connection
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
    else {
        return unavailable;
    };

    let inspected = async {
        let database = inspect_ledger(&mut tx).await?;
        if !matches!(database, Database::Current) {
            return Ok((database, None));
        }
        let (has_sign_in, evidence_references): (bool, Vec<String>) = sqlx::query_as(
            "SELECT EXISTS (SELECT FROM sessions)
                 OR EXISTS (SELECT FROM access_codes)
                 OR EXISTS (SELECT FROM oidc_login_attempts)
                 OR EXISTS (SELECT FROM identity_invitations)
                 OR EXISTS (SELECT FROM first_setup_token)
                 OR EXISTS (SELECT FROM sign_in_challenges)
                 OR EXISTS (SELECT FROM passkey_registrations)
                 OR EXISTS (SELECT FROM passkey_sign_ins)
                 OR EXISTS (SELECT FROM password_resets)
                 OR EXISTS (SELECT FROM provider_sign_ins),
                 ARRAY(SELECT DISTINCT digest FROM live_evidence_objects)",
        )
        .fetch_one(&mut *tx)
        .await?;

        let mut sealed_records = Vec::new();
        for column in sealed::COLUMNS {
            sealed_records.extend(column.read(&mut tx, false).await?);
        }

        Ok((
            database,
            Some(RecoverySnapshot {
                has_sign_in,
                evidence_references,
                sealed_records,
            }),
        ))
    }
    .await;
    if tx.rollback().await.is_err() {
        return unavailable;
    }
    inspected.unwrap_or_else(|error| (ledger_error(error), None))
}

async fn verify_private_evidence(references: &[String]) -> RecoveryPrivateEvidence {
    match configured_evidence_store() {
        Err(_) => RecoveryPrivateEvidence::InvalidStore,
        Ok(_) if references.is_empty() => RecoveryPrivateEvidence::NotReferenced,
        Ok(None) => RecoveryPrivateEvidence::StoreRequired,
        Ok(Some(store)) => {
            for digest in references {
                if store.read(digest).await.is_err() {
                    return RecoveryPrivateEvidence::Unverified;
                }
            }
            RecoveryPrivateEvidence::Verified
        }
    }
}

fn verify_encryption_secret(records: &[SealedRecord]) -> RecoveryEncryptionSecret {
    match server_secret::configure() {
        Err(_) => RecoveryEncryptionSecret::InvalidSecret,
        Ok(_) if records.is_empty() => RecoveryEncryptionSecret::NotReferenced,
        Ok(None) => RecoveryEncryptionSecret::SecretRequired,
        Ok(Some(secret)) => {
            if records
                .iter()
                .all(|record| secret.can_open(record.purpose, &record.aad, &record.sealed))
            {
                RecoveryEncryptionSecret::Verified
            } else {
                RecoveryEncryptionSecret::Unverified
            }
        }
    }
}
