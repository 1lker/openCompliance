use sqlx::Connection;

use super::{DATABASE_CHECK_TIMEOUT, Database, connect, inspect_ledger, ledger_error};
use crate::{
    configured_evidence_store,
    installation_identity::{
        RecoveryDatabaseState, RecoveryPrivateEvidence, RecoveryTransientSignIn,
        RecoveryVerificationReport,
    },
};

pub(crate) type Report = RecoveryVerificationReport;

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
    let Some((has_sign_in, references)) = snapshot else {
        return Report {
            database: map_database(database),
            transient_sign_in: RecoveryTransientSignIn::NotChecked,
            private_evidence: RecoveryPrivateEvidence::NotChecked,
        };
    };
    Report {
        database: map_database(database),
        transient_sign_in: if has_sign_in {
            RecoveryTransientSignIn::Present
        } else {
            RecoveryTransientSignIn::Absent
        },
        private_evidence: verify_private_evidence(&references).await,
    }
}

async fn read_snapshot() -> (Database, Option<(bool, Vec<String>)>) {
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
        let snapshot = sqlx::query_as(
            "SELECT EXISTS (SELECT FROM sessions)
                 OR EXISTS (SELECT FROM access_codes)
                 OR EXISTS (SELECT FROM oidc_login_attempts),
                 ARRAY(SELECT artifact_digest FROM github_change_captures
                       WHERE artifact_digest IS NOT NULL AND tombstoned_at IS NULL
                       UNION SELECT content_digest FROM evidence_document_versions
                             WHERE tombstoned_at IS NULL
                       UNION SELECT content_digest FROM external_finding_report_files
                       UNION SELECT source_sha256 FROM prowler_scan_imports
                             WHERE tombstoned_at IS NULL
                       UNION SELECT redacted_content_digest FROM evidence_redactions
                             WHERE redacted_content_digest IS NOT NULL
                               AND tombstoned_at IS NULL)",
        )
        .fetch_one(&mut *tx)
        .await?;
        Ok((database, Some(snapshot)))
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
