use serde::Serialize;
use sqlx::Connection;

use super::{DATABASE_CHECK_TIMEOUT, Database, connect, inspect_ledger, ledger_error};
use crate::configured_evidence_store;

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum TransientSignIn {
    Absent,
    Present,
    NotChecked,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum PrivateEvidence {
    Verified,
    NotReferenced,
    StoreRequired,
    InvalidStore,
    Unverified,
    NotChecked,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Report {
    database: Database,
    transient_sign_in: TransientSignIn,
    private_evidence: PrivateEvidence,
}

impl Report {
    pub(crate) fn ready(&self) -> bool {
        matches!(self.database, Database::Current)
            && matches!(self.transient_sign_in, TransientSignIn::Absent)
            && matches!(
                self.private_evidence,
                PrivateEvidence::Verified | PrivateEvidence::NotReferenced
            )
    }
}

pub(crate) async fn inspect() -> Report {
    let (database, snapshot) = tokio::time::timeout(DATABASE_CHECK_TIMEOUT, read_snapshot())
        .await
        .unwrap_or((Database::Unavailable, None));
    let Some((has_sign_in, references)) = snapshot else {
        return Report {
            database,
            transient_sign_in: TransientSignIn::NotChecked,
            private_evidence: PrivateEvidence::NotChecked,
        };
    };
    Report {
        database,
        transient_sign_in: if has_sign_in {
            TransientSignIn::Present
        } else {
            TransientSignIn::Absent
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
                       WHERE artifact_digest IS NOT NULL
                       UNION SELECT content_digest FROM evidence_document_versions
                       UNION SELECT content_digest FROM external_finding_report_files)",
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

async fn verify_private_evidence(references: &[String]) -> PrivateEvidence {
    match configured_evidence_store() {
        Err(_) => PrivateEvidence::InvalidStore,
        Ok(_) if references.is_empty() => PrivateEvidence::NotReferenced,
        Ok(None) => PrivateEvidence::StoreRequired,
        Ok(Some(store)) => {
            for digest in references {
                if store.read(digest).await.is_err() {
                    return PrivateEvidence::Unverified;
                }
            }
            PrivateEvidence::Verified
        }
    }
}
