//! The approval example's vendor public signals: one domain per example vendor with the signals
//! the reader recorded when the bundled snapshot was taken. Nothing is read when the example is
//! seeded; each read keeps the time it was really taken, so the page says how old it is.

use std::error::Error;

use open_compliance_audit::vendors::public_signals::review_snapshot_sql;
use open_compliance_email_domain::public_signals::{DomainSignals, READER_VERSION};
use sqlx::PgPool;

use super::{WORKSPACE, roster};

/// The snapshot: domain to the signals read for it, as `DomainSignals` JSON.
const SNAPSHOT: &str = include_str!("public_signals.json");

/// Each example vendor, by the request ID that created it, and the domain listed for it.
const DOMAINS: [(&str, &str); 4] = [
    ("example-vendor-github", "github.com"),
    ("example-vendor-oracle", "oracle.com"),
    ("example-vendor-vercel", "vercel.com"),
    ("example-vendor-linear", "linear.app"),
];

/// The part is complete once any domain is listed for an example vendor.
pub(super) async fn seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM vendor_signal_domains WHERE workspace_id = $1)",
    )
    .bind(WORKSPACE)
    .fetch_one(pool)
    .await
}

fn snapshot() -> Result<std::collections::HashMap<String, DomainSignals>, serde_json::Error> {
    serde_json::from_str(SNAPSHOT)
}

/// Lists each example vendor's domain with its snapshot read, and keeps what the signals show
/// with the vendor's latest review, as recording one would. A vendor the workspace no longer
/// holds is skipped. One transaction, so a restart finds the part either done or not begun.
pub(super) async fn seed(pool: &PgPool) -> Result<(), Box<dyn Error>> {
    let mut reads = snapshot()?;
    let mut tx = pool.begin().await?;
    for (request_id, domain) in DOMAINS {
        let Some(signals) = reads.remove(domain) else {
            continue;
        };
        sqlx::query(
            "INSERT INTO vendor_signal_domains
                 (workspace_id, vendor_id, domain, added_at, added_by_member_id,
                  read_at, signals, reader_version)
             SELECT workspace_id, id, $3, $4, $5, $4, $6, $7
             FROM vendors WHERE workspace_id = $1 AND request_id = $2
             ON CONFLICT DO NOTHING",
        )
        .bind(WORKSPACE)
        .bind(request_id)
        .bind(domain)
        .bind(signals.read_at)
        .bind(roster::OPERATOR)
        .bind(sqlx::types::Json(&signals))
        .bind(READER_VERSION)
        .execute(&mut *tx)
        .await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE vendor_reviews r SET public_signals = {signals}
             FROM vendor_current v
             WHERE (v.workspace_id, v.vendor_id) = (r.workspace_id, r.vendor_id)
               AND r.id = (
                   SELECT latest.id FROM vendor_reviews latest
                   JOIN vendors vendor ON (vendor.workspace_id, vendor.id) = (latest.workspace_id, latest.vendor_id)
                   WHERE vendor.workspace_id = $1 AND vendor.request_id = $2
                   ORDER BY latest.reviewed_on DESC, latest.id DESC LIMIT 1)",
            signals = review_snapshot_sql("v"),
        )))
        .bind(WORKSPACE)
        .bind(request_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{DOMAINS, snapshot};

    #[test]
    fn the_snapshot_reads_every_example_domain() {
        let reads = snapshot().unwrap();
        for (_, domain) in DOMAINS {
            assert!(reads.contains_key(domain), "{domain}");
        }
    }
}
