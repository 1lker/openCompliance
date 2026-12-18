//! Reporting lines for the synthetic directory. Seed after the audit populations so the
//! chart neither changes the historical sample nor recreates employees on a restart.

use sqlx::PgPool;

use super::{WORKSPACE, roster};

pub(super) async fn seed(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let root: Option<i64> = sqlx::query_scalar(
        "INSERT INTO policy_directory_people (workspace_id, external_ref, display_name, department)
         VALUES ($1, 'example:executive', 'Deniz Kaya', 'Executive')
         ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(WORKSPACE)
    .fetch_optional(&mut *tx)
    .await?;
    // The root and every reporting line commit together. Later edits, including
    // deliberately clearing a manager, must survive subsequent starts.
    let Some(root) = root else {
        return tx.commit().await;
    };
    for (department, lead, report, joiners) in [
        (
            "Web",
            "Kai Morgan",
            None,
            &["example-person-0", "example-person-4"][..],
        ),
        (
            "Docs",
            "Ece Aras",
            Some("Noah Bell"),
            &["example-person-2"][..],
        ),
        (
            "Connectors",
            "Iris Chen",
            Some("Theo Silva"),
            &["example-person-3"][..],
        ),
    ] {
        let manager: i64 = sqlx::query_scalar(
            "INSERT INTO policy_directory_people (workspace_id, display_name, department, manager_id)
             VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(WORKSPACE)
        .bind(lead)
        .bind(department)
        .bind(root)
        .fetch_one(&mut *tx)
        .await?;
        if let Some(name) = report {
            sqlx::query(
                "INSERT INTO policy_directory_people (workspace_id, display_name, department, manager_id)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(WORKSPACE)
            .bind(name)
            .bind(department)
            .bind(manager)
            .execute(&mut *tx)
            .await?;
        }
        // Only the sample joiners created by this operator, never a namesake.
        sqlx::query(
            "UPDATE policy_directory_people p SET manager_id = $2
             FROM policy_distribution_requests r
             WHERE p.workspace_id = $1 AND p.active AND p.manager_id IS NULL
               AND r.workspace_id = p.workspace_id AND r.actor_member_id = $3
               AND r.scope_kind = 'create_person' AND r.request_id = ANY($4)
               AND r.response_json #>> '{person,id}' = p.id::text",
        )
        .bind(WORKSPACE)
        .bind(manager)
        .bind(roster::OPERATOR)
        .bind(joiners)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}
