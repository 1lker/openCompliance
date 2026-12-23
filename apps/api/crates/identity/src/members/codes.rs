//! The command-line access commands: issue a member's sign-in code and end their access.

use sqlx::PgPool;

use super::store;
use crate::access::{DEMO_WORKSPACE, Role, WORKSPACE as EXAMPLE_WORKSPACE, grant, lock_workspace};

#[cfg(any(test, feature = "test-support"))]
pub async fn issue_code(
    pool: &PgPool,
    workspace: &str,
    member: &str,
    role: Role,
    check: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut tx = pool.begin().await?;
    let code = issue_in(&mut tx, workspace, member, role, check).await?;
    tx.commit().await?;
    Ok(code)
}

pub async fn issue_in(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
    member: &str,
    role: Role,
    check: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    grant(connection, workspace, member, role, check).await?;
    let issued = store::issue_code(
        connection,
        workspace,
        member,
        None,
        check,
        store::CodeLifetime::SignIn,
    )
    .await?;
    Ok(issued.code)
}

/// Every workspace administrator as `(workspace, member)`, without the demo's and the example's.
pub async fn administrators(
    connection: &mut sqlx::PgConnection,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT workspace_id, member_id FROM workspace_members
         WHERE role = 'operator' AND 'administrator' = ANY(presets)
           AND workspace_id <> $1 AND workspace_id <> $2
         ORDER BY workspace_id, member_id",
    )
    .bind(DEMO_WORKSPACE)
    .bind(EXAMPLE_WORKSPACE)
    .fetch_all(connection)
    .await
}

pub async fn revoke(pool: &PgPool, workspace: &str, member: &str) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    lock_workspace(&mut tx, workspace).await?;
    store::end_access(&mut tx, workspace, member, None).await?;
    tx.commit().await
}
