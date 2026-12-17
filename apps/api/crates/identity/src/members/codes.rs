//! The command-line access commands: issue a member's sign-in code and end their access.

use sqlx::PgPool;

use super::store;
use crate::access::{Role, grant, lock_workspace};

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

pub async fn revoke(pool: &PgPool, workspace: &str, member: &str) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    lock_workspace(&mut tx, workspace).await?;
    store::end_access(&mut tx, workspace, member, None).await?;
    tx.commit().await
}
