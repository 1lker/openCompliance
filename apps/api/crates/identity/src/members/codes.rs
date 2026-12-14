//! The command-line access commands: issue a member's sign-in code and end their access.

use sqlx::PgPool;

use super::store;
use crate::access::{Role, grant, lock_workspace};

pub async fn issue_code(
    pool: &PgPool,
    workspace: &str,
    member: &str,
    role: Role,
    check: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut tx = pool.begin().await?;
    grant(&mut tx, workspace, member, role, check).await?;
    let issued = store::issue_code(
        &mut tx,
        workspace,
        member,
        None,
        check,
        store::CodeLifetime::SignIn,
    )
    .await?;
    tx.commit().await?;
    Ok(issued.code)
}

pub async fn revoke(pool: &PgPool, workspace: &str, member: &str) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    lock_workspace(&mut tx, workspace).await?;
    store::end_access(&mut tx, workspace, member, None).await?;
    tx.commit().await
}
