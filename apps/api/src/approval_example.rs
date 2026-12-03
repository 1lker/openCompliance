use std::{env, error::Error, io, num::NonZeroU64};

use serde::Deserialize;
use sqlx::PgPool;

use crate::{
    evidence_store::EvidenceStore, github_approval::ApprovalSnapshot, github_store, oidc_store,
};

pub(crate) mod content;
mod program;
mod program_content;
pub(crate) mod roster;
pub(crate) mod switch;
#[cfg(test)]
mod tests;

pub(crate) const WORKSPACE: &str = "approval-example";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    pull_request: NonZeroU64,
    snapshot: ApprovalSnapshot,
}

pub(crate) fn require_local_settings() -> io::Result<()> {
    if env::var_os("OPEN_COMPLIANCE_AUTH_MODE")
        .is_some_and(|mode| !mode.is_empty() && mode != "preview")
    {
        return Err(io::Error::other(
            "the approval example requires preview authentication",
        ));
    }
    let configured_provider = env::vars_os().any(|(key, value)| {
        !value.is_empty()
            && key.to_str().is_some_and(|name| {
                name.starts_with("OPEN_COMPLIANCE_OIDC_")
                    || name.starts_with("OPEN_COMPLIANCE_GITHUB_")
                    || name.starts_with("OPEN_COMPLIANCE_GOOGLE_")
            })
    });
    if configured_provider {
        return Err(io::Error::other(
            "the approval example and its role switch require OIDC and other provider settings to be unset",
        ));
    }
    Ok(())
}

pub(crate) async fn seed(
    pool: &PgPool,
    evidence_store: Option<&EvidenceStore>,
) -> Result<(), Box<dyn Error>> {
    if oidc_store::activate_policy(pool, None, false)
        .await?
        .is_none()
    {
        return Err(
            io::Error::other("the approval example requires a separate preview database").into(),
        );
    }
    let cases: Vec<Case> = serde_json::from_str(include_str!("../approval-example.json"))?;
    let mut transaction = pool.begin().await?;
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(WORKSPACE)
        .execute(&mut *transaction)
        .await?;
    for case in cases {
        github_store::store_example(
            &mut transaction,
            evidence_store,
            WORKSPACE,
            case.pull_request,
            case.snapshot,
        )
        .await?;
    }
    roster::ensure(&mut transaction).await?;
    transaction.commit().await?;
    Ok(())
}
