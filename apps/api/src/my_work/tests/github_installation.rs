use std::{num::NonZeroU64, sync::Arc};

use url::Url;

use super::*;
use crate::{
    connector_contract::RuleIdentity,
    github_routes::Connection,
    github_transport::{AppCredentials, GitHubTransport},
};

pub(super) fn test_rsa_key() -> Vec<u8> {
    crate::test_support::rsa_private_key_pem().to_vec()
}

pub(super) fn app_with_github(
    pool: &PgPool,
    workspace: &str,
    key: &[u8],
    installation: Option<u64>,
) -> Router {
    let github = installation.map(|id| {
        Arc::new(Connection::for_test(
            workspace.to_owned(),
            AppCredentials::new(
                NonZeroU64::new(1).unwrap(),
                NonZeroU64::new(id).unwrap(),
                key,
            )
            .unwrap(),
            GitHubTransport::with_api(Url::parse("http://127.0.0.1:9/").unwrap()).unwrap(),
        )) as Arc<dyn std::any::Any + Send + Sync>
    });
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github,
        },
        Path::new("unused"),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn record_github_check(
    pool: &PgPool,
    workspace: &str,
    check_id: &str,
    rule: RuleIdentity,
    target_id: &str,
    target_name: &str,
    status: &str,
    checked_at: &str,
    installation: Option<u64>,
) {
    let (coverage, reasons): (&str, &[&str]) = if status == "insufficient_evidence" {
        ("unknown", &["missing_permission"])
    } else {
        ("complete", &[])
    };
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,$3,'Synthetic check',$4,$5::timestamptz,$6::check_status,$7)",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(rule.title)
    .bind(target_name)
    .bind(checked_at)
    .bind(status)
    .bind(rule.version)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connector_check_records
            (workspace_id,check_id,provider,rule_id,rule_version,target_id,target_name,coverage,
             coverage_reasons,record)
         VALUES ($1,$2,'github',$3,$4,$5,$6,$7,$8,'{}')",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(rule.id)
    .bind(rule.version)
    .bind(target_id)
    .bind(target_name)
    .bind(coverage)
    .bind(reasons)
    .execute(pool)
    .await
    .unwrap();
    if let Some(installation_id) = installation {
        sqlx::query(
            "INSERT INTO github_organization_reads (workspace_id,check_id,installation_id)
             VALUES ($1,$2,$3::text::numeric)",
        )
        .bind(workspace)
        .bind(check_id)
        .bind(installation_id.to_string())
        .execute(pool)
        .await
        .unwrap();
    }
}
