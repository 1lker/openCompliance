//! What `oc check plan` reads of a workspace: the limits its tests judge by, and the approved
//! exceptions that would cover the next failing run of the AWS connector. Neither the owner nor
//! the reason of an exception is in the answer, because the log of a job may be public.

use axum::{Json, extract::State, http::HeaderMap};
use chrono::{DateTime, Utc};
use open_compliance_aws::aws_connector::{posture_settings::workspace_backup_days, rules};
use open_compliance_core::{api_tokens, route_guard::MANAGE_PROGRAM};
use open_compliance_posture::code_tests;

use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, connector_contract::Provider, errors::database_unavailable,
};

/// An approved exception in force for one test on one AWS account.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct CodeCheckException {
    /// Exception ID.
    id: String,
    /// The test's rule ID.
    test: String,
    /// The AWS account the test ran on.
    account: String,
    /// Whether it accepts every failure of the test on this account. `resources` is empty then.
    whole_test: bool,
    /// The resources it accepts, named as the connector's results name them.
    resources: Vec<String>,
    expires_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CodeCheckSettings {
    /// The fewest days a database must keep its automated backups.
    #[schema(required = true)]
    backup_days: Option<u32>,
    exceptions: Vec<CodeCheckException>,
}

#[utoipa::path(
    get, path = "/api/v1/code-check-settings", operation_id = "getCodeCheckSettings",
    responses(
        (status = 200, description = "Limits and approved exceptions for the check of infrastructure code (read_code_check_settings)", body = CodeCheckSettings),
        (status = 401, description = "Invalid token", body = ApiError),
        (status = 403, description = "Scope or program access denied", body = ApiError),
        (status = 503, description = "Settings unavailable", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<CodeCheckSettings>, AppError> {
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    if !MANAGE_PROGRAM.admits(&token.creator) {
        return Err(api_tokens::refuse_out_of_scope(tx, &token).await);
    }
    let settings = of_workspace(&mut tx, &token.workspace_id)
        .await
        .map_err(database_unavailable)?;
    api_tokens::event(&mut tx, &token, "api_token_records_read")
        .await
        .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(settings))
}

/// The settings of `workspace`, without any access check.
pub async fn of_workspace(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<CodeCheckSettings, sqlx::Error> {
    let backup_days = workspace_backup_days(connection, workspace).await?;
    // An exception counts only for the version of a test that it was approved for.
    let (rules, versions): (Vec<&str>, Vec<&str>) = rules::ALL
        .iter()
        .filter(|rule| code_tests::ALL.contains(&rule.id))
        .map(|rule| (rule.id, rule.version))
        .unzip();
    let exceptions = sqlx::query_as(
        "SELECT p.id::text AS id, record.rule_id AS test, record.target_id AS account,
                p.accepted_resources IS NULL AS whole_test,
                COALESCE(p.accepted_resources, '{}') AS resources, p.expires_at
         FROM check_exception_proposals p
         JOIN check_exception_decisions d
           ON (d.workspace_id, d.check_id, d.exception_id) = (p.workspace_id, p.check_id, p.id)
         JOIN connector_check_records record
           ON (record.workspace_id, record.check_id) = (p.workspace_id, p.check_id)
         WHERE p.workspace_id = $1 AND record.provider = $2
           AND (record.rule_id, record.rule_version) IN (SELECT * FROM unnest($3::text[], $4::text[]))
           AND d.decision = 'approved' AND p.withdrawn_at IS NULL
           AND p.expires_at > statement_timestamp()
           AND NOT connector_check_over(p.workspace_id, p.check_id)
         ORDER BY p.id",
    )
    .bind(workspace)
    .bind(Provider::Aws.as_str())
    .bind(rules)
    .bind(versions)
    .fetch_all(connection)
    .await?;
    Ok(CodeCheckSettings {
        backup_days,
        exceptions,
    })
}
