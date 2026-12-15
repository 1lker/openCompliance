//! The approval example's failing test with an owner: the operator owns one failing AWS test, so
//! the job that follows failing tests has opened a remediation task for them, and the example's
//! My work and the test's page show what that looks like. The owner is chosen through the
//! product's own route; the task is opened by the same code the job runs, right away, because a
//! read-only public example runs no background jobs.

use std::error::Error;

use axum::{Router, http::Method};
use serde_json::json;
use sqlx::PgPool;

use super::{
    WORKSPACE, connectors,
    content::{Actor, request},
    roster,
};
use crate::test_owners;

/// The part is complete once any test in the example has a chosen owner.
pub(super) async fn seeded(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM test_owners WHERE workspace_id = $1)")
        .bind(WORKSPACE)
        .fetch_one(pool)
        .await
}

/// Gives the example's failing test to the operator and opens its task. Runs after the
/// connector results, which hold the failure.
pub(super) async fn seed(
    app: &Router,
    pool: &PgPool,
    operator: &Actor,
) -> Result<(), Box<dyn Error>> {
    let Some(rule) = connectors::failing_rule() else {
        return Ok(());
    };
    request(
        app,
        operator,
        Method::PUT,
        &format!("/api/test-catalog/{rule}/owner"),
        Some(json!({"ownerMemberId": roster::OPERATOR})),
    )
    .await?;
    test_owners::open_for_workspace(pool, WORKSPACE).await?;
    Ok(())
}
