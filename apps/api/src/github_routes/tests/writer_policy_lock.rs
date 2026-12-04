use std::time::Duration;

use super::harness::{github_connection, github_source, router, scratch_pool, signed_in_operator};
use super::*;

const POLICY_DATABASE: &str = "OPEN_COMPLIANCE_WRITER_POLICY_TEST_DATABASE_URL";

struct Writer {
    name: &'static str,
    path: &'static str,
    body: fn(&str, &str) -> Value,
    /// The audit event kind the writer records when it succeeds.
    event: Option<&'static str>,
}

fn writers() -> [Writer; 7] {
    [
        Writer {
            name: "capture one change",
            path: "/api/connectors/github/capture",
            body: |workspace, _| json!({"workspaceId": workspace, "pullRequest": 10}),
            event: Some("github_evidence_captured"),
        },
        Writer {
            name: "capture a window",
            path: "/api/connectors/github/window",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "from": "2026-01-01T00:00:00Z", "until": "2026-01-02T00:00:00Z",
                })
            },
            event: Some("github_window_collected"),
        },
        Writer {
            name: "configure the schedule",
            path: "/api/connectors/github/schedule",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member,
                    "intervalHours": 6, "enabled": false,
                })
            },
            event: Some("github_schedule_configured"),
        },
        Writer {
            name: "assign a remediation",
            path: "/api/remediations/github",
            body: |workspace, member| {
                json!({
                    "workspaceId": workspace, "memberId": member, "requestId": "request-1",
                    "failureRunId": "1", "failureCheckId": format!("github-approval-{}", "a".repeat(64)),
                    "ownerMemberId": "owner",
                })
            },
            event: None,
        },
        Writer {
            name: "export a check",
            path: "/api/checks/missing/export",
            body: |workspace, _| json!({"workspaceId": workspace}),
            event: Some("evidence_exported"),
        },
        Writer {
            name: "add a control",
            path: "/api/controls",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: None,
        },
        Writer {
            name: "add a member",
            path: "/api/members",
            body: |workspace, member| json!({"workspaceId": workspace, "memberId": member}),
            event: None,
        },
    ]
}

async fn blocked_by(pool: &sqlx::PgPool, holder: i32) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                        WHERE wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(pid)))",
    )
    .bind(holder)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_WRITER_POLICY_TEST_DATABASE_URL for a database the test may switch to another sign-in mode"]
async fn writers_hold_the_sign_in_policy_so_no_write_succeeds_under_the_old_mode() {
    let pool = scratch_pool(POLICY_DATABASE).await;
    let (api, source) = github_source().await;
    let mut failures = Vec::new();

    for writer in writers() {
        // Every writer starts from a signed-in operator in preview mode, the old mode.
        crate::oidc_store::activate_policy(&pool, None, true)
            .await
            .unwrap();
        let (workspace, member, cookie) = signed_in_operator(&pool, &router(&pool, None)).await;
        let app = router(&pool, Some(github_connection(&workspace, &api)));

        // Model the sign-in mode change: it locks the policy row before it changes it.
        let mut change = pool.begin().await.unwrap();
        let change_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *change)
            .await
            .unwrap();
        sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
            .fetch_one(&mut *change)
            .await
            .unwrap();

        let request = tokio::spawn({
            let (app, cookie, body) = (
                app.clone(),
                cookie.clone(),
                (writer.body)(&workspace, &member),
            );
            async move { post_fixture(&app, &cookie, writer.path, body).await }
        });
        let waiting = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if request.is_finished() {
                    return false;
                }
                if blocked_by(&pool, change_pid).await {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or(false);
        if !waiting {
            failures.push(format!(
                "{}: did not wait for the sign-in mode change in progress",
                writer.name
            ));
        }

        sqlx::query(
            "UPDATE oidc_session_policy SET fingerprint = $1, generation = generation + 1 WHERE id",
        )
        .bind([9_u8; 32].as_slice())
        .execute(&mut *change)
        .await
        .unwrap();
        sqlx::query("DELETE FROM sessions WHERE authentication_method = 'preview'")
            .execute(&mut *change)
            .await
            .unwrap();
        sqlx::query("DELETE FROM access_codes")
            .execute(&mut *change)
            .await
            .unwrap();
        change.commit().await.unwrap();

        let (status, _) = request.await.unwrap();
        if status != StatusCode::UNAUTHORIZED {
            failures.push(format!(
                "{}: answered {status} instead of refusing once the mode changed",
                writer.name
            ));
        }
        if let Some(kind) = writer.event {
            let written: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = $2",
            )
            .bind(&workspace)
            .bind(kind)
            .fetch_one(&pool)
            .await
            .unwrap();
            if written != 0 {
                failures.push(format!(
                    "{}: recorded {written} {kind} event(s)",
                    writer.name
                ));
            }
        }
    }
    source.abort();
    assert!(failures.is_empty(), "{failures:#?}");
}
