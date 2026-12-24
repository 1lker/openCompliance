//! The presets of the permission matrix through the real router: what each one may do, what it
//! is refused, alike in every workspace, and the upgrade that keeps every operator's actions.

use std::{borrow::Cow, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::{PgPool, migrate::Migrator, postgres::PgPoolOptions};
use tower::ServiceExt;

use super::tests::sign_in_as;
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::{PRESETS, Preset, UNCHANGED_INTERNAL_MEMBER},
    evidence_store::EvidenceStore,
    route_guard::{Declared, with_parameters},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
/// The migration that adds presets.
const PRESETS_MIGRATION: i64 = 108;
/// The migration that splits recording a remediation fix from verifying it.
const FIX_VERIFICATION_MIGRATION: i64 = 137;

fn state(pool: PgPool) -> AppState {
    AppState {
        pool,
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    }
}

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie);
    let body = match body {
        Some(value) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, bytes.to_vec())
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes) = send(app, method, path, cookie, body).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn wrong_role() -> (StatusCode, Value) {
    (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}))
}

async fn assert_byte_identical_404(
    app: &Router,
    cookie: &str,
    hidden_path: &str,
    missing_path: &str,
) {
    let missing = send(app, Method::GET, missing_path, cookie, None).await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND, "{missing_path}");
    let hidden = send(app, Method::GET, hidden_path, cookie, None).await;
    assert_eq!(hidden, missing, "{hidden_path} vs {missing_path}");
}

fn definition(workspace: &str, actor: &str, request: &str, owner: &str) -> Value {
    json!({"workspaceId":workspace,"memberId":actor,"requestId":request,
        "title":"Quarterly access review","objective":"Review who can reach production.",
        "scope":"Production","ownerMemberId":owner,"applicability":"applicable",
        "nextReviewOn":"2030-03-01"})
}

/// A control created by `manager` and owned by `owner`; returns its ID.
async fn control(app: &Router, workspace: &str, manager: (&str, &str), owner: &str) -> String {
    let (status, created) = call(
        app,
        Method::POST,
        "/api/controls",
        manager.1,
        Some(definition(
            workspace,
            manager.0,
            &format!("control-{owner}"),
            owner,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["control"]["id"].as_str().unwrap().to_owned()
}

fn revision(workspace: &str, actor: &str, request: &str, owner: &str) -> Value {
    let mut body = definition(workspace, actor, request, owner);
    body["expectedRevision"] = json!(1);
    body["title"] = json!("Quarterly access review, production and staging");
    body
}

fn manual_evidence(workspace: &str, actor: &str, request: &str) -> Value {
    json!({"workspaceId":workspace,"memberId":actor,"requestId":request,"expectedRevision":1,
        "title":"Access review export","documentReference":"ACCESS_REVIEW_2026-03.pdf",
        "documentDigest":format!("sha256:{}", "a".repeat(64)),"evidenceOn":"2026-03-14"})
}

/// A review that confirms the control at `revision`.
fn review(workspace: &str, actor: &str, request: &str, revision: i32) -> Value {
    json!({"workspaceId":workspace,"memberId":actor,"requestId":request,"expectedRevision":revision,
        "outcome":"confirmed_unchanged","note":"Still describes what is done."})
}

fn review_interval(workspace: &str, actor: &str, months: i32) -> Value {
    json!({"workspaceId":workspace,"memberId":actor,"intervalMonths":months})
}

/// One body for every write to a control's evidence items: each route reads the fields it uses.
fn evidence_item_write(workspace: &str, actor: &str, request: &str) -> Value {
    json!({"workspaceId":workspace,"memberId":actor,"requestId":request,"expectedRevision":1,
        "status":"active","name":"Access review export","description":"Who could reach production.",
        "type":"record","cadence":"when_it_happens","interval":null,"providingRole":"Engineering",
        "need":"suggested","requiredWhen":null,"rule":null,"notApplicableReason":null,
        "documentId":"1","version":1,"evidenceOn":"2026-03-14",
        "checkId":"chk-1","evidenceRevisionDigest":format!("sha256:{}", "a".repeat(64)),
        "libraryItemIds":["background-checks/screening-results"]})
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_control_owner_changes_their_own_controls_reads_the_others_and_manages_nothing() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let manager = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let owner = sign_in_as(
        &pool,
        &app,
        &workspace,
        "omar",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    sign_in_as(
        &pool,
        &app,
        &workspace,
        "lena",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let own = control(&app, &workspace, ("priya", &manager), "omar").await;
    let other = control(&app, &workspace, ("priya", &manager), "lena").await;

    // Edits and evidence on the control they own.
    let (status, edited) = call(
        &app,
        Method::POST,
        &format!("/api/controls/{own}/revisions"),
        &owner,
        Some(revision(&workspace, "omar", "own-edit", "omar")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{edited}");
    let mut evidence = manual_evidence(&workspace, "omar", "own-evidence");
    evidence["expectedRevision"] = json!(2);
    let (status, recorded) = call(
        &app,
        Method::POST,
        &format!("/api/controls/{own}/manual-evidence"),
        &owner,
        Some(evidence),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");

    let form = |id: &str| {
        json!({
            "workspaceId":workspace,"memberId":"omar","requestId":"minutes",
            "evidence":{"evidenceOn":"2026-01-01","controls":[{"id":id,"revision":1}],
                "answers":{"kind":"not_applicable","form":"board_minutes","reason":"No meeting"}}
        })
    };
    let path = "/api/evidence-forms";
    assert_eq!(
        call(&app, Method::POST, path, &owner, Some(form(&other))).await,
        wrong_role()
    );
    let foreign_workspace = access::random_token().unwrap();
    let foreign_manager = sign_in_as(
        &pool,
        &app,
        &foreign_workspace,
        "priya",
        Role::Operator,
        &[],
    )
    .await;
    let foreign = control(
        &app,
        &foreign_workspace,
        ("priya", &foreign_manager),
        "priya",
    )
    .await;
    let missing = send(
        &app,
        Method::POST,
        path,
        &owner,
        Some(form("9223372036854775807")),
    )
    .await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert_eq!(
        send(&app, Method::POST, path, &owner, Some(form(&foreign))).await,
        missing
    );

    // Reads the other control, and is refused changing it or adding evidence to it.
    let (status, read) = call(
        &app,
        Method::GET,
        &format!("/api/controls/{other}/revisions"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let (status, listed) = call(&app, Method::GET, "/api/controls", &owner, None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["controls"].as_array().unwrap().len(), 2, "{listed}");
    assert_eq!(
        call(
            &app,
            Method::POST,
            &format!("/api/controls/{other}/revisions"),
            &owner,
            Some(revision(&workspace, "omar", "other-edit", "lena")),
        )
        .await,
        wrong_role()
    );
    assert_eq!(
        call(
            &app,
            Method::POST,
            &format!("/api/controls/{other}/manual-evidence"),
            &owner,
            Some(manual_evidence(&workspace, "omar", "other-evidence")),
        )
        .await,
        wrong_role()
    );

    // The evidence items of a control follow the same reach: added to the control they own, read
    // on every control, and refused on another owner's.
    let (status, added) = call(
        &app,
        Method::POST,
        &format!("/api/controls/{own}/evidence-items"),
        &owner,
        Some(evidence_item_write(&workspace, "omar", "own-item")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    let (status, read) = call(
        &app,
        Method::GET,
        &format!("/api/controls/{other}/evidence-items"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    for path in [
        format!("/api/controls/{other}/evidence-items"),
        format!("/api/controls/{other}/evidence-items/1/revisions"),
        format!("/api/controls/{other}/evidence-items/1/documents"),
        format!("/api/controls/{other}/evidence-items/1/checks"),
        format!("/api/controls/{other}/evidence-items/library-changes"),
    ] {
        assert_eq!(
            call(
                &app,
                Method::POST,
                &path,
                &owner,
                Some(evidence_item_write(&workspace, "omar", "other-item")),
            )
            .await,
            wrong_role(),
            "{path}"
        );
    }

    // Reviews are changes to a control too: recorded and scheduled on the control they own, read
    // on every control, and refused on another owner's.
    let (status, read) = call(
        &app,
        Method::GET,
        &format!("/api/controls/{other}/reviews"),
        &owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let (status, reviewed) = call(
        &app,
        Method::POST,
        &format!("/api/controls/{own}/reviews"),
        &owner,
        Some(review(&workspace, "omar", "own-review", 2)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    let (status, scheduled) = call(
        &app,
        Method::PUT,
        &format!("/api/controls/{own}/review-interval"),
        &owner,
        Some(review_interval(&workspace, "omar", 6)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scheduled}");
    assert_eq!(
        call(
            &app,
            Method::POST,
            &format!("/api/controls/{other}/reviews"),
            &owner,
            Some(review(&workspace, "omar", "other-review", 1)),
        )
        .await,
        wrong_role()
    );
    assert_eq!(
        call(
            &app,
            Method::PUT,
            &format!("/api/controls/{other}/review-interval"),
            &owner,
            Some(review_interval(&workspace, "omar", 6)),
        )
        .await,
        wrong_role()
    );

    // Connector, member and engagement management, and adding controls, are refused.
    for (method, path) in [
        (Method::GET, "/api/connectors/inventory"),
        (Method::GET, "/api/connectors/entra"),
        (Method::POST, "/api/connectors/entra/runs"),
        (Method::PUT, "/api/connectors/entra/schedule"),
        (
            Method::POST,
            "/api/connectors/entra/roster/0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01",
        ),
        (Method::GET, "/api/connectors/okta"),
        (Method::POST, "/api/connectors/okta/runs"),
        (Method::POST, "/api/connectors/okta/schedule"),
        (Method::POST, "/api/connectors/okta/roster/00uabc"),
        (Method::GET, "/api/connectors/rippling"),
        (
            Method::GET,
            "/api/connectors/rippling/joiners-and-leavers?from=2026-01-01&to=2026-03-31",
        ),
        (Method::POST, "/api/connectors/rippling/runs"),
        (Method::POST, "/api/connectors/rippling/schedule"),
        (Method::GET, "/api/connectors/jumpcloud"),
        (Method::POST, "/api/connectors/jumpcloud/connect"),
        (Method::POST, "/api/connectors/jumpcloud/verify"),
        (Method::POST, "/api/connectors/jumpcloud/runs"),
        (Method::POST, "/api/connectors/jumpcloud/schedule"),
        (Method::POST, "/api/connectors/jumpcloud/disconnect"),
        (Method::GET, "/api/connectors/supabase"),
        (Method::POST, "/api/connectors/supabase/runs"),
        (Method::POST, "/api/connectors/supabase/schedule"),
        (Method::GET, "/api/connectors/vercel"),
        (Method::POST, "/api/connectors/vercel/runs"),
        (Method::POST, "/api/connectors/vercel/schedule"),
        (Method::GET, "/api/connectors/cloudflare"),
        (Method::POST, "/api/connectors/cloudflare/runs"),
        (Method::POST, "/api/connectors/cloudflare/schedule"),
        (Method::GET, "/api/connectors/netlify"),
        (Method::POST, "/api/connectors/netlify/runs"),
        (Method::POST, "/api/connectors/netlify/schedule"),
        (Method::GET, "/api/connectors/intune"),
        (Method::POST, "/api/connectors/intune/runs"),
        (Method::POST, "/api/connectors/intune/schedule"),
        (Method::GET, "/api/connectors/jamf-pro"),
        (Method::POST, "/api/connectors/jamf-pro/runs"),
        (Method::POST, "/api/connectors/jamf-pro/schedule"),
        (Method::GET, "/api/connectors/kandji"),
        (Method::POST, "/api/connectors/kandji/runs"),
        (Method::POST, "/api/connectors/kandji/schedule"),
        (Method::GET, "/api/connectors/fleet"),
        (Method::POST, "/api/connectors/fleet/runs"),
        (Method::POST, "/api/connectors/fleet/schedule"),
        (Method::GET, "/api/connectors/personio"),
        (Method::POST, "/api/connectors/personio/runs"),
        (Method::POST, "/api/connectors/personio/schedule"),
        (Method::GET, "/api/connectors/auth0"),
        (Method::POST, "/api/connectors/auth0/runs"),
        (Method::POST, "/api/connectors/auth0/schedule"),
        (Method::GET, "/api/connectors/tailscale"),
        (Method::POST, "/api/connectors/tailscale/runs"),
        (Method::POST, "/api/connectors/tailscale/schedule"),
        (Method::GET, "/api/connectors/sentinelone"),
        (Method::POST, "/api/connectors/sentinelone/runs"),
        (Method::POST, "/api/connectors/sentinelone/schedule"),
        (Method::GET, "/api/connectors/oci"),
        (Method::GET, "/api/connectors/anthropic"),
        (Method::POST, "/api/connectors/anthropic/runs"),
        (Method::POST, "/api/connectors/anthropic/schedule"),
        (Method::GET, "/api/connectors/openai"),
        (Method::POST, "/api/connectors/openai/runs"),
        (Method::POST, "/api/connectors/openai/schedule"),
        (Method::GET, "/api/connectors/clerk"),
        (Method::GET, "/api/connectors/doppler"),
        (Method::GET, "/api/connectors/terraform"),
        (Method::POST, "/api/connectors/clerk/runs"),
        (Method::POST, "/api/connectors/doppler/runs"),
        (Method::POST, "/api/connectors/terraform/runs"),
        (Method::POST, "/api/connectors/clerk/schedule"),
        (Method::POST, "/api/connectors/doppler/schedule"),
        (Method::POST, "/api/connectors/terraform/schedule"),
        (Method::GET, "/api/connectors/kubernetes"),
        (Method::POST, "/api/connectors/kubernetes/runs"),
        (Method::POST, "/api/connectors/kubernetes/schedule"),
        (Method::GET, "/api/connectors/sentry"),
        (Method::GET, "/api/connectors/posthog"),
        (Method::POST, "/api/connectors/oci/runs"),
        (Method::POST, "/api/connectors/sentry/runs"),
        (Method::POST, "/api/connectors/posthog/runs"),
        (Method::POST, "/api/connectors/oci/schedule"),
        (Method::POST, "/api/connectors/sentry/schedule"),
        (Method::POST, "/api/connectors/posthog/schedule"),
        (Method::GET, "/api/connectors/notion"),
        (Method::POST, "/api/connectors/notion/runs"),
        (Method::POST, "/api/connectors/notion/schedule"),
        (Method::GET, "/api/connectors/confluence"),
        (Method::POST, "/api/connectors/confluence/runs"),
        (Method::POST, "/api/connectors/confluence/schedule"),
        (Method::GET, "/api/connectors/zendesk"),
        (Method::POST, "/api/connectors/zendesk/runs"),
        (Method::POST, "/api/connectors/zendesk/schedule"),
        (Method::GET, "/api/connectors/azure-devops"),
        (Method::POST, "/api/connectors/azure-devops/connect"),
        (Method::POST, "/api/connectors/azure-devops/disconnect"),
        (Method::POST, "/api/connectors/azure-devops/runs"),
        (Method::POST, "/api/connectors/azure-devops/schedule"),
        (
            Method::POST,
            "/api/connectors/azure-devops/repositories/repo-1",
        ),
        (
            Method::POST,
            "/api/connectors/azure-devops/retrospective-approvals",
        ),
        (Method::GET, "/api/connectors/bitbucket"),
        (Method::POST, "/api/connectors/bitbucket/connect"),
        (Method::POST, "/api/connectors/bitbucket/disconnect"),
        (Method::POST, "/api/connectors/bitbucket/runs"),
        (Method::POST, "/api/connectors/bitbucket/schedule"),
        (
            Method::POST,
            "/api/connectors/bitbucket/repositories/repo-uuid-1",
        ),
        (
            Method::POST,
            "/api/connectors/bitbucket/retrospective-approvals",
        ),
        (Method::POST, "/api/connectors/bitbucket/manual-evidence"),
        (Method::GET, "/api/connectors/gitlab"),
        (Method::POST, "/api/connectors/gitlab/connect"),
        (Method::POST, "/api/connectors/gitlab/disconnect"),
        (Method::POST, "/api/connectors/gitlab/runs"),
        (Method::POST, "/api/connectors/gitlab/schedule"),
        (Method::POST, "/api/connectors/gitlab/projects/42"),
        (
            Method::POST,
            "/api/connectors/gitlab/retrospective-approvals",
        ),
        (Method::GET, "/api/connectors/crowdstrike-falcon"),
        (Method::POST, "/api/connectors/crowdstrike-falcon/runs"),
        (Method::POST, "/api/connectors/crowdstrike-falcon/schedule"),
        (Method::GET, "/api/connectors/microsoft-defender-endpoint"),
        (
            Method::POST,
            "/api/connectors/microsoft-defender-endpoint/runs",
        ),
        (
            Method::POST,
            "/api/connectors/microsoft-defender-endpoint/schedule",
        ),
        (Method::GET, "/api/connectors/datadog"),
        (Method::POST, "/api/connectors/datadog/runs"),
        (Method::POST, "/api/connectors/datadog/schedule"),
        (Method::GET, "/api/connectors/knowbe4"),
        (Method::POST, "/api/connectors/knowbe4/runs"),
        (Method::POST, "/api/connectors/knowbe4/schedule"),
        (Method::GET, "/api/connectors/onepassword"),
        (Method::POST, "/api/connectors/onepassword/runs"),
        (Method::POST, "/api/connectors/onepassword/schedule"),
        (Method::GET, "/api/connectors/pagerduty"),
        (Method::POST, "/api/connectors/pagerduty/runs"),
        (Method::POST, "/api/connectors/pagerduty/schedule"),
        (Method::GET, "/api/connectors/bamboohr"),
        (
            Method::GET,
            "/api/connectors/bamboohr/joiners-and-leavers?from=2026-01-01&to=2026-03-31",
        ),
        (Method::POST, "/api/connectors/bamboohr/runs"),
        (Method::POST, "/api/connectors/bamboohr/schedule"),
        (Method::GET, "/api/connectors/deel"),
        (
            Method::GET,
            "/api/connectors/deel/joiners-and-leavers?from=2026-01-01&to=2026-03-31",
        ),
        (Method::POST, "/api/connectors/deel/runs"),
        (Method::POST, "/api/connectors/deel/schedule"),
        (Method::GET, "/api/connectors/jira"),
        (Method::POST, "/api/connectors/jira/runs"),
        (Method::POST, "/api/connectors/jira/schedule"),
        (Method::GET, "/api/connectors/linear"),
        (Method::POST, "/api/connectors/linear/runs"),
        (Method::POST, "/api/connectors/linear/schedule"),
        (Method::GET, "/api/connectors/snyk"),
        (Method::POST, "/api/connectors/snyk/runs"),
        (Method::POST, "/api/connectors/snyk/schedule"),
        (Method::GET, "/api/connectors/sophos-central"),
        (Method::POST, "/api/connectors/sophos-central/runs"),
        (Method::POST, "/api/connectors/sophos-central/schedule"),
        (Method::GET, "/api/connectors/snowflake"),
        (Method::POST, "/api/connectors/snowflake/runs"),
        (Method::POST, "/api/connectors/snowflake/schedule"),
        (Method::GET, "/api/connectors/tenable-vm"),
        (Method::POST, "/api/connectors/tenable-vm/runs"),
        (Method::POST, "/api/connectors/tenable-vm/schedule"),
        (Method::GET, "/api/connectors/qualys-vmdr"),
        (Method::POST, "/api/connectors/qualys-vmdr/runs"),
        (Method::POST, "/api/connectors/qualys-vmdr/schedule"),
        (Method::GET, "/api/people-joins"),
        (Method::POST, "/api/people-joins/screening-imports"),
        (Method::POST, "/api/people-joins/training-imports"),
        (Method::POST, "/api/people-joins/runs"),
        (Method::GET, "/api/people-joins/runs/1"),
        (Method::GET, "/api/members"),
        (Method::POST, "/api/members"),
        (Method::GET, "/api/audit-engagements"),
        (Method::POST, "/api/audit-engagements"),
        (Method::POST, "/api/controls"),
    ] {
        let body = (method != Method::GET).then(|| json!({}));
        assert_eq!(
            call(&app, method.clone(), path, &owner, body).await,
            wrong_role(),
            "{method} {path}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_contributor_sees_only_the_requests_and_tasks_assigned_to_them() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let manager = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let cara = sign_in_as(
        &pool,
        &app,
        &workspace,
        "cara",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    sign_in_as(
        &pool,
        &app,
        &workspace,
        "dan",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let control = control(&app, &workspace, ("priya", &manager), "priya").await;
    let mut requests = Vec::new();
    for assignee in ["cara", "dan"] {
        let (status, asked) = call(
            &app,
            Method::POST,
            &format!("/api/controls/{control}/evidence-requests"),
            &manager,
            Some(json!({"workspaceId":workspace,"memberId":"priya",
                "requestId":format!("ask-{assignee}"),"expectedRevision":1,
                "assigneeMemberId":assignee,"prompt":"Upload the March access review export.",
                "dueOn":"2030-01-02"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{asked}");
        requests.push(asked["request"]["id"].as_str().unwrap().to_owned());
    }

    // Their own request opens; another member's reads as not found.
    let (status, own) = call(
        &app,
        Method::GET,
        &format!("/api/controls/{control}/evidence-requests/{}", requests[0]),
        &cara,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{own}");
    assert_eq!(
        call(
            &app,
            Method::GET,
            &format!("/api/controls/{control}/evidence-requests/{}", requests[1]),
            &cara,
            None,
        )
        .await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );

    // Their work list holds their own request only.
    let (status, work) = call(&app, Method::GET, "/api/my-work", &cara, None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    let listed: Vec<(&str, &str)> = work["groups"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|group| group["items"].as_array().unwrap())
        .map(|item| (item["kind"].as_str().unwrap(), item["id"].as_str().unwrap()))
        .collect();
    assert_eq!(
        listed,
        [("evidence_request", requests[0].as_str())],
        "{work}"
    );

    // Remediation tasks: only those they own.
    for (owner, source) in [("cara", "finding-cara"), ("dan", "finding-dan")] {
        sqlx::query(
            "INSERT INTO remediation_tasks
                 (workspace_id, source_kind, source_id, owner_member_id, opened_by, assigned_by,
                  severity, default_due_on, due_on)
             VALUES ($1, 'external_finding', $2, $3, 'priya', 'priya', 'high', '2030-01-02',
                     '2030-01-02')",
        )
        .bind(&workspace)
        .bind(source)
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();
    }
    let (status, tasks) = call(&app, Method::GET, "/api/remediations", &cara, None).await;
    assert_eq!(status, StatusCode::OK, "{tasks}");
    let owners: Vec<&str> = tasks["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|task| task["owner"]["id"].as_str().unwrap())
        .collect();
    assert_eq!(owners, ["cara"], "{tasks}");
    let (status, every) = call(&app, Method::GET, "/api/remediations", &manager, None).await;
    assert_eq!(status, StatusCode::OK, "{every}");
    assert_eq!(every["tasks"].as_array().unwrap().len(), 2, "{every}");

    // The control register and program records stay closed to them.
    for path in [
        "/api/controls",
        &format!("/api/controls/{control}/evidence-requests"),
        "/api/program/policies",
    ] {
        assert_eq!(
            call(&app, Method::GET, path, &cara, None).await,
            wrong_role(),
            "{path}"
        );
    }
}

/// One route of each capability group, for the boundary between presets.
const BOUNDARY: [(&str, &str); 18] = [
    ("GET", "/members"),
    ("POST", "/members/{member_id}/role"),
    ("GET", "/connectors/inventory"),
    ("GET", "/connectors/entra"),
    ("GET", "/connectors/okta"),
    ("GET", "/program/policies/{id}"),
    ("POST", "/program/policies/{id}/revisions"),
    ("GET", "/audit-engagements/{id}"),
    (
        "POST",
        "/program/policies/{id}/revisions/{revision}/publish",
    ),
    ("POST", "/vendors/{id}/approval"),
    ("POST", "/vendors/{id}/revisions"),
    ("GET", "/controls/{id}/revisions"),
    ("POST", "/controls/{id}/manual-evidence"),
    ("POST", "/controls/{id}/evidence-requests"),
    (
        "POST",
        "/controls/{id}/evidence-requests/{evidence_request_id}/review",
    ),
    ("POST", "/controls/{id}/reviews"),
    ("PUT", "/controls/{id}/review-interval"),
    ("POST", "/retention/legal-holds/{id}/release"),
];

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_preset_is_refused_outside_its_capabilities_alike_for_every_workspace() {
    let pool = pool().await;
    let state = state(pool.clone());
    let declared: Vec<Declared> = crate::api_routes(&state.access).declared().to_vec();
    let app = crate::app(state, Path::new("unused"));
    let home = access::random_token().unwrap();
    let elsewhere = access::random_token().unwrap();
    let home_manager = sign_in_as(&pool, &app, &home, "priya", Role::Operator, &[]).await;
    let other_manager = sign_in_as(&pool, &app, &elsewhere, "noor", Role::Operator, &[]).await;
    let home_control = control(&app, &home, ("priya", &home_manager), "priya").await;
    let other_control = control(&app, &elsewhere, ("noor", &other_manager), "noor").await;

    let mut failures = Vec::new();
    for preset in PRESETS {
        let name = format!("{preset:?}").to_lowercase();
        let cookie = sign_in_as(&pool, &app, &home, &name, Role::Operator, &[preset]).await;
        let member = access::Member::new(&home, &name, Role::Operator, &[preset]);
        let mut refused = 0;
        for (method, path) in BOUNDARY {
            let route = declared
                .iter()
                .find(|route| route.method.as_str() == method && route.path == path)
                .unwrap_or_else(|| panic!("{method} {path} is declared"));
            if route.requirement.admits().unwrap().admits(&member) {
                continue;
            }
            refused += 1;
            let method = Method::from_bytes(method.as_bytes()).unwrap();
            let body = (method == Method::POST).then(|| json!({}));
            // The same refusal, byte for byte, for a record of their workspace, a record of
            // another workspace, and no record at all.
            let mut answers = Vec::new();
            for (id, member_id) in [
                (home_control.as_str(), "priya"),
                (other_control.as_str(), "noor"),
                ("999999999", "nobody"),
            ] {
                let uri = format!("/api{}", with_parameters(path, id)).replace(
                    &format!("/members/{id}/"),
                    &format!("/members/{member_id}/"),
                );
                answers.push(send(&app, method.clone(), &uri, &cookie, body.clone()).await);
            }
            let expected = (
                StatusCode::FORBIDDEN,
                br#"{"error":"role_not_allowed"}"#.to_vec(),
            );
            if answers.iter().any(|answer| *answer != expected) {
                failures.push(format!(
                    "{preset:?} {method} {path}: {:?}",
                    answers
                        .iter()
                        .map(|(status, body)| (status, String::from_utf8_lossy(body).into_owned()))
                        .collect::<Vec<_>>()
                ));
            }
        }
        if refused == 0 {
            failures.push(format!(
                "{preset:?} was refused none of the boundary routes"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_administrator_changes_presets_and_the_last_administrator_keeps_administration() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(
        &pool,
        &app,
        &workspace,
        "priya",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let omar = sign_in_as(
        &pool,
        &app,
        &workspace,
        "omar",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let change = |role: &str, presets: Value, request: &str| {
        json!({"workspaceId":workspace,"memberId":"priya","requestId":request,
            "role":role,"presets":presets})
    };

    // The member holds the new presets and signs in again to use them.
    let (status, changed) = call(
        &app,
        Method::POST,
        "/api/members/omar/role",
        &priya,
        Some(change(
            "operator",
            json!(["contributor", "control_owner"]),
            "omar-presets",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(
        changed["member"]["presets"],
        json!(["control_owner", "contributor"])
    );
    let (status, _) = call(&app, Method::GET, "/api/session", &omar, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // An external role holds no presets.
    let (status, refused) = call(
        &app,
        Method::POST,
        "/api/members/omar/role",
        &priya,
        Some(change("reviewer", json!(["contributor"]), "omar-reviewer")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");

    // The only administrator cannot give administration up.
    let (status, refused) = call(
        &app,
        Method::POST,
        "/api/members/priya/role",
        &priya,
        Some(change(
            "operator",
            json!(["compliance_manager"]),
            "priya-presets",
        )),
    )
    .await;
    assert_eq!(
        (status, refused),
        (StatusCode::CONFLICT, json!({"error":"last_operator"}))
    );
    let presets: Vec<Preset> = sqlx::query_scalar(
        "SELECT presets FROM workspace_members WHERE workspace_id = $1 AND member_id = 'priya'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(presets, [Preset::Administrator]);
}

/// The migrations before the one numbered `version`.
fn migrator_before(version: i64) -> Migrator {
    let all = &open_compliance_migrations::MIGRATOR;
    Migrator {
        migrations: Cow::Owned(
            all.migrations
                .iter()
                .filter(|migration| migration.version < version)
                .cloned()
                .collect(),
        ),
        ignore_missing: all.ignore_missing,
        locking: all.locking,
        no_tx: all.no_tx,
        table_name: all.table_name.clone(),
        create_schemas: all.create_schemas.clone(),
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_upgrade_keeps_every_operator_able_to_call_every_route_with_their_session() {
    // A schema of its own, migrated to the release before presets.
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let schema = format!("upgrade_{}", &access::random_token().unwrap()[..16]);
    let admin = crate::test_support::connect_test_pool(&url).await;
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    let search_path = format!("SET search_path TO {schema}, public");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .after_connect(move |connection, _| {
            let search_path = search_path.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(&search_path[..]))
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(crate::test_support::test_connect_options(&url))
        .await
        .unwrap();
    let before = migrator_before(PRESETS_MIGRATION);
    crate::test_support::run_migrations_without_lock_timeout(&pool, &before).await;

    let workspace = access::random_token().unwrap();
    let mut connection = pool.acquire().await.unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&workspace)
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member_id, role) VALUES ($1, 'priya', 'operator')",
    )
    .bind(&workspace)
    .execute(&mut *connection)
    .await
    .unwrap();
    let token = access::open_preview_session(&mut connection, &workspace, "priya")
        .await
        .unwrap()
        .unwrap();
    drop(connection);

    crate::test_support::run_migrations_without_lock_timeout(
        &pool,
        &open_compliance_migrations::MIGRATOR,
    )
    .await;
    let presets: Vec<Preset> = sqlx::query_scalar(
        "SELECT presets FROM workspace_members WHERE workspace_id = $1 AND member_id = 'priya'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(presets, UNCHANGED_INTERNAL_MEMBER);
    // A workspace in use keeps its Trust Center page open, and the unused one that a migration
    // creates on every new installation starts closed.
    let open_pages: Vec<String> =
        sqlx::query_scalar("SELECT id FROM workspaces WHERE trust_center_open_by_default")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(open_pages, std::slice::from_ref(&workspace));

    let mut access_policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    access_policy.approval_example = true;
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: access_policy,
        oidc: None,
        github: None,
    };
    let declared: Vec<Declared> = crate::api_routes(&state.access).declared().to_vec();
    let app = crate::app(state, Path::new("unused"));
    let cookie = format!("oc_loopback_session={token}");

    // The session opened before the upgrade still works.
    let (status, session) = call(&app, Method::GET, "/api/session", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{session}");
    assert_eq!(session["role"], "operator");

    // Every route that admitted an operator before admits an internal member now, and is
    // still open to them.
    let operator_route = |requirement: crate::route_guard::Requirement| {
        requirement
            .admits()
            .is_some_and(|admits| admits.internal != crate::route_guard::Internal::Nobody)
    };
    let mut failures = Vec::new();
    for route in &declared {
        if !operator_route(route.requirement) {
            continue;
        }
        let body = (route.method != Method::GET).then(|| json!({}));
        let path = format!("/api{}", with_parameters(&route.path, "1"));
        let (status, answer) = call(&app, route.method.clone(), &path, &cookie, body).await;
        if status == StatusCode::UNAUTHORIZED
            || (status == StatusCode::FORBIDDEN
                && matches!(
                    answer["error"].as_str(),
                    Some("role_not_allowed" | "document_access_denied")
                ))
        {
            failures.push(format!(
                "{} {}: refused after the upgrade with {status} {answer}",
                route.method, route.path
            ));
        }
    }
    drop(app);
    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The answer a pinned row expects: the route guard's refusal, or any answer past it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Pinned {
    Refused,
    Admitted,
}

const DUE_DATES: &str = "/api/remediations/due-dates?sourceKind=external_finding&sourceId=absent";
const TEST_CATALOG: &str = "/api/test-catalog";
const TEST_RULE: &str = "/api/test-catalog/google-workspace.super-admin-count";
const GITHUB_SCHEDULE: &str = "/api/connectors/github/schedule";
const GITHUB_COVERAGE: &str = "/api/connectors/github/coverage";
const ENTRA: &str = "/api/connectors/entra";
const OKTA: &str = "/api/connectors/okta";
const CONNECTOR_COVERAGE: &str = "/api/connector-coverage";
const RIPPLING: &str = "/api/connectors/rippling";
const SUPABASE: &str = "/api/connectors/supabase";
const VERCEL: &str = "/api/connectors/vercel";
const CLOUDFLARE: &str = "/api/connectors/cloudflare";
const NETLIFY: &str = "/api/connectors/netlify";
const INTUNE: &str = "/api/connectors/intune";
const JAMF_PRO: &str = "/api/connectors/jamf-pro";
const KANDJI: &str = "/api/connectors/kandji";
const FLEET: &str = "/api/connectors/fleet";
const PERSONIO: &str = "/api/connectors/personio";
const AUTH0: &str = "/api/connectors/auth0";
const TAILSCALE: &str = "/api/connectors/tailscale";
const SENTINELONE: &str = "/api/connectors/sentinelone";
const OCI: &str = "/api/connectors/oci";
const ANTHROPIC: &str = "/api/connectors/anthropic";
const OPENAI: &str = "/api/connectors/openai";
const CLERK: &str = "/api/connectors/clerk";
const DOPPLER: &str = "/api/connectors/doppler";
const TERRAFORM: &str = "/api/connectors/terraform";
const KUBERNETES: &str = "/api/connectors/kubernetes";
const SENTRY: &str = "/api/connectors/sentry";
const POSTHOG: &str = "/api/connectors/posthog";
const NOTION: &str = "/api/connectors/notion";
const CONFLUENCE: &str = "/api/connectors/confluence";
const ZENDESK: &str = "/api/connectors/zendesk";
const ASSETS: &str = "/api/assets";
const AZURE_DEVOPS: &str = "/api/connectors/azure-devops";
const BITBUCKET: &str = "/api/connectors/bitbucket";
const GITLAB: &str = "/api/connectors/gitlab";
const CROWDSTRIKE_FALCON: &str = "/api/connectors/crowdstrike-falcon";
const MICROSOFT_DEFENDER_ENDPOINT: &str = "/api/connectors/microsoft-defender-endpoint";
const KNOWBE4: &str = "/api/connectors/knowbe4";
const ONEPASSWORD: &str = "/api/connectors/onepassword";
const PAGERDUTY: &str = "/api/connectors/pagerduty";
const BAMBOOHR: &str = "/api/connectors/bamboohr";
const DEEL: &str = "/api/connectors/deel";
const JIRA: &str = "/api/connectors/jira";
const LINEAR: &str = "/api/connectors/linear";
const SNYK: &str = "/api/connectors/snyk";
const SOPHOS_CENTRAL: &str = "/api/connectors/sophos-central";
const SNOWFLAKE: &str = "/api/connectors/snowflake";
const TENABLE_VM: &str = "/api/connectors/tenable-vm";
const QUALYS_VMDR: &str = "/api/connectors/qualys-vmdr";
const PEOPLE_JOINS: &str = "/api/people-joins";
const REVIEWS: &str = "/api/controls/1/reviews";
const POLICIES: &str = "/api/program/policies";
const POLICY_REVIEW: &str = "/api/program/policies/1/revisions/1/review";
const POLICY_PUBLISH: &str = "/api/program/policies/1/revisions/1/publish";
const POLICY_TEMPLATES: &str = "/api/program/policies/templates";
const VENDORS: &str = "/api/vendors";
const VENDOR_APPROVAL: &str = "/api/vendors/1/approval";
const VENDOR_QUESTIONS: &str = "/api/vendors/1/review-questions";
const VENDOR_CATALOG: &str = "/api/vendors/catalog";
const CUSTOM_RULE_CATALOG: &str = "/api/test-catalog/custom-rules";
const CUSTOM_RULE: &str = "/api/custom-rules/backups.restore-tested";
const TEST_SETTING: &str =
    "/api/test-catalog/google-workspace.super-admin-count/settings/super_admin_range";
const VERIFY_FIX: &str = "/api/remediations/1/verify";
const SEND_BACK_FIX: &str = "/api/remediations/1/send-back";
const CHECK_SUMMARIES: &str = "/api/check-summaries";
const CHECK_REVIEW: &str = "/api/checks/absent/review";
const RETENTION_OVERVIEW: &str = "/api/retention/overview";
const RETENTION_RULE: &str = "/api/retention/rules/uploaded_documents";
const LEGAL_HOLDS: &str = "/api/retention/legal-holds";
const RELEASE_LEGAL_HOLD: &str = "/api/retention/legal-holds/1/release";
const MEMBERS: &str = "/api/members";
const MEMBER_ROLE: &str = "/api/members/1/role";
const API_TOKENS: &str = "/api/api-tokens";

/// Rows of the route matrix pinned by hand: a preset, a route and the answer it gets. The matrix
/// test derives its expectations from each route's declaration, so these rows are what fails
/// when a declaration admits a preset it should not, or refuses one it should admit.
const PINNED_ANSWERS: [(Preset, &str, &str, Pinned); 234] = [
    (Preset::Administrator, "GET", DUE_DATES, Pinned::Refused),
    (
        Preset::ComplianceManager,
        "GET",
        DUE_DATES,
        Pinned::Admitted,
    ),
    (Preset::ControlOwner, "GET", DUE_DATES, Pinned::Refused),
    (Preset::Contributor, "GET", DUE_DATES, Pinned::Refused),
    // Control owners read the test catalogue that names the tests of their controls, and the
    // administrator, who changes a test's settings, opens the catalogue and each test's page.
    (Preset::Administrator, "GET", TEST_CATALOG, Pinned::Admitted),
    (Preset::ControlOwner, "GET", TEST_CATALOG, Pinned::Admitted),
    (Preset::Contributor, "GET", TEST_CATALOG, Pinned::Refused),
    (Preset::Administrator, "GET", TEST_RULE, Pinned::Admitted),
    (Preset::Contributor, "GET", TEST_RULE, Pinned::Refused),
    // Custom rules read like the test catalog: whoever opens Tests reads them too.
    (
        Preset::Administrator,
        "GET",
        CUSTOM_RULE_CATALOG,
        Pinned::Admitted,
    ),
    (
        Preset::Contributor,
        "GET",
        CUSTOM_RULE_CATALOG,
        Pinned::Refused,
    ),
    (Preset::Administrator, "GET", CUSTOM_RULE, Pinned::Admitted),
    (Preset::Contributor, "GET", CUSTOM_RULE, Pinned::Refused),
    // Program management reads the GitHub schedule and coverage it follows up; changing the
    // schedule stays with workspace administration.
    (
        Preset::Administrator,
        "GET",
        GITHUB_SCHEDULE,
        Pinned::Admitted,
    ),
    (
        Preset::ComplianceManager,
        "GET",
        GITHUB_SCHEDULE,
        Pinned::Admitted,
    ),
    (
        Preset::ControlOwner,
        "GET",
        GITHUB_SCHEDULE,
        Pinned::Refused,
    ),
    (
        Preset::ComplianceManager,
        "POST",
        GITHUB_SCHEDULE,
        Pinned::Refused,
    ),
    (
        Preset::Administrator,
        "GET",
        GITHUB_COVERAGE,
        Pinned::Admitted,
    ),
    (
        Preset::ComplianceManager,
        "GET",
        GITHUB_COVERAGE,
        Pinned::Admitted,
    ),
    (
        Preset::ControlOwner,
        "GET",
        GITHUB_COVERAGE,
        Pinned::Refused,
    ),
    (Preset::Contributor, "GET", GITHUB_COVERAGE, Pinned::Refused),
    // Connector coverage is read wherever a requirement's detail shows its automated tests:
    // by workspace administration and by program management, which opens that detail.
    (
        Preset::Administrator,
        "GET",
        CONNECTOR_COVERAGE,
        Pinned::Admitted,
    ),
    (
        Preset::ComplianceManager,
        "GET",
        CONNECTOR_COVERAGE,
        Pinned::Admitted,
    ),
    (
        Preset::ControlOwner,
        "GET",
        CONNECTOR_COVERAGE,
        Pinned::Refused,
    ),
    (
        Preset::Contributor,
        "GET",
        CONNECTOR_COVERAGE,
        Pinned::Refused,
    ),
    // Microsoft Entra ID is a connector: workspace administration alone reads it.
    (Preset::Administrator, "GET", ENTRA, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", ENTRA, Pinned::Refused),
    (Preset::Contributor, "GET", ENTRA, Pinned::Refused),
    // So is Okta.
    (Preset::Administrator, "GET", OKTA, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", OKTA, Pinned::Refused),
    (Preset::Contributor, "GET", OKTA, Pinned::Refused),
    // And Rippling.
    (Preset::Administrator, "GET", RIPPLING, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", RIPPLING, Pinned::Refused),
    (Preset::Contributor, "GET", RIPPLING, Pinned::Refused),
    // And Supabase, Vercel, Cloudflare and Netlify.
    (Preset::Administrator, "GET", SUPABASE, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", SUPABASE, Pinned::Refused),
    (Preset::Contributor, "GET", SUPABASE, Pinned::Refused),
    (Preset::Administrator, "GET", VERCEL, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", VERCEL, Pinned::Refused),
    (Preset::Contributor, "GET", VERCEL, Pinned::Refused),
    (Preset::Administrator, "GET", CLOUDFLARE, Pinned::Admitted),
    (
        Preset::ComplianceManager,
        "GET",
        CLOUDFLARE,
        Pinned::Refused,
    ),
    (Preset::Contributor, "GET", CLOUDFLARE, Pinned::Refused),
    (Preset::Administrator, "GET", NETLIFY, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", NETLIFY, Pinned::Refused),
    (Preset::Contributor, "GET", NETLIFY, Pinned::Refused),
    // And Microsoft Intune.
    (Preset::Administrator, "GET", INTUNE, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", INTUNE, Pinned::Refused),
    (Preset::Contributor, "GET", INTUNE, Pinned::Refused),
    // And Jamf Pro.
    (Preset::Administrator, "GET", JAMF_PRO, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", JAMF_PRO, Pinned::Refused),
    (Preset::Contributor, "GET", JAMF_PRO, Pinned::Refused),
    // And Kandji (Iru).
    (Preset::Administrator, "GET", KANDJI, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", KANDJI, Pinned::Refused),
    (Preset::Contributor, "GET", KANDJI, Pinned::Refused),
    // And Fleet.
    (Preset::Administrator, "GET", FLEET, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", FLEET, Pinned::Refused),
    (Preset::Contributor, "GET", FLEET, Pinned::Refused),
    // And Personio.
    (Preset::Administrator, "GET", PERSONIO, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", PERSONIO, Pinned::Refused),
    (Preset::Contributor, "GET", PERSONIO, Pinned::Refused),
    // And Auth0.
    (Preset::Administrator, "GET", AUTH0, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", AUTH0, Pinned::Refused),
    (Preset::Contributor, "GET", AUTH0, Pinned::Refused),
    // And Tailscale.
    (Preset::Administrator, "GET", TAILSCALE, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", TAILSCALE, Pinned::Refused),
    (Preset::Contributor, "GET", TAILSCALE, Pinned::Refused),
    // And SentinelOne.
    (Preset::Administrator, "GET", SENTINELONE, Pinned::Admitted),
    (
        Preset::ComplianceManager,
        "GET",
        SENTINELONE,
        Pinned::Refused,
    ),
    (Preset::Contributor, "GET", SENTINELONE, Pinned::Refused),
    // And OCI.
    // And Anthropic.
    (Preset::Administrator, "GET", ANTHROPIC, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", ANTHROPIC, Pinned::Refused),
    (Preset::Contributor, "GET", ANTHROPIC, Pinned::Refused),
    // And OpenAI.
    (Preset::Administrator, "GET", OPENAI, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", OPENAI, Pinned::Refused),
    (Preset::Contributor, "GET", OPENAI, Pinned::Refused),
    // And Clerk.
    (Preset::Administrator, "GET", CLERK, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", CLERK, Pinned::Refused),
    (Preset::Contributor, "GET", CLERK, Pinned::Refused),
    // And Doppler.
    (Preset::Administrator, "GET", DOPPLER, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", DOPPLER, Pinned::Refused),
    (Preset::Contributor, "GET", DOPPLER, Pinned::Refused),
    // And Terraform.
    (Preset::Administrator, "GET", TERRAFORM, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", TERRAFORM, Pinned::Refused),
    (Preset::Contributor, "GET", TERRAFORM, Pinned::Refused),
    // And Kubernetes.
    (Preset::Administrator, "GET", KUBERNETES, Pinned::Admitted),
    (
        Preset::ComplianceManager,
        "GET",
        KUBERNETES,
        Pinned::Refused,
    ),
    (Preset::Contributor, "GET", KUBERNETES, Pinned::Refused),
    // And Sentry.
    (Preset::Administrator, "GET", OCI, Pinned::Admitted),
    (Preset::Administrator, "GET", SENTRY, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", OCI, Pinned::Refused),
    (Preset::ComplianceManager, "GET", SENTRY, Pinned::Refused),
    (Preset::Contributor, "GET", OCI, Pinned::Refused),
    (Preset::Contributor, "GET", SENTRY, Pinned::Refused),
    // And PostHog.
    (Preset::Administrator, "GET", POSTHOG, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", POSTHOG, Pinned::Refused),
    (Preset::Contributor, "GET", POSTHOG, Pinned::Refused),
    // And Notion.
    (Preset::Administrator, "GET", NOTION, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", NOTION, Pinned::Refused),
    (Preset::Contributor, "GET", NOTION, Pinned::Refused),
    // And Confluence.
    (Preset::Administrator, "GET", CONFLUENCE, Pinned::Admitted),
    (
        Preset::ComplianceManager,
        "GET",
        CONFLUENCE,
        Pinned::Refused,
    ),
    (Preset::Contributor, "GET", CONFLUENCE, Pinned::Refused),
    // And Zendesk.
    (Preset::Administrator, "GET", ZENDESK, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", ZENDESK, Pinned::Refused),
    (Preset::Contributor, "GET", ZENDESK, Pinned::Refused),
    (Preset::Administrator, "GET", ASSETS, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", ASSETS, Pinned::Admitted),
    (Preset::Contributor, "GET", ASSETS, Pinned::Refused),
    // And Azure DevOps.
    (Preset::Administrator, "GET", AZURE_DEVOPS, Pinned::Admitted),
    (
        Preset::ComplianceManager,
        "GET",
        AZURE_DEVOPS,
        Pinned::Refused,
    ),
    (Preset::Contributor, "GET", AZURE_DEVOPS, Pinned::Refused),
    // And Bitbucket Cloud.
    (Preset::Administrator, "GET", BITBUCKET, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", BITBUCKET, Pinned::Refused),
    (Preset::Contributor, "GET", BITBUCKET, Pinned::Refused),
    // And GitLab.
    (Preset::Administrator, "GET", GITLAB, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", GITLAB, Pinned::Refused),
    (Preset::Contributor, "GET", GITLAB, Pinned::Refused),
    // And CrowdStrike Falcon.
    (
        Preset::Administrator,
        "GET",
        CROWDSTRIKE_FALCON,
        Pinned::Admitted,
    ),
    (
        Preset::ComplianceManager,
        "GET",
        CROWDSTRIKE_FALCON,
        Pinned::Refused,
    ),
    (
        Preset::Contributor,
        "GET",
        CROWDSTRIKE_FALCON,
        Pinned::Refused,
    ),
    // And Microsoft Defender for Endpoint.
    (
        Preset::Administrator,
        "GET",
        MICROSOFT_DEFENDER_ENDPOINT,
        Pinned::Admitted,
    ),
    (
        Preset::ComplianceManager,
        "GET",
        MICROSOFT_DEFENDER_ENDPOINT,
        Pinned::Refused,
    ),
    (
        Preset::Contributor,
        "GET",
        MICROSOFT_DEFENDER_ENDPOINT,
        Pinned::Refused,
    ),
    // And KnowBe4.
    (Preset::Administrator, "GET", KNOWBE4, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", KNOWBE4, Pinned::Refused),
    (Preset::Contributor, "GET", KNOWBE4, Pinned::Refused),
    // And 1Password.
    (Preset::Administrator, "GET", ONEPASSWORD, Pinned::Admitted),
    (
        Preset::ComplianceManager,
        "GET",
        ONEPASSWORD,
        Pinned::Refused,
    ),
    (Preset::Contributor, "GET", ONEPASSWORD, Pinned::Refused),
    // And PagerDuty.
    (Preset::Administrator, "GET", PAGERDUTY, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", PAGERDUTY, Pinned::Refused),
    (Preset::Contributor, "GET", PAGERDUTY, Pinned::Refused),
    // And BambooHR.
    (Preset::Administrator, "GET", BAMBOOHR, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", BAMBOOHR, Pinned::Refused),
    (Preset::Contributor, "GET", BAMBOOHR, Pinned::Refused),
    // And Deel.
    (Preset::Administrator, "GET", DEEL, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", DEEL, Pinned::Refused),
    (Preset::Contributor, "GET", DEEL, Pinned::Refused),
    // And Jira Cloud.
    (Preset::Administrator, "GET", JIRA, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", JIRA, Pinned::Refused),
    (Preset::Contributor, "GET", JIRA, Pinned::Refused),
    // And Linear.
    (Preset::Administrator, "GET", LINEAR, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", LINEAR, Pinned::Refused),
    (Preset::Contributor, "GET", LINEAR, Pinned::Refused),
    // And Snyk.
    (Preset::Administrator, "GET", SNYK, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", SNYK, Pinned::Refused),
    (Preset::Contributor, "GET", SNYK, Pinned::Refused),
    // And Sophos Central.
    (
        Preset::Administrator,
        "GET",
        SOPHOS_CENTRAL,
        Pinned::Admitted,
    ),
    (
        Preset::ComplianceManager,
        "GET",
        SOPHOS_CENTRAL,
        Pinned::Refused,
    ),
    (Preset::Contributor, "GET", SOPHOS_CENTRAL, Pinned::Refused),
    // And Snowflake.
    (Preset::Administrator, "GET", SNOWFLAKE, Pinned::Admitted),
    (Preset::ComplianceManager, "GET", SNOWFLAKE, Pinned::Refused),
    (Preset::Contributor, "GET", SNOWFLAKE, Pinned::Refused),
    // And Tenable VM.
    (Preset::Administrator, "GET", TENABLE_VM, Pinned::Admitted),
    (
        Preset::ComplianceManager,
        "GET",
        TENABLE_VM,
        Pinned::Refused,
    ),
    (Preset::Contributor, "GET", TENABLE_VM, Pinned::Refused),
    // And Qualys VMDR.
    (Preset::Administrator, "GET", QUALYS_VMDR, Pinned::Admitted),
    (
        Preset::ComplianceManager,
        "GET",
        QUALYS_VMDR,
        Pinned::Refused,
    ),
    (Preset::Contributor, "GET", QUALYS_VMDR, Pinned::Refused),
    // And People joins.
    (Preset::Administrator, "GET", PEOPLE_JOINS, Pinned::Admitted),
    (
        Preset::ComplianceManager,
        "GET",
        PEOPLE_JOINS,
        Pinned::Refused,
    ),
    (Preset::Contributor, "GET", PEOPLE_JOINS, Pinned::Refused),
    // A control's reviews are read with the control: by whoever reads controls.
    (Preset::Administrator, "GET", REVIEWS, Pinned::Refused),
    (Preset::ControlOwner, "GET", REVIEWS, Pinned::Admitted),
    (Preset::Contributor, "GET", REVIEWS, Pinned::Refused),
    // Starter policy templates start a policy draft: whoever creates policies reads them.
    (
        Preset::Administrator,
        "GET",
        POLICY_TEMPLATES,
        Pinned::Refused,
    ),
    (
        Preset::ComplianceManager,
        "GET",
        POLICY_TEMPLATES,
        Pinned::Admitted,
    ),
    (
        Preset::ControlOwner,
        "GET",
        POLICY_TEMPLATES,
        Pinned::Refused,
    ),
    (
        Preset::Contributor,
        "GET",
        POLICY_TEMPLATES,
        Pinned::Refused,
    ),
    // A vendor's review questions serve its review: whoever records vendor reviews reads them.
    (
        Preset::Administrator,
        "GET",
        VENDOR_QUESTIONS,
        Pinned::Refused,
    ),
    (
        Preset::ComplianceManager,
        "GET",
        VENDOR_QUESTIONS,
        Pinned::Admitted,
    ),
    (
        Preset::ControlOwner,
        "GET",
        VENDOR_QUESTIONS,
        Pinned::Refused,
    ),
    (
        Preset::Contributor,
        "GET",
        VENDOR_QUESTIONS,
        Pinned::Refused,
    ),
    // The starter vendor catalog is what a vendor is created from: whoever creates and edits
    // vendors reads it.
    (
        Preset::Administrator,
        "GET",
        VENDOR_CATALOG,
        Pinned::Refused,
    ),
    (
        Preset::ComplianceManager,
        "GET",
        VENDOR_CATALOG,
        Pinned::Admitted,
    ),
    (Preset::ControlOwner, "GET", VENDOR_CATALOG, Pinned::Refused),
    (Preset::Contributor, "GET", VENDOR_CATALOG, Pinned::Refused),
    // The values every test judges with are set by the administrator and the compliance manager
    // only: a control owner reads them on the test's page, and a contributor, who does not open
    // the test catalogue, does not.
    (Preset::Administrator, "PUT", TEST_SETTING, Pinned::Admitted),
    (
        Preset::ComplianceManager,
        "PUT",
        TEST_SETTING,
        Pinned::Admitted,
    ),
    (Preset::ControlOwner, "PUT", TEST_SETTING, Pinned::Refused),
    (Preset::Contributor, "PUT", TEST_SETTING, Pinned::Refused),
    // Program management verifies or sends back the fix an assignee recorded.
    (Preset::Administrator, "POST", VERIFY_FIX, Pinned::Refused),
    (
        Preset::ComplianceManager,
        "POST",
        VERIFY_FIX,
        Pinned::Admitted,
    ),
    (Preset::ControlOwner, "POST", VERIFY_FIX, Pinned::Refused),
    (Preset::Contributor, "POST", VERIFY_FIX, Pinned::Refused),
    (
        Preset::Administrator,
        "POST",
        SEND_BACK_FIX,
        Pinned::Refused,
    ),
    (
        Preset::ComplianceManager,
        "POST",
        SEND_BACK_FIX,
        Pinned::Admitted,
    ),
    (Preset::ControlOwner, "POST", SEND_BACK_FIX, Pinned::Refused),
    (Preset::Contributor, "POST", SEND_BACK_FIX, Pinned::Refused),
    // An assignee reads the checks their open tasks name; the route admits them and the check
    // itself decides (an unnamed check reads as not found).
    (
        Preset::Administrator,
        "GET",
        CHECK_SUMMARIES,
        Pinned::Refused,
    ),
    (
        Preset::Contributor,
        "GET",
        CHECK_SUMMARIES,
        Pinned::Admitted,
    ),
    (Preset::Administrator, "GET", CHECK_REVIEW, Pinned::Refused),
    (Preset::Contributor, "GET", CHECK_REVIEW, Pinned::Admitted),
    // Evidence retention overview is readable by administrators and compliance managers (not
    // control owners or contributors). Configuring rules requires `privacy:workspace`
    // (ComplianceManager), while placing or releasing legal holds requires `legal_hold:workspace`
    // (Administrator), enforcing separation of duties.
    (
        Preset::Administrator,
        "GET",
        RETENTION_OVERVIEW,
        Pinned::Admitted,
    ),
    (
        Preset::ComplianceManager,
        "GET",
        RETENTION_OVERVIEW,
        Pinned::Admitted,
    ),
    (
        Preset::ControlOwner,
        "GET",
        RETENTION_OVERVIEW,
        Pinned::Refused,
    ),
    (
        Preset::Contributor,
        "GET",
        RETENTION_OVERVIEW,
        Pinned::Refused,
    ),
    (
        Preset::Administrator,
        "PUT",
        RETENTION_RULE,
        Pinned::Refused,
    ),
    (
        Preset::ComplianceManager,
        "PUT",
        RETENTION_RULE,
        Pinned::Admitted,
    ),
    (Preset::ControlOwner, "PUT", RETENTION_RULE, Pinned::Refused),
    (Preset::Contributor, "PUT", RETENTION_RULE, Pinned::Refused),
    (Preset::Administrator, "POST", LEGAL_HOLDS, Pinned::Admitted),
    (
        Preset::ComplianceManager,
        "POST",
        LEGAL_HOLDS,
        Pinned::Refused,
    ),
    (Preset::ControlOwner, "POST", LEGAL_HOLDS, Pinned::Refused),
    (Preset::Contributor, "POST", LEGAL_HOLDS, Pinned::Refused),
    (
        Preset::Administrator,
        "POST",
        RELEASE_LEGAL_HOLD,
        Pinned::Admitted,
    ),
    (
        Preset::ComplianceManager,
        "POST",
        RELEASE_LEGAL_HOLD,
        Pinned::Refused,
    ),
    (
        Preset::ControlOwner,
        "POST",
        RELEASE_LEGAL_HOLD,
        Pinned::Refused,
    ),
    (
        Preset::Contributor,
        "POST",
        RELEASE_LEGAL_HOLD,
        Pinned::Refused,
    ),
    // An approval-only member reads Policies, Vendors and checks with exception proposals, and
    // approves policies and vendors, without creating, editing or managing anything else.
    (Preset::Approver, "GET", POLICIES, Pinned::Admitted),
    (Preset::Approver, "POST", POLICY_REVIEW, Pinned::Admitted),
    (Preset::Approver, "POST", POLICY_PUBLISH, Pinned::Admitted),
    (Preset::Approver, "GET", VENDORS, Pinned::Admitted),
    (Preset::Approver, "POST", VENDOR_APPROVAL, Pinned::Admitted),
    (Preset::Approver, "GET", CHECK_SUMMARIES, Pinned::Admitted),
    (Preset::Approver, "GET", CHECK_REVIEW, Pinned::Admitted),
    (Preset::Approver, "POST", POLICIES, Pinned::Refused),
    (Preset::Approver, "POST", VENDORS, Pinned::Refused),
    (Preset::Approver, "GET", POLICY_TEMPLATES, Pinned::Refused),
    (Preset::Approver, "GET", VENDOR_CATALOG, Pinned::Refused),
    (Preset::Approver, "GET", VENDOR_QUESTIONS, Pinned::Refused),
    (Preset::Approver, "GET", DUE_DATES, Pinned::Refused),
    (Preset::Approver, "GET", TEST_CATALOG, Pinned::Refused),
    (Preset::Approver, "GET", RETENTION_OVERVIEW, Pinned::Refused),
    (Preset::Approver, "POST", LEGAL_HOLDS, Pinned::Refused),
    (Preset::Approver, "POST", VERIFY_FIX, Pinned::Refused),
    (Preset::Approver, "GET", MEMBERS, Pinned::Refused),
    (Preset::Approver, "POST", MEMBERS, Pinned::Refused),
    (Preset::Approver, "POST", MEMBER_ROLE, Pinned::Refused),
    (Preset::Approver, "GET", API_TOKENS, Pinned::Refused),
    (Preset::Approver, "POST", API_TOKENS, Pinned::Refused),
    (
        Preset::Approver,
        "POST",
        "/api/service-accounts/1/revoke",
        Pinned::Refused,
    ),
    (
        Preset::Approver,
        "POST",
        "/api/service-accounts/1/grants/revoke",
        Pinned::Refused,
    ),
];

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn each_preset_gets_the_pinned_answer_on_each_pinned_route() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let mut cookies = std::collections::HashMap::new();
    let mut failures = Vec::new();
    for (preset, method, uri, expected) in PINNED_ANSWERS {
        let name = format!("{preset:?}").to_lowercase();
        if let std::collections::hash_map::Entry::Vacant(entry) = cookies.entry(preset) {
            entry.insert(
                sign_in_as(&pool, &app, &workspace, &name, Role::Operator, &[preset]).await,
            );
        }
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let body = (method == Method::POST)
            .then(|| json!({"workspaceId":workspace,"memberId":name,"enabled":true}));
        let answer = call(&app, method.clone(), uri, &cookies[&preset], body).await;
        let pinned = match expected {
            Pinned::Refused => answer == wrong_role(),
            Pinned::Admitted => {
                ![StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN].contains(&answer.0)
            }
        };
        if !pinned {
            failures.push(format!(
                "{preset:?} {method} {uri}: expected {expected:?}, got {answer:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// An evidence document version `uploader` recorded straight in the store, for a fix to name.
async fn stored_document(pool: &PgPool, workspace: &str, request: &str, uploader: &str) -> i64 {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
             (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Access review export', 'internal', 'priya', 'priya', $2) RETURNING id",
    )
    .bind(workspace)
    .bind(request)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
             (workspace_id, document_id, version, content_digest, size_bytes, content_type,
              file_name, uploaded_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 12, 'application/pdf', 'access-review.pdf', $5, $4)",
    )
    .bind(workspace)
    .bind(id)
    .bind("c".repeat(64))
    .bind(request)
    .bind(uploader)
    .execute(pool)
    .await
    .unwrap();
    id
}

/// A remediation task of an external finding, owned by `owner`; returns its ID.
async fn remediation_task(pool: &PgPool, workspace: &str, owner: &str) -> String {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, owner_member_id, opened_by, assigned_by,
              severity, default_due_on, due_on)
         VALUES ($1, 'external_finding', $2, $3, 'priya', 'priya', 'high', '2030-01-02',
                 '2030-01-02')
         RETURNING id",
    )
    .bind(workspace)
    .bind(format!("finding-{owner}"))
    .bind(owner)
    .fetch_one(pool)
    .await
    .unwrap();
    id.to_string()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_contributor_fixes_their_own_task_and_answers_their_own_request_only() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let manager = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let cara = sign_in_as(
        &pool,
        &app,
        &workspace,
        "cara",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    sign_in_as(
        &pool,
        &app,
        &workspace,
        "dan",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let own = remediation_task(&pool, &workspace, "cara").await;
    let others = remediation_task(&pool, &workspace, "dan").await;
    let registered = stored_document(&pool, &workspace, "registered", "priya").await;
    let document = stored_document(&pool, &workspace, "fix-document", "cara").await;
    let fix_with = |task: &str, document: i64| {
        (
            format!("/api/remediations/{task}/fix"),
            json!({"workspaceId":workspace,"memberId":"cara","documentId":document.to_string(),
                "documentVersion":1}),
        )
    };
    let fix = |task: &str| fix_with(task, document);

    // Another member's task reads as not found, as their requests do; their own closes with the
    // document.
    let (path, body) = fix(&others);
    assert_eq!(
        call(&app, Method::POST, &path, &cara, Some(body)).await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );
    // A document of the register they cannot read is not theirs to name.
    let (path, body) = fix_with(&own, registered);
    assert_eq!(
        call(&app, Method::POST, &path, &cara, Some(body)).await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );
    let (path, body) = fix(&own);
    let (status, fixed) = call(&app, Method::POST, &path, &cara, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{fixed}");
    assert_eq!(fixed["owner"]["id"], "cara", "{fixed}");
    let (status, every) = call(&app, Method::GET, "/api/remediations", &manager, None).await;
    assert_eq!(status, StatusCode::OK, "{every}");
    let still_open: Vec<&str> = every["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|task| task["status"] == "open")
        .map(|task| task["owner"]["id"].as_str().unwrap())
        .collect();
    assert_eq!(still_open, ["dan"], "{every}");

    // The evidence request assigned to them takes their submission.
    let control = control(&app, &workspace, ("priya", &manager), "priya").await;
    let requests = format!("/api/controls/{control}/evidence-requests");
    let (status, asked) = call(
        &app,
        Method::POST,
        &requests,
        &manager,
        Some(
            json!({"workspaceId":workspace,"memberId":"priya","requestId":"ask-cara",
            "expectedRevision":1,"assigneeMemberId":"cara",
            "prompt":"Upload the March access review export.","dueOn":"2030-01-02"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{asked}");
    let request = asked["request"]["id"].as_str().unwrap();
    let (status, submitted) = call(
        &app,
        Method::POST,
        &format!("{requests}/{request}/submit"),
        &cara,
        Some(
            json!({"workspaceId":workspace,"memberId":"cara","requestId":"answer",
            "submission":{"kind":"record","title":"March access review",
                "documentReference":"access-review-export",
                "documentDigest":format!("sha256:{}", "b".repeat(64)),"evidenceOn":"2026-03-10"}}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");
}

/// A failed check with one observation, and the task of the exception an auditor noted on it,
/// owned by `owner`; returns the task's ID.
async fn check_task(pool: &PgPool, workspace: &str, owner: &str) -> String {
    let check = format!("branch-protection-{owner}");
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,'Main branch protection','Main takes changes only through a reviewed pull request.',
                 'northwind/payments','2026-12-01T09:00:00Z','failed','github.branch_protection@1')",
    )
    .bind(workspace)
    .bind(&check)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO observations (workspace_id,id,check_id,label,detail,recorded_at,source)
         VALUES ($1,$2,$3,'Branch rule','Main accepts direct pushes.','2026-12-01T08:59:00Z','GitHub')",
    )
    .bind(workspace)
    .bind(format!("{check}-rule"))
    .bind(&check)
    .execute(pool)
    .await
    .unwrap();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, owner_member_id, opened_by, assigned_by,
              severity, default_due_on, due_on)
         VALUES ($1, 'review_disposition', $2, $3, 'priya', 'priya', 'high', '2030-01-02',
                 '2030-01-02')
         RETURNING id",
    )
    .bind(workspace)
    .bind(&check)
    .bind(owner)
    .fetch_one(pool)
    .await
    .unwrap();
    id.to_string()
}

async fn upload_file(app: &Router, path: &str, cookie: &str, bytes: &[u8]) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/pdf")
                .body(Body::from(bytes.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_contributor_reads_their_task_uploads_its_fix_document_and_records_the_fix() {
    let pool = pool().await;
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        root.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let mut state = state(pool.clone());
    state.evidence_store = Some(EvidenceStore::open(root.path().to_path_buf()).unwrap());
    let app = crate::app(state, Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let mut cookies = std::collections::HashMap::new();
    for (member, preset) in [
        ("cara", Preset::Contributor),
        ("dan", Preset::Contributor),
        ("ada", Preset::Administrator),
    ] {
        let cookie = sign_in_as(&pool, &app, &workspace, member, Role::Operator, &[preset]).await;
        cookies.insert(member, cookie);
    }
    let cara = &cookies["cara"];
    let own = check_task(&pool, &workspace, "cara").await;
    let others = check_task(&pool, &workspace, "dan").await;

    // The task carries the check it names: its result, what it requires and what it observed.
    let (status, task) = call(
        &app,
        Method::GET,
        &format!("/api/remediations/{own}"),
        cara,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    assert_eq!(
        task["checkDetail"],
        json!({"result":"failed",
            "description":"Main takes changes only through a reviewed pull request.",
            "observations":[{"label":"Branch rule","detail":"Main accepts direct pushes.",
                "recordedAt":"2026-12-01T08:59:00Z"}]}),
        "{task}"
    );
    // Another member's task reads as not found, so a reassigned task never reads as a session
    // that lost its role; a member who contributes nothing is refused before it is read.
    for (cookie, task, answer) in [
        (
            cara,
            &others,
            (StatusCode::NOT_FOUND, json!({"error":"not_found"})),
        ),
        (&cookies["ada"], &own, wrong_role()),
    ] {
        assert_eq!(
            call(
                &app,
                Method::GET,
                &format!("/api/remediations/{task}"),
                cookie,
                None
            )
            .await,
            answer,
            "{task}"
        );
    }

    // The fix document is uploaded to the task and named in the fix.
    let bytes = b"%PDF-1.7 synthetic branch protection settings export";
    let sha256 = open_compliance_core::canonical_json::sha256_prefixed(bytes);
    let upload = |task: &str, request: &str| {
        format!(
            "/api/remediations/{task}/documents?workspaceId={workspace}&memberId=cara\
             &requestId={request}&title=Branch%20protection%20settings&classification=internal\
             &fileName=branch-protection.pdf&sha256={sha256}"
        )
    };
    assert_eq!(
        upload_file(&app, &upload(&others, "steal"), cara, bytes).await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );
    let (status, stored) = upload_file(&app, &upload(&own, "settings"), cara, bytes).await;
    assert_eq!(status, StatusCode::CREATED, "{stored}");
    let (status, fixed) = call(
        &app,
        Method::POST,
        &format!("/api/remediations/{own}/fix"),
        cara,
        Some(json!({"workspaceId":workspace,"memberId":"cara",
            "documentId":stored["document"]["id"],"documentVersion":stored["version"]["version"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fixed}");
    assert_eq!(
        fixed["fixDocument"]["title"], "Branch protection settings",
        "{fixed}"
    );
    // Until program management verifies the fix, the assignee can upload and record a replacement.
    let (status, replacement) = upload_file(&app, &upload(&own, "replacement"), cara, bytes).await;
    assert_eq!(status, StatusCode::CREATED, "{replacement}");
    let (status, replaced) = call(
        &app,
        Method::POST,
        &format!("/api/remediations/{own}/fix"),
        cara,
        Some(json!({"workspaceId":workspace,"memberId":"cara",
            "documentId":replacement["document"]["id"],
            "documentVersion":replacement["version"]["version"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replaced}");
    assert_eq!(
        replaced["fixDocument"]["id"], replacement["document"]["id"],
        "{replaced}"
    );
    // Once program management verifies the fix, the task takes no further document.
    let (status, verified) = verify_fix(&app, &workspace, &own, ("priya", &priya)).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(
        upload_file(&app, &upload(&own, "again"), cara, bytes).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"remediation_conflict"})
        )
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_compliance_manager_alone_approves_and_publishes_a_policy() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    sign_in_as(
        &pool,
        &app,
        &workspace,
        "ada",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let mia = sign_in_as(
        &pool,
        &app,
        &workspace,
        "mia",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let actor =
        |request: &str| json!({"workspaceId":workspace,"memberId":"mia","requestId":request});
    let mut creation = actor("policy");
    creation["title"] = json!("Access control policy");
    creation["content"] = json!("Review privileged access every quarter.");
    let (status, created) = call(
        &app,
        Method::POST,
        "/api/program/policies",
        &mia,
        Some(creation),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let revisions = format!(
        "/api/program/policies/{}/revisions",
        created["revision"]["policyId"].as_str().unwrap()
    );
    let mut review = actor("review");
    review["decision"] = json!("approved");
    review["reason"] = json!("Ready for the workspace.");
    review["singleOperator"] = json!(true);
    let (status, reviewed) = call(
        &app,
        Method::POST,
        &format!("{revisions}/1/review"),
        &mia,
        Some(review),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    let (status, published) = call(
        &app,
        Method::POST,
        &format!("{revisions}/1/publish"),
        &mia,
        Some(actor("publication")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{published}");
}

/// Sets a member's presets as an administrator's change would.
async fn change_presets(pool: &PgPool, workspace: &str, member: &str, presets: &[Preset]) {
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .bind(presets)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn owners_and_assignees_are_members_whose_presets_can_do_the_work() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let manager = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    for (member, preset) in [
        ("omar", Preset::ControlOwner),
        ("ada", Preset::Administrator),
        ("cara", Preset::Contributor),
    ] {
        sign_in_as(&pool, &app, &workspace, member, Role::Operator, &[preset]).await;
    }
    let owned = control(&app, &workspace, ("priya", &manager), "omar").await;
    let owner_active = || async {
        let (status, listed) = call(&app, Method::GET, "/api/controls", &manager, None).await;
        assert_eq!(status, StatusCode::OK, "{listed}");
        listed["controls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|control| control["id"] == owned.as_str())
            .unwrap()["ownerActive"]
            .clone()
    };
    let missing_owner = || async {
        let (status, work) = call(&app, Method::GET, "/api/my-work", &manager, None).await;
        assert_eq!(status, StatusCode::OK, "{work}");
        [
            "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
        ]
        .into_iter()
        .flat_map(|group| work["groups"][group]["items"].as_array().unwrap().clone())
        .any(|item| item["kind"] == "control_owner" && item["id"] == owned.as_str())
    };
    assert_eq!(owner_active().await, json!(true));
    assert!(!missing_owner().await);

    // An owner who can no longer change their control leaves it without an owner.
    change_presets(&pool, &workspace, "omar", &[Preset::Contributor]).await;
    assert_eq!(owner_active().await, json!(false));
    assert!(missing_owner().await);

    // A member who could not open the request is not asked for evidence; a contributor is.
    let requests = format!("/api/controls/{owned}/evidence-requests");
    let ask = |assignee: &str| {
        Some(json!({"workspaceId":workspace,"memberId":"priya",
            "requestId":format!("ask-{assignee}"),"expectedRevision":1,
            "assigneeMemberId":assignee,"prompt":"Upload the March access review export.",
            "dueOn":"2030-01-02"}))
    };
    assert_eq!(
        call(&app, Method::POST, &requests, &manager, ask("ada")).await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error":"evidence_request_assignee_role_not_allowed"})
        )
    );
    let (status, asked) = call(&app, Method::POST, &requests, &manager, ask("cara")).await;
    assert_eq!(status, StatusCode::CREATED, "{asked}");
    assert_eq!(asked["request"]["assigneeActive"], true, "{asked}");

    // A control's evidence schedule names only a member who could answer what it asks.
    let scheduled = |assignee: &str| {
        let mut body = definition(
            &workspace,
            "priya",
            &format!("scheduled-{assignee}"),
            "priya",
        );
        body["evidenceCadence"] = json!("periodic_manual");
        body["evidenceInterval"] = json!("quarterly");
        body["evidenceGraceDays"] = json!(10);
        body["evidenceAssigneeMemberId"] = json!(assignee);
        Some(body)
    };
    let (status, refused) = call(
        &app,
        Method::POST,
        "/api/controls",
        &manager,
        scheduled("ada"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{refused}");
    let (status, created) = call(
        &app,
        Method::POST,
        "/api/controls",
        &manager,
        scheduled("cara"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    // A review that changes the control names its owner as a revision does: a member who could
    // change the control, not one who could only do assigned work.
    let changed = |owner: &str, request: &str| {
        Some(
            json!({"workspaceId":workspace,"memberId":"priya","requestId":request,
            "expectedRevision":1,"outcome":"changed","note":"The owner moves.",
            "definition":{"title":"Quarterly access review","objective":"Review who can reach production.",
                "scope":"Production","ownerMemberId":owner,"applicability":"applicable",
                "nextReviewOn":"2030-03-01"}}),
        )
    };
    let reviews = format!("/api/controls/{owned}/reviews");
    let (status, refused) = call(
        &app,
        Method::POST,
        &reviews,
        &manager,
        changed("cara", "to-cara"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{refused}");
    let (status, reviewed) = call(
        &app,
        Method::POST,
        &reviews,
        &manager,
        changed("priya", "to-priya"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");

    // A remediation task whose owner could not fix it reads as unowned.
    remediation_task(&pool, &workspace, "ada").await;
    remediation_task(&pool, &workspace, "cara").await;
    let (status, tasks) = call(&app, Method::GET, "/api/remediations", &manager, None).await;
    assert_eq!(status, StatusCode::OK, "{tasks}");
    let mut unowned: Vec<(String, bool)> = tasks["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|task| {
            (
                task["owner"]["id"].as_str().unwrap().to_owned(),
                task["unowned"].as_bool().unwrap(),
            )
        })
        .collect();
    unowned.sort();
    assert_eq!(
        unowned,
        [("ada".to_owned(), true), ("cara".to_owned(), false)],
        "{tasks}"
    );
}

/// The fix `member` recorded on `task` with the document version `document` they uploaded.
async fn record_fix(
    app: &Router,
    workspace: &str,
    task: &str,
    member: (&str, &str),
    document: i64,
) -> (StatusCode, Value) {
    call(
        app,
        Method::POST,
        &format!("/api/remediations/{task}/fix"),
        member.1,
        Some(
            json!({"workspaceId":workspace,"memberId":member.0,"documentId":document.to_string(),
            "documentVersion":1}),
        ),
    )
    .await
}

/// When the fix `cookie` reads on `task` was recorded, which a decision on it names.
async fn fixed_at(app: &Router, task: &str, cookie: &str) -> Value {
    let path = format!("/api/remediations/{task}");
    let (_, read) = call(app, Method::GET, &path, cookie, None).await;
    read["fixedAt"].clone()
}

async fn verify_fix(
    app: &Router,
    workspace: &str,
    task: &str,
    member: (&str, &str),
) -> (StatusCode, Value) {
    let read = fixed_at(app, task, member.1).await;
    call(
        app,
        Method::POST,
        &format!("/api/remediations/{task}/verify"),
        member.1,
        Some(json!({"workspaceId":workspace,"memberId":member.0,"expectedFixedAt":read})),
    )
    .await
}

async fn send_back_fix(
    app: &Router,
    workspace: &str,
    task: &str,
    member: (&str, &str),
    reason: &str,
) -> (StatusCode, Value) {
    let read = fixed_at(app, task, member.1).await;
    call(
        app,
        Method::POST,
        &format!("/api/remediations/{task}/send-back"),
        member.1,
        Some(json!({"workspaceId":workspace,"memberId":member.0,"expectedFixedAt":read,"reason":reason})),
    )
    .await
}

mod fix_verification;

/// The rows of `cookie`'s work queue that name the task `task`, with their action.
async fn queued(app: &Router, cookie: &str, task: &str) -> Vec<String> {
    let (status, work) = call(app, Method::GET, "/api/my-work", cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    work["groups"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|group| group["items"].as_array().unwrap())
        .filter(|item| item["kind"] == "remediation_task" && item["id"] == task)
        .map(|item| item["primaryAction"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_assignee_records_the_fix_and_only_program_management_verifies_it_in_a_separate_step() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let manager = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let mut cookies = std::collections::HashMap::new();
    for (member, preset) in [
        ("cara", Preset::Contributor),
        ("omar", Preset::ControlOwner),
        ("ada", Preset::Administrator),
    ] {
        let cookie = sign_in_as(&pool, &app, &workspace, member, Role::Operator, &[preset]).await;
        cookies.insert(member, cookie);
    }
    let cara = ("cara", cookies["cara"].as_str());
    let task = check_task(&pool, &workspace, "cara").await;
    let document = stored_document(&pool, &workspace, "fix-document", "cara").await;
    assert_eq!(queued(&app, cara.1, &task).await, ["open_check"]);
    // Nothing to verify before a fix is recorded.
    assert_eq!(
        verify_fix(&app, &workspace, &task, ("priya", &manager)).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"remediation_not_fixed"})
        )
    );

    // The assignee's fix leaves the task open, out of their queue and in program management's.
    let (status, fixed) = record_fix(&app, &workspace, &task, cara, document).await;
    assert_eq!(status, StatusCode::OK, "{fixed}");
    assert_eq!(fixed["status"], "fixed", "{fixed}");
    assert_eq!(fixed["fixedBy"]["id"], "cara", "{fixed}");
    assert_eq!(fixed["closedBy"], Value::Null, "{fixed}");
    assert_eq!(fixed["verifiedBy"], Value::Null, "{fixed}");
    assert!(queued(&app, cara.1, &task).await.is_empty());
    assert_eq!(queued(&app, &manager, &task).await, ["verify_fix"]);
    let (status, listed) = call(&app, Method::GET, "/api/remediations", &manager, None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["tasks"][0]["status"], "fixed", "{listed}");

    // No one without program management verifies it, the assignee included.
    for member in ["cara", "omar", "ada"] {
        assert_eq!(
            verify_fix(&app, &workspace, &task, (member, &cookies[member])).await,
            wrong_role(),
            "{member}"
        );
    }
    let (status, verified) = verify_fix(&app, &workspace, &task, ("priya", &manager)).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["status"], "verified", "{verified}");
    assert_eq!(verified["closedBy"], "evidence", "{verified}");
    assert_eq!(verified["verifiedBy"]["id"], "priya", "{verified}");
    assert_eq!(verified["fixedBy"]["id"], "cara", "{verified}");
    let kinds: Vec<&str> = verified["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["fixed", "verified"], "{verified}");
    assert!(queued(&app, &manager, &task).await.is_empty());
    // A replay answers with the closed task.
    assert_eq!(
        verify_fix(&app, &workspace, &task, ("priya", &manager)).await,
        (StatusCode::OK, verified)
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_assignee_opens_the_full_view_of_the_check_their_open_task_names_and_no_other() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let manager = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let cara = sign_in_as(
        &pool,
        &app,
        &workspace,
        "cara",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let ada = sign_in_as(
        &pool,
        &app,
        &workspace,
        "ada",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    sign_in_as(
        &pool,
        &app,
        &workspace,
        "dan",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let task = check_task(&pool, &workspace, "cara").await;
    check_task(&pool, &workspace, "dan").await;
    let (own, other) = ("branch-protection-cara", "branch-protection-dan");
    let not_found = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let summaries = |cookie: &str| {
        let cookie = cookie.to_owned();
        let app = app.clone();
        async move {
            let (status, page) =
                call(&app, Method::GET, "/api/check-summaries", &cookie, None).await;
            assert_eq!(status, StatusCode::OK, "{page}");
            page["checks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|check| check["id"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        }
    };

    // The list holds the check their open task names, and the check, its review and its
    // exceptions open; another member's check reads as not found.
    assert_eq!(summaries(&cara).await, [own]);
    let (status, detail) = call(
        &app,
        Method::GET,
        &format!("/api/checks/{own}"),
        &cara,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let (status, review) = call(
        &app,
        Method::GET,
        &format!("/api/checks/{own}/review"),
        &cara,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let digest = review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let exceptions =
        |check: &str| format!("/api/checks/{check}/exceptions?evidenceRevisionDigest={digest}");
    let (status, exception) = call(&app, Method::GET, &exceptions(own), &cara, None).await;
    assert_eq!(status, StatusCode::OK, "{exception}");
    for path in [
        format!("/api/checks/{other}"),
        format!("/api/checks/{other}/review"),
        exceptions(other),
    ] {
        assert_eq!(
            call(&app, Method::GET, &path, &cara, None).await,
            not_found,
            "{path}"
        );
    }
    // A member who contributes nothing is refused before any check is read.
    assert_eq!(
        call(&app, Method::GET, &format!("/api/checks/{own}"), &ada, None).await,
        wrong_role()
    );

    // A recorded fix keeps the check open to them until it is verified; then it closes with the task.
    let document = stored_document(&pool, &workspace, "fix-document", "cara").await;
    let (status, fixed) = record_fix(&app, &workspace, &task, ("cara", &cara), document).await;
    assert_eq!(status, StatusCode::OK, "{fixed}");
    assert_eq!(summaries(&cara).await, [own]);
    let (status, verified) = verify_fix(&app, &workspace, &task, ("priya", &manager)).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert!(summaries(&cara).await.is_empty());
    for path in [
        format!("/api/checks/{own}"),
        format!("/api/checks/{own}/review"),
        exceptions(own),
    ] {
        assert_eq!(
            call(&app, Method::GET, &path, &cara, None).await,
            not_found,
            "{path}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_fix_recorded_before_the_split_keeps_its_task_closed() {
    // A schema of its own, migrated to the release before fixes were verified separately.
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let schema = format!("fixsplit_{}", &access::random_token().unwrap()[..16]);
    let admin = crate::test_support::connect_test_pool(&url).await;
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    let search_path = format!("SET search_path TO {schema}, public");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .after_connect(move |connection, _| {
            let search_path = search_path.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(&search_path[..]))
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(crate::test_support::test_connect_options(&url))
        .await
        .unwrap();
    let before = migrator_before(FIX_VERIFICATION_MIGRATION);
    crate::test_support::run_migrations_without_lock_timeout(&pool, &before).await;
    let workspace = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member_id, role) VALUES ($1, 'priya', 'operator')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let document = stored_document(&pool, &workspace, "fix-document", "priya").await;
    let task: i64 = sqlx::query_scalar(
        "INSERT INTO remediation_tasks
             (workspace_id, source_kind, source_id, owner_member_id, opened_by, assigned_by,
              severity, default_due_on, due_on, fix_document_id, fix_document_version,
              verified_by, verified_at)
         VALUES ($1, 'external_finding', 'finding-1', 'priya', 'priya', 'priya', 'high',
                 '2030-01-02', '2030-01-02', $2, 1, 'priya', '2026-12-01T10:00:00Z')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(document)
    .fetch_one(&pool)
    .await
    .unwrap();

    crate::test_support::run_migrations_without_lock_timeout(
        &pool,
        &open_compliance_migrations::MIGRATOR,
    )
    .await;
    // The task reads back through the API as closed by its evidence.
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let (status, read) = call(
        &app,
        Method::GET,
        &format!("/api/remediations/{task}"),
        &priya,
        None,
    )
    .await;
    let (fixed_by, fixed_at, verified_at): (Option<String>, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT fixed_by, fixed_at::text, verified_at::text FROM remediation_tasks
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&workspace)
        .bind(task)
        .fetch_one(&pool)
        .await
        .unwrap();
    drop(app);
    drop(pool);
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
    // The member who recorded it then also closed it, at the same moment, and it stays closed.
    assert_eq!(fixed_by.as_deref(), Some("priya"));
    assert!(verified_at.is_some());
    assert_eq!(fixed_at, verified_at);
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(
        (
            &read["status"],
            &read["closedBy"],
            &read["fixedBy"]["id"],
            &read["verifiedBy"]["id"],
            &read["selfVerified"],
        ),
        (
            &json!("verified"),
            &json!("evidence"),
            &json!("priya"),
            &json!("priya"),
            &json!(true),
        ),
        "{read}"
    );
}

fn evidence_request_body(workspace: &str, actor: &str, request: &str, assignee: &str) -> Value {
    json!({
        "workspaceId": workspace,
        "memberId": actor,
        "requestId": request,
        "expectedRevision": 1,
        "assigneeMemberId": assignee,
        "prompt": "Provide the quarterly access review export.",
        "dueOn": "2030-01-02"
    })
}

fn evidence_submission_body(workspace: &str, actor: &str, request: &str, title: &str) -> Value {
    json!({
        "workspaceId": workspace,
        "memberId": actor,
        "requestId": request,
        "submission": {
            "kind": "record",
            "title": title,
            "documentReference": "access-review-export",
            "documentDigest": format!("sha256:{}", "c".repeat(64)),
            "evidenceOn": "2026-03-10"
        }
    })
}

fn evidence_review_body(
    workspace: &str,
    actor: &str,
    request: &str,
    attempt: i64,
    review: Value,
) -> Value {
    json!({
        "workspaceId": workspace,
        "memberId": actor,
        "requestId": request,
        "attempt": attempt,
        "review": review
    })
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_control_owner_requests_and_reviews_evidence_only_for_controls_they_own() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let manager = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let omar = sign_in_as(
        &pool,
        &app,
        &workspace,
        "omar",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let lena = sign_in_as(
        &pool,
        &app,
        &workspace,
        "lena",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let cara = sign_in_as(
        &pool,
        &app,
        &workspace,
        "cara",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let ada = sign_in_as(
        &pool,
        &app,
        &workspace,
        "ada",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let jonas = sign_in_as(&pool, &app, &workspace, "jonas", Role::Participant, &[]).await;
    let foreign_manager =
        sign_in_as(&pool, &app, &foreign_workspace, "noor", Role::Operator, &[]).await;
    let foreign_owner = sign_in_as(
        &pool,
        &app,
        &foreign_workspace,
        "sam",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;

    let own = control(&app, &workspace, ("priya", &manager), "omar").await;
    let other = control(&app, &workspace, ("priya", &manager), "lena").await;
    let foreign_control =
        control(&app, &foreign_workspace, ("noor", &foreign_manager), "sam").await;

    // A control owner requests evidence on a control they own (and exact replay answers 200).
    let own_requests = format!("/api/controls/{own}/evidence-requests");
    let ask_jonas = evidence_request_body(&workspace, "omar", "ask-jonas", "jonas");
    let (status, created) = call(
        &app,
        Method::POST,
        &own_requests,
        &omar,
        Some(ask_jonas.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["request"]["requestedByMemberId"], "omar");
    assert_eq!(created["request"]["assigneeMemberId"], "jonas");
    let own_req = created["request"]["id"].as_str().unwrap().to_owned();
    let (status, replayed) = call(&app, Method::POST, &own_requests, &omar, Some(ask_jonas)).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["request"]["id"], own_req);

    // Requesting evidence on another member's control is refused with 403 before probing assignees.
    let other_requests = format!("/api/controls/{other}/evidence-requests");
    for assignee in ["jonas", "nobody"] {
        assert_eq!(
            call(
                &app,
                Method::POST,
                &other_requests,
                &omar,
                Some(evidence_request_body(
                    &workspace,
                    "omar",
                    &format!("other-{assignee}"),
                    assignee
                )),
            )
            .await,
            wrong_role(),
            "assignee={assignee}"
        );
    }
    for (actor, cookie) in [("ada", &ada), ("cara", &cara)] {
        assert_eq!(
            call(
                &app,
                Method::POST,
                &own_requests,
                cookie,
                Some(evidence_request_body(&workspace, actor, "denied", "jonas")),
            )
            .await,
            wrong_role(),
            "actor={actor}"
        );
    }

    // Another workspace's control answers 404 byte-identically to a missing control.
    let foreign_create = send(
        &app,
        Method::POST,
        &format!("/api/controls/{foreign_control}/evidence-requests"),
        &omar,
        Some(evidence_request_body(
            &workspace,
            "omar",
            "foreign-create",
            "jonas",
        )),
    )
    .await;
    let missing_create = send(
        &app,
        Method::POST,
        "/api/controls/999999999/evidence-requests",
        &omar,
        Some(evidence_request_body(
            &workspace,
            "omar",
            "missing-create",
            "jonas",
        )),
    )
    .await;
    assert_eq!(
        foreign_create,
        (StatusCode::NOT_FOUND, br#"{"error":"not_found"}"#.to_vec())
    );
    assert_eq!(foreign_create, missing_create);

    // Reassigning a request stays program management, even on a control the member owns.
    assert_eq!(
        call(
            &app,
            Method::POST,
            &format!("{own_requests}/{own_req}/reassign"),
            &omar,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "omar",
                "requestId": "reassign-own",
                "assigneeMemberId": "cara",
                "reason": "Moving request."
            })),
        )
        .await,
        wrong_role()
    );

    // The assignee submits; the control owner returns it, then accepts the resubmission.
    let own_submit = format!("{own_requests}/{own_req}/submit");
    let own_review = format!("{own_requests}/{own_req}/review");
    let (status, first_sub) = call(
        &app,
        Method::POST,
        &own_submit,
        &jonas,
        Some(evidence_submission_body(
            &workspace,
            "jonas",
            "sub-1",
            "Draft access review",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first_sub}");
    let (status, returned) = call(
        &app,
        Method::POST,
        &own_review,
        &omar,
        Some(evidence_review_body(
            &workspace,
            "omar",
            "rev-return",
            1,
            json!({"kind": "returned", "reason": "Add the admin group."}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{returned}");
    assert_eq!(returned["request"]["status"], "returned");
    assert_eq!(returned["request"]["review"]["decision"], "returned");
    assert_eq!(returned["request"]["review"]["reviewedByMemberId"], "omar");
    assert_eq!(returned["request"]["review"]["independent"], true);

    let (status, second_sub) = call(
        &app,
        Method::POST,
        &own_submit,
        &jonas,
        Some(evidence_submission_body(
            &workspace,
            "jonas",
            "sub-2",
            "Complete access review",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second_sub}");
    let (status, accepted) = call(
        &app,
        Method::POST,
        &own_review,
        &omar,
        Some(evidence_review_body(
            &workspace,
            "omar",
            "rev-accept",
            2,
            json!({"kind": "accepted", "reason": "Complete and signed."}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{accepted}");
    assert_eq!(accepted["request"]["review"]["decision"], "accepted");
    assert!(accepted["request"]["review"]["manualEvidenceId"].is_string());
    assert_eq!(accepted["request"]["review"]["independent"], true);

    // Accept-with-follow-up and reject also work on the control owner's own control.
    let (status, second_req) = call(
        &app,
        Method::POST,
        &own_requests,
        &omar,
        Some(evidence_request_body(
            &workspace, "omar", "ask-cara", "cara",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second_req}");
    let second_req_id = second_req["request"]["id"].as_str().unwrap().to_owned();
    let (status, cara_sub) = call(
        &app,
        Method::POST,
        &format!("{own_requests}/{second_req_id}/submit"),
        &cara,
        Some(evidence_submission_body(
            &workspace,
            "cara",
            "cara-sub",
            "Initial log",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{cara_sub}");
    let (status, followed) = call(
        &app,
        Method::POST,
        &format!("{own_requests}/{second_req_id}/review"),
        &omar,
        Some(evidence_review_body(
            &workspace,
            "omar",
            "rev-followup",
            1,
            json!({
                "kind": "follow_up_requested",
                "reason": "Accepted; provide staging next.",
                "followUp": {
                    "assigneeMemberId": "cara",
                    "prompt": "Provide staging access log.",
                    "dueOn": "2030-02-02"
                }
            }),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{followed}");
    let follow_up_id = followed["request"]["review"]["followUpRequestId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, fu_sub) = call(
        &app,
        Method::POST,
        &format!("{own_requests}/{follow_up_id}/submit"),
        &cara,
        Some(evidence_submission_body(
            &workspace,
            "cara",
            "fu-sub",
            "Wrong export",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{fu_sub}");
    let (status, rejected) = call(
        &app,
        Method::POST,
        &format!("{own_requests}/{follow_up_id}/review"),
        &omar,
        Some(evidence_review_body(
            &workspace,
            "omar",
            "rev-reject",
            1,
            json!({"kind": "rejected", "reason": "Wrong environment."}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rejected}");
    assert_eq!(rejected["request"]["review"]["decision"], "rejected");
    assert!(rejected["request"]["review"]["manualEvidenceId"].is_null());

    // Reviewing a submission on another member's control is refused with 403 before reading requests.
    let (status, lena_req) = call(
        &app,
        Method::POST,
        &other_requests,
        &lena,
        Some(evidence_request_body(
            &workspace, "lena", "lena-ask", "jonas",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{lena_req}");
    let other_req_id = lena_req["request"]["id"].as_str().unwrap().to_owned();
    let (status, jonas_other_sub) = call(
        &app,
        Method::POST,
        &format!("{other_requests}/{other_req_id}/submit"),
        &jonas,
        Some(evidence_submission_body(
            &workspace,
            "jonas",
            "other-sub",
            "Other control review",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{jonas_other_sub}");
    for target in [other_req_id.as_str(), "999999999"] {
        assert_eq!(
            call(
                &app,
                Method::POST,
                &format!("{other_requests}/{target}/review"),
                &omar,
                Some(evidence_review_body(
                    &workspace,
                    "omar",
                    &format!("other-rev-{target}"),
                    1,
                    json!({"kind": "accepted", "reason": "Should be refused."}),
                )),
            )
            .await,
            wrong_role(),
            "target={target}"
        );
    }
    // Workspace-wide contribution (compliance manager) still reviews any control's submission.
    let (status, mgr_reviewed) = call(
        &app,
        Method::POST,
        &format!("{other_requests}/{other_req_id}/review"),
        &manager,
        Some(evidence_review_body(
            &workspace,
            "priya",
            "mgr-accept",
            1,
            json!({"kind": "accepted", "reason": "Reviewed by compliance manager."}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mgr_reviewed}");

    // Cross-workspace review calls answer 404 byte-identically to missing records.
    let (status, f_req) = call(
        &app,
        Method::POST,
        &format!("/api/controls/{foreign_control}/evidence-requests"),
        &foreign_owner,
        Some(evidence_request_body(
            &foreign_workspace,
            "sam",
            "f-ask",
            "noor",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{f_req}");
    let foreign_req_id = f_req["request"]["id"].as_str().unwrap().to_owned();
    let review_payload = |nonce: &str| {
        Some(evidence_review_body(
            &workspace,
            "omar",
            nonce,
            1,
            json!({"kind": "accepted", "reason": "Cross-workspace probe."}),
        ))
    };
    let foreign_ctrl_rev = send(
        &app,
        Method::POST,
        &format!("/api/controls/{foreign_control}/evidence-requests/{foreign_req_id}/review"),
        &omar,
        review_payload("f-ctrl-rev"),
    )
    .await;
    let missing_ctrl_rev = send(
        &app,
        Method::POST,
        "/api/controls/999999999/evidence-requests/999999999/review",
        &omar,
        review_payload("m-ctrl-rev"),
    )
    .await;
    assert_eq!(
        foreign_ctrl_rev,
        (StatusCode::NOT_FOUND, br#"{"error":"not_found"}"#.to_vec())
    );
    assert_eq!(foreign_ctrl_rev, missing_ctrl_rev);

    let foreign_req_on_own = send(
        &app,
        Method::POST,
        &format!("{own_requests}/{foreign_req_id}/review"),
        &omar,
        review_payload("f-req-rev"),
    )
    .await;
    let missing_req_on_own = send(
        &app,
        Method::POST,
        &format!("{own_requests}/999999999/review"),
        &omar,
        review_payload("m-req-rev"),
    )
    .await;
    assert_eq!(foreign_req_on_own, missing_ctrl_rev);
    assert_eq!(foreign_req_on_own, missing_req_on_own);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_owner_review_independence_tracks_workspace_reviewers_and_the_controls_owner() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let omar = sign_in_as(
        &pool,
        &app,
        &workspace,
        "omar",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let c_omar = control(&app, &workspace, ("priya", &priya), "omar").await;
    let c_priya = control(&app, &workspace, ("priya", &priya), "priya").await;
    let not_independent = (
        StatusCode::FORBIDDEN,
        json!({"error": "evidence_review_not_independent"}),
    );

    // 1. Control owner cannot self-review when a compliance manager can review it.
    let omar_reqs = format!("/api/controls/{c_omar}/evidence-requests");
    let (status, ask_omar) = call(
        &app,
        Method::POST,
        &omar_reqs,
        &omar,
        Some(evidence_request_body(
            &workspace,
            "omar",
            "self-omar",
            "omar",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ask_omar}");
    let r_omar = ask_omar["request"]["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("{omar_reqs}/{r_omar}/submit"),
        &omar,
        Some(evidence_submission_body(
            &workspace,
            "omar",
            "omar-sub",
            "Self evidence",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        call(
            &app,
            Method::POST,
            &format!("{omar_reqs}/{r_omar}/review"),
            &omar,
            Some(evidence_review_body(
                &workspace,
                "omar",
                "omar-self-rev",
                1,
                json!({"kind": "accepted", "reason": "Self review."}),
            )),
        )
        .await,
        not_independent
    );
    let (status, priya_reviewed) = call(
        &app,
        Method::POST,
        &format!("{omar_reqs}/{r_omar}/review"),
        &priya,
        Some(evidence_review_body(
            &workspace,
            "priya",
            "priya-rev-omar",
            1,
            json!({"kind": "accepted", "reason": "Independent review."}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{priya_reviewed}");
    assert_eq!(priya_reviewed["request"]["review"]["independent"], true);

    // 2. A lone compliance manager cannot self-review on a control owned by an active control owner.
    let (status, ask_priya_on_omar) = call(
        &app,
        Method::POST,
        &omar_reqs,
        &priya,
        Some(evidence_request_body(
            &workspace,
            "priya",
            "priya-on-omar",
            "priya",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ask_priya_on_omar}");
    let r_priya_on_omar = ask_priya_on_omar["request"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("{omar_reqs}/{r_priya_on_omar}/submit"),
        &priya,
        Some(evidence_submission_body(
            &workspace,
            "priya",
            "priya-sub-omar",
            "Manager evidence",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        call(
            &app,
            Method::POST,
            &format!("{omar_reqs}/{r_priya_on_omar}/review"),
            &priya,
            Some(evidence_review_body(
                &workspace,
                "priya",
                "priya-self-on-omar",
                1,
                json!({"kind": "accepted", "reason": "Self review."}),
            )),
        )
        .await,
        not_independent
    );
    let (status, omar_reviewed) = call(
        &app,
        Method::POST,
        &format!("{omar_reqs}/{r_priya_on_omar}/review"),
        &omar,
        Some(evidence_review_body(
            &workspace,
            "omar",
            "omar-rev-priya",
            1,
            json!({"kind": "accepted", "reason": "Reviewed by control owner."}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{omar_reviewed}");
    assert_eq!(omar_reviewed["request"]["review"]["independent"], true);

    // 3. The same lone compliance manager CAN self-review on their own control: omar does not own it.
    let priya_reqs = format!("/api/controls/{c_priya}/evidence-requests");
    let (status, ask_priya_own) = call(
        &app,
        Method::POST,
        &priya_reqs,
        &priya,
        Some(evidence_request_body(
            &workspace,
            "priya",
            "priya-own",
            "priya",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ask_priya_own}");
    let r_priya_own = ask_priya_own["request"]["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("{priya_reqs}/{r_priya_own}/submit"),
        &priya,
        Some(evidence_submission_body(
            &workspace,
            "priya",
            "priya-own-sub",
            "Manager own evidence",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, priya_self) = call(
        &app,
        Method::POST,
        &format!("{priya_reqs}/{r_priya_own}/review"),
        &priya,
        Some(evidence_review_body(
            &workspace,
            "priya",
            "priya-own-rev",
            1,
            json!({"kind": "accepted", "reason": "No other reviewer for this control."}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{priya_self}");
    assert_eq!(priya_self["request"]["review"]["independent"], false);

    // 4. A control owner with no workspace-wide reviewer can self-review their own control
    //    (with independent = false), even beside another control owner, contributor, and admin.
    let solo_ws = access::random_token().unwrap();
    let setup = sign_in_as(&pool, &app, &solo_ws, "setup", Role::Operator, &[]).await;
    let solo_omar = sign_in_as(
        &pool,
        &app,
        &solo_ws,
        "omar",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    sign_in_as(
        &pool,
        &app,
        &solo_ws,
        "lena",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    sign_in_as(
        &pool,
        &app,
        &solo_ws,
        "cara",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let solo_control = control(&app, &solo_ws, ("setup", &setup), "omar").await;
    change_presets(&pool, &solo_ws, "setup", &[Preset::Administrator]).await;
    let solo_reqs = format!("/api/controls/{solo_control}/evidence-requests");
    let (status, solo_ask) = call(
        &app,
        Method::POST,
        &solo_reqs,
        &solo_omar,
        Some(evidence_request_body(&solo_ws, "omar", "solo-ask", "omar")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{solo_ask}");
    let solo_req_id = solo_ask["request"]["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        Method::POST,
        &format!("{solo_reqs}/{solo_req_id}/submit"),
        &solo_omar,
        Some(evidence_submission_body(
            &solo_ws,
            "omar",
            "solo-sub",
            "Solo evidence",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, solo_rev) = call(
        &app,
        Method::POST,
        &format!("{solo_reqs}/{solo_req_id}/review"),
        &solo_omar,
        Some(evidence_review_body(
            &solo_ws,
            "omar",
            "solo-rev",
            1,
            json!({"kind": "accepted", "reason": "Sole reviewer for this control."}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{solo_rev}");
    assert_eq!(solo_rev["request"]["review"]["independent"], false);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_approver_reaches_and_approves_queue_items_and_vendors_without_editing() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let manager = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let foreign_manager =
        sign_in_as(&pool, &app, &foreign_workspace, "noor", Role::Operator, &[]).await;

    // An administrator creates an approval-only member with the Approver preset, who signs in
    // and receives only approval:workspace.
    let (status, added) = call(
        &app,
        Method::POST,
        "/api/members",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "add-approver-alex",
            "newMemberId": "alex",
            "displayName": "Alex Approver",
            "contactEmail": null,
            "role": "operator",
            "presets": ["approver"],
            "oidcSubject": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    assert_eq!(added["member"]["presets"], json!(["approver"]));
    let access_code = added["accessCode"]["code"].as_str().unwrap();
    let sign_in_response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": access_code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sign_in_response.status(), StatusCode::NO_CONTENT);
    let alex = sign_in_response
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let (status, session) = call(&app, Method::GET, "/api/session", &alex, None).await;
    assert_eq!(status, StatusCode::OK, "{session}");
    assert_eq!(session["presets"], json!(["approver"]));
    assert_eq!(
        session["capabilities"],
        json!([{"capability": "approval", "reach": "workspace"}])
    );

    let today_utc: chrono::NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let future_date = today_utc
        .checked_add_days(chrono::Days::new(30))
        .unwrap()
        .to_string();
    let future_ts = (chrono::Utc::now() + chrono::Duration::days(30)).to_rfc3339();

    // Helper to seed an eligible failed check in a workspace.
    let seed_failed_check = |ws: &str, check_id: &str| {
        let pool = pool.clone();
        let ws = ws.to_owned();
        let check_id = check_id.to_owned();
        async move {
            sqlx::query(
                "INSERT INTO checks
                     (workspace_id, id, title, description, repository, checked_at, status, rule)
                 VALUES ($1, $2, 'Main branch protection',
                         'Main takes changes only through a reviewed pull request.',
                         'northwind/payments', '2026-12-01T09:00:00Z', 'failed',
                         'github.branch_protection@1')",
            )
            .bind(&ws)
            .bind(&check_id)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO observations
                     (workspace_id, id, check_id, label, detail, recorded_at, source)
                 VALUES ($1, $2, $3, 'Branch rule', 'Main accepts direct pushes.',
                         '2026-12-01T08:59:00Z', 'GitHub')",
            )
            .bind(&ws)
            .bind(format!("{check_id}-obs"))
            .bind(&check_id)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO connector_check_records
                     (workspace_id, check_id, provider, rule_id, rule_version, target_id,
                      target_name, coverage, coverage_reasons, record)
                 VALUES ($1, $2, 'github', 'branch-protection', '1', $2, 'northwind/payments',
                         'complete', '{}', '{}'::jsonb)",
            )
            .bind(&ws)
            .bind(&check_id)
            .execute(&pool)
            .await
            .unwrap();
        }
    };

    // 1. Policy submitted for approval (and a foreign-workspace policy for byte-identical 404).
    let (status, created_policy) = call(
        &app,
        Method::POST,
        "/api/program/policies",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "pol-329",
            "title": "Access control policy",
            "content": "Review privileged access every quarter."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_policy}");
    let policy_id = created_policy["revision"]["policyId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, submitted) = call(
        &app,
        Method::POST,
        &format!("/api/program/policies/{policy_id}/revisions/1/submit"),
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "pol-329-submit"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");

    let (status, foreign_policy_res) = call(
        &app,
        Method::POST,
        "/api/program/policies",
        &foreign_manager,
        Some(json!({
            "workspaceId": foreign_workspace,
            "memberId": "noor",
            "requestId": "foreign-pol-329",
            "title": "Foreign policy",
            "content": "Foreign content."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_policy_res}");
    let foreign_policy_id = foreign_policy_res["revision"]["policyId"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Proposed vendor with an examined review document (and a foreign-workspace vendor).
    let (status, created_vendor) = call(
        &app,
        Method::POST,
        "/api/vendors",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "vendor-329",
            "name": "Northwind Payments",
            "service": "Hosted card processing",
            "ownerMemberId": "priya",
            "dataShared": "none",
            "processingRole": "none",
            "country": "Ireland"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_vendor}");
    let vendor_id = created_vendor["vendor"]["id"].as_str().unwrap().to_owned();
    let report_doc_id = stored_document(&pool, &workspace, "vendor-report-329", "priya").await;
    sqlx::query(
        "INSERT INTO vendor_reviews
             (workspace_id, vendor_id, vendor_revision, reviewed_on, reviewer_member_id,
              report_document_id, report_version, decision, decision_notes)
         VALUES ($1, $2, 1, $3, 'priya', $4, 1, 'continue', 'SOC 2 report examined.')",
    )
    .bind(&workspace)
    .bind(vendor_id.parse::<i64>().unwrap())
    .bind(today_utc)
    .bind(report_doc_id)
    .execute(&pool)
    .await
    .unwrap();

    let (status, foreign_vendor_res) = call(
        &app,
        Method::POST,
        "/api/vendors",
        &foreign_manager,
        Some(json!({
            "workspaceId": foreign_workspace,
            "memberId": "noor",
            "requestId": "foreign-vendor-329",
            "name": "Foreign Cloud",
            "service": "Foreign hosting",
            "ownerMemberId": "noor",
            "dataShared": "none",
            "processingRole": "none",
            "country": "Ireland"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_vendor_res}");
    let foreign_vendor_id = foreign_vendor_res["vendor"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. Check exception proposal (plus an unrelated check in the same workspace and a foreign check).
    let exc_check = "approver-exc-check";
    let unrelated_check = "approver-unrelated-check";
    let foreign_check = "approver-foreign-check";
    seed_failed_check(&workspace, exc_check).await;
    seed_failed_check(&workspace, unrelated_check).await;
    seed_failed_check(&foreign_workspace, foreign_check).await;
    let (status, check_review) = call(
        &app,
        Method::GET,
        &format!("/api/checks/{exc_check}/review"),
        &manager,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{check_review}");
    let check_digest = check_review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, proposed_exc) = call(
        &app,
        Method::POST,
        &format!("/api/checks/{exc_check}/exceptions"),
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "exc-329",
            "evidenceRevisionDigest": check_digest,
            "ownerMemberId": "priya",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Legacy release branch retiring next sprint.",
            "expiresAt": future_ts,
            "compensatingControl": null,
            "riskId": null,
            "renewsExceptionId": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed_exc}");
    let exception_id = proposed_exc["exception"]["id"].as_str().unwrap().to_owned();

    // 4. Risk acceptance proposal (plus an unrelated risk in the same workspace and a foreign risk).
    let (status, accepted_risk_res) = call(
        &app,
        Method::POST,
        "/api/program/risks",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "risk-acc-329",
            "title": "Legacy TLS on internal collector",
            "riskStatement": "Collector speaks TLS 1.2 on private VPC.",
            "ownerMemberId": "priya",
            "likelihood": "low",
            "impact": "medium",
            "treatment": {
                "strategy": "accept",
                "rationale": "Isolated on private network until Q3 upgrade."
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{accepted_risk_res}");
    let accepted_risk_id = accepted_risk_res["risk"]["id"].as_str().unwrap().to_owned();
    let (status, proposed_acc) = call(
        &app,
        Method::POST,
        &format!("/api/program/risks/{accepted_risk_id}/acceptances"),
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "risk-acc-prop-329",
            "expectedRevision": 1,
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Bounded blast radius inside private VPC.",
            "reviewOn": future_date
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed_acc}");
    let acceptance_id = proposed_acc["risk"]["acceptance"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, unrelated_risk_res) = call(
        &app,
        Method::POST,
        "/api/program/risks",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "risk-unrel-329",
            "title": "Unrelated mitigated risk",
            "riskStatement": "Mitigated elsewhere.",
            "ownerMemberId": "priya",
            "likelihood": "low",
            "impact": "low",
            "treatment": {
                "strategy": "mitigate",
                "rationale": "Mitigated by controls."
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unrelated_risk_res}");
    let unrelated_risk_id = unrelated_risk_res["risk"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, foreign_risk_res) = call(
        &app,
        Method::POST,
        "/api/program/risks",
        &foreign_manager,
        Some(json!({
            "workspaceId": foreign_workspace,
            "memberId": "noor",
            "requestId": "foreign-risk-329",
            "title": "Foreign risk",
            "riskStatement": "Foreign workspace.",
            "ownerMemberId": "noor",
            "likelihood": "low",
            "impact": "low",
            "treatment": {
                "strategy": "accept",
                "rationale": "Foreign."
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_risk_res}");
    let foreign_risk_id = foreign_risk_res["risk"]["id"].as_str().unwrap().to_owned();

    // My work shows all three approval queue items to Alex and asks for nothing outside approval
    // (plus owned residual risk acceptance, follow-ups and treatment actions).
    let (status, queue) = call(&app, Method::GET, "/api/my-work", &alex, None).await;
    assert_eq!(status, StatusCode::OK, "{queue}");
    assert_eq!(
        queue["asked"],
        json!([
            "exception_decision",
            "policy_acknowledgement",
            "policy_approval",
            "risk_acceptance_decision",
            "risk_owner_acceptance",
            "incident_follow_up",
            "training",
            "mention",
            "access_review",
            "change_approval",
            "vulnerability_decision",
            "risk_treatment_item",
            "policy_publication",
            "document_signature"
        ]),
        "{queue}"
    );
    let waiting: Vec<(&str, &str)> = queue["groups"]["waiting"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| (item["kind"].as_str().unwrap(), item["id"].as_str().unwrap()))
        .collect();
    assert!(
        waiting.contains(&("policy_approval", policy_id.as_str())),
        "{queue}"
    );
    assert!(
        waiting.contains(&("exception_decision", exception_id.as_str())),
        "{queue}"
    );
    assert!(
        waiting.contains(&("risk_acceptance_decision", accepted_risk_id.as_str())),
        "{queue}"
    );

    // Policies: read-only access plus review & publish; editing and management stay 403;
    // foreign-workspace policies return byte-identical 404.
    let (status, policies) = call(&app, Method::GET, "/api/program/policies", &alex, None).await;
    assert_eq!(status, StatusCode::OK, "{policies}");
    let listed_policies: Vec<&str> = policies["policies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|policy| policy["id"].as_str().unwrap())
        .collect();
    assert_eq!(listed_policies, [policy_id.as_str()], "{policies}");
    for path in [
        format!("/api/program/policies/{policy_id}"),
        format!("/api/program/policies/{policy_id}/revisions"),
        format!("/api/program/policies/{policy_id}/controls"),
        format!("/api/program/policies/{policy_id}/timeline"),
        format!("/api/program/policies/{policy_id}/distribution"),
    ] {
        let (status, body) = call(&app, Method::GET, &path, &alex, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }
    let (status, reviewed) = call(
        &app,
        Method::POST,
        &format!("/api/program/policies/{policy_id}/revisions/1/review"),
        &alex,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alex",
            "requestId": "alex-pol-review",
            "decision": "approved",
            "reason": "Independent approval recorded."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    let (status, published) = call(
        &app,
        Method::POST,
        &format!("/api/program/policies/{policy_id}/revisions/1/publish"),
        &alex,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alex",
            "requestId": "alex-pol-publish"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{published}");
    let (status, issued_round) = call(
        &app,
        Method::POST,
        &format!("/api/program/policies/{policy_id}/distribution/rounds"),
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "pol-329-round",
            "trigger": "initial",
            "memberIds": ["priya"],
            "dueDays": 14
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued_round}");
    let round_id = issued_round["round"]["id"].as_str().unwrap().to_owned();
    let (status, drafted_v2) = call(
        &app,
        Method::POST,
        &format!("/api/program/policies/{policy_id}/revisions"),
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "pol-329-v2",
            "expectedRevision": 1,
            "title": "Access control policy",
            "content": "Review privileged access every month.",
            "changeClass": "minor",
            "changeReason": "Clarify review cadence."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{drafted_v2}");
    for path in [
        format!("/api/program/policies/{policy_id}/revisions/1/acknowledgements"),
        format!("/api/program/policies/{policy_id}/comparison?from=1&to=2"),
        format!("/api/program/policies/{policy_id}/distribution/rounds/{round_id}"),
        format!("/api/program/policies/{policy_id}/revisions/1/roster"),
    ] {
        let (status, body) = call(&app, Method::GET, &path, &alex, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }
    for path in [
        format!("/api/program/policies/{policy_id}/revisions/1/export"),
        format!(
            "/api/program/policies/{policy_id}/distribution/rounds/{round_id}/export?format=csv"
        ),
        format!("/api/program/policies/{policy_id}/revisions/1/roster/export?format=csv"),
    ] {
        let (status, _) = send(&app, Method::GET, &path, &alex, None).await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
    for (method, path) in [
        (Method::POST, "/api/program/policies".to_owned()),
        (
            Method::POST,
            format!("/api/program/policies/{policy_id}/revisions"),
        ),
        (
            Method::POST,
            format!("/api/program/policies/{policy_id}/revisions/1/submit"),
        ),
        (Method::GET, "/api/program/policies/required".to_owned()),
        (Method::GET, "/api/program/policies/templates".to_owned()),
        (
            Method::POST,
            format!("/api/program/policies/{policy_id}/controls"),
        ),
        (
            Method::PUT,
            format!("/api/program/policies/{policy_id}/distribution/settings"),
        ),
    ] {
        let body = (method != Method::GET).then(|| json!({}));
        assert_eq!(
            call(&app, method.clone(), &path, &alex, body).await,
            wrong_role(),
            "{method} {path}"
        );
    }
    for suffix in [
        String::new(),
        "/revisions".to_owned(),
        "/revisions/1/acknowledgements".to_owned(),
        "/comparison?from=1&to=2".to_owned(),
        "/revisions/1/export".to_owned(),
        "/controls".to_owned(),
        "/distribution".to_owned(),
        format!("/distribution/rounds/{round_id}"),
        format!("/distribution/rounds/{round_id}/export?format=csv"),
        "/timeline".to_owned(),
        "/revisions/1/roster".to_owned(),
        "/revisions/1/roster/export?format=csv".to_owned(),
    ] {
        assert_byte_identical_404(
            &app,
            &alex,
            &format!("/api/program/policies/{foreign_policy_id}{suffix}"),
            &format!("/api/program/policies/999999999{suffix}"),
        )
        .await;
    }

    // Vendors: read-only access (including examined review documents) plus approval; editing and
    // management stay 403; foreign-workspace vendors return byte-identical 404.
    let (status, vendor_list) = call(&app, Method::GET, "/api/vendors", &alex, None).await;
    assert_eq!(status, StatusCode::OK, "{vendor_list}");
    let listed_vendors: Vec<&str> = vendor_list["vendors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|vendor| vendor["id"].as_str().unwrap())
        .collect();
    assert_eq!(listed_vendors, [vendor_id.as_str()], "{vendor_list}");
    let (status, vendor_detail) = call(
        &app,
        Method::GET,
        &format!("/api/vendors/{vendor_id}"),
        &alex,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vendor_detail}");
    assert_eq!(
        vendor_detail["reviews"][0]["report"]["documentId"],
        report_doc_id.to_string(),
        "{vendor_detail}"
    );
    assert_eq!(vendor_detail["reviews"][0]["documentsNotShared"], 0);
    let (status, vendor_revs) = call(
        &app,
        Method::GET,
        &format!("/api/vendors/{vendor_id}/revisions"),
        &alex,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vendor_revs}");
    let (status, approved_vendor) = call(
        &app,
        Method::POST,
        &format!("/api/vendors/{vendor_id}/approval"),
        &alex,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alex",
            "requestId": "alex-vendor-approve",
            "expectedRevision": 1,
            "approvedOn": today_utc.to_string(),
            "conditions": "Annual SOC 2 review required."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{approved_vendor}");
    assert_eq!(approved_vendor["vendor"]["status"], "approved");
    assert_eq!(approved_vendor["vendor"]["approvedBy"]["id"], "alex");
    for (method, path) in [
        (Method::POST, "/api/vendors".to_owned()),
        (Method::POST, format!("/api/vendors/{vendor_id}/revisions")),
        (Method::POST, format!("/api/vendors/{vendor_id}/tier")),
        (Method::POST, format!("/api/vendors/{vendor_id}/use")),
        (Method::POST, format!("/api/vendors/{vendor_id}/reviews")),
        (
            Method::POST,
            format!("/api/vendors/{vendor_id}/offboarding"),
        ),
        (Method::POST, format!("/api/vendors/{vendor_id}/owner")),
        (Method::POST, format!("/api/vendors/{vendor_id}/reopen")),
        (Method::GET, "/api/vendors/catalog".to_owned()),
        (
            Method::GET,
            format!("/api/vendors/{vendor_id}/review-questions"),
        ),
    ] {
        let body = (method != Method::GET).then(|| json!({}));
        assert_eq!(
            call(&app, method.clone(), &path, &alex, body).await,
            wrong_role(),
            "{method} {path}"
        );
    }
    for suffix in ["", "/revisions"] {
        assert_byte_identical_404(
            &app,
            &alex,
            &format!("/api/vendors/{foreign_vendor_id}{suffix}"),
            &format!("/api/vendors/999999999{suffix}"),
        )
        .await;
    }

    // SOC 2 documents: Alex approves management's text without editing it, never while the draft
    // still marks something as missing, and an approved revision stays as it was approved.
    let mut soc2_documents = Vec::new();
    for (ws, member, cookie) in [
        (&workspace, "priya", &manager),
        (&foreign_workspace, "noor", &foreign_manager),
    ] {
        let (status, created) = call(
            &app,
            Method::POST,
            "/api/soc2-documents",
            cookie,
            Some(json!({
                "workspaceId": ws, "memberId": member, "requestId": "soc2-create",
                "kind": "management_assertion", "reportType": "type1",
                "details": {
                    "companyName": "Northwind", "asOf": "2026-10-01",
                    "signatoryName": "Priya Shah", "signatoryTitle": "Chief executive"
                }
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        soc2_documents.push(created["document"].clone());
    }
    let soc2_path = format!(
        "/api/soc2-documents/{}",
        soc2_documents[0]["id"].as_str().unwrap()
    );
    let approval_path = format!("{soc2_path}/approval");
    let approval = |member: &str, revision: i32| {
        Some(json!({
            "workspaceId": workspace, "memberId": member, "expectedRevision": revision
        }))
    };
    let (status, refused) = call(
        &app,
        Method::POST,
        &approval_path,
        &alex,
        approval("alex", 1),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["error"], "soc2_document_incomplete");
    let revision = |request: &str, expected: i32, text: &str| {
        let sections: Vec<Value> = soc2_documents[0]["sections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|section| json!({"key": section["key"], "body": text}))
            .collect();
        Some(json!({
            "workspaceId": workspace, "memberId": "priya", "requestId": request,
            "expectedRevision": expected, "title": "Management assertion",
            "details": soc2_documents[0]["details"], "sections": sections
        }))
    };
    for (method, path) in [
        (Method::POST, "/api/soc2-documents".to_owned()),
        (Method::PUT, soc2_path.clone()),
        (Method::POST, format!("{soc2_path}/signed-copies")),
    ] {
        assert_eq!(
            call(&app, method.clone(), &path, &alex, Some(json!({}))).await,
            wrong_role(),
            "{method} {path}"
        );
    }
    let (status, revised) = call(
        &app,
        Method::PUT,
        &soc2_path,
        &manager,
        revision("soc2-fill", 1, "Written by management."),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revised}");
    let (status, own) = call(
        &app,
        Method::POST,
        &approval_path,
        &manager,
        approval("priya", 2),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{own}");
    assert_eq!(own["error"], "independent_approver_required");
    let (status, approved) = call(
        &app,
        Method::POST,
        &approval_path,
        &alex,
        approval("alex", 2),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["document"]["approval"]["approvedBy"]["id"], "alex");
    let (status, edited) = call(
        &app,
        Method::PUT,
        &soc2_path,
        &manager,
        revision("soc2-edit", 2, "Changed after the approval."),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert_eq!(edited["document"]["state"], "draft");
    let (status, kept) = call(
        &app,
        Method::GET,
        &format!("{soc2_path}?revision=2"),
        &alex,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{kept}");
    assert_eq!(kept["document"]["state"], "approved");
    assert_eq!(
        kept["document"]["sections"][0]["body"],
        "Written by management."
    );
    assert_byte_identical_404(
        &app,
        &alex,
        &format!(
            "/api/soc2-documents/{}",
            soc2_documents[1]["id"].as_str().unwrap()
        ),
        "/api/soc2-documents/999999999",
    )
    .await;
    // Priya wrote this draft, so Omar's change of its title does not make Priya independent.
    let omar = sign_in_as(&pool, &app, &workspace, "omar", Role::Operator, &[]).await;
    let mut retitled = revision("soc2-title", 3, "Changed after the approval.").unwrap();
    retitled["memberId"] = json!("omar");
    let (status, retitled) = call(&app, Method::PUT, &soc2_path, &omar, Some(retitled)).await;
    assert_eq!(status, StatusCode::OK, "{retitled}");
    let (status, own) = call(
        &app,
        Method::POST,
        &approval_path,
        &manager,
        approval("priya", 4),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{own}");
    assert_eq!(own["error"], "independent_approver_required");
    // Approving it alone does not make Priya independent of the same text later.
    let mut alone = approval("priya", 4).unwrap();
    alone["singleOperator"] = json!(true);
    let (status, alone) = call(&app, Method::POST, &approval_path, &manager, Some(alone)).await;
    assert_eq!(status, StatusCode::OK, "{alone}");
    let mut retitled = revision("soc2-title-2", 4, "Changed after the approval.").unwrap();
    retitled["memberId"] = json!("omar");
    let (status, retitled) = call(&app, Method::PUT, &soc2_path, &omar, Some(retitled)).await;
    assert_eq!(status, StatusCode::OK, "{retitled}");
    let (status, own) = call(
        &app,
        Method::POST,
        &approval_path,
        &manager,
        approval("priya", 5),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{own}");

    // An incident recorded after a bridge letter was written stops its approval. Alex learns that
    // the records changed, never what they say.
    let letter_details = json!({
        "companyName": "Northwind", "auditorFirm": "Larkspur Assurance LLP",
        "periodFrom": "2025-11-01", "periodThrough": "2026-10-31", "reportDate": "2026-11-15",
        "bridgeThrough": "2026-12-01",
        "signatoryName": "Priya Shah", "signatoryTitle": "Chief executive"
    });
    let (status, letter) = call(
        &app,
        Method::POST,
        "/api/soc2-documents",
        &manager,
        Some(json!({
            "workspaceId": workspace, "memberId": "priya", "requestId": "soc2-letter",
            "kind": "bridge_letter", "reportType": "type2", "details": letter_details
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{letter}");
    let letter_path = format!(
        "/api/soc2-documents/{}",
        letter["document"]["id"].as_str().unwrap()
    );
    let sections: Vec<Value> = ["changes", "next_report"]
        .into_iter()
        .map(|key| json!({"key": key, "body": "Written by management."}))
        .collect();
    let (status, filled) = call(
        &app,
        Method::PUT,
        &letter_path,
        &manager,
        Some(json!({
            "workspaceId": workspace, "memberId": "priya", "requestId": "soc2-letter-fill",
            "expectedRevision": 1, "title": "Bridge letter", "details": letter_details,
            "sections": sections
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filled}");
    assert_eq!(filled["document"]["gapCount"], 0, "{filled}");
    let record_incident = |reference: &'static str| {
        sqlx::query(
            "INSERT INTO incidents (workspace_id, reference, kind, title, description, severity,
                 detected_at, reported_at, reporter_member_id, owner_member_id,
                 created_by_member_id, updated_by_member_id, request_id, request_digest)
             VALUES ($1, $2, 'personal_data_breach', 'Mailbox opened', 'Synthetic', 'high',
                 '2026-11-20', '2026-11-20', 'priya', 'priya', 'priya', 'priya', $2,
                 decode(repeat('b', 64), 'hex'))",
        )
        .bind(&workspace)
        .bind(reference)
        .execute(&pool)
    };
    record_incident("INC-SOC2").await.unwrap();
    let (status, refused) = call(
        &app,
        Method::POST,
        &format!("{letter_path}/approval"),
        &alex,
        approval("alex", 2),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "soc2_document_records_changed");
    let mut shown = String::new();
    for (cookie, reads_records) in [(&manager, true), (&alex, false)] {
        let (status, read) = call(&app, Method::GET, &letter_path, cookie, None).await;
        assert_eq!(status, StatusCode::OK, "{read}");
        let changed: Vec<&Value> = read["document"]["sections"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|section| section["recordsChanged"] == true)
            .collect();
        assert_eq!(changed.len(), 1, "{read}");
        assert_eq!(changed[0]["key"], "changes");
        assert_eq!(changed[0]["recorded"].is_string(), reads_records, "{read}");
        if let Some(recorded) = changed[0]["recorded"].as_str() {
            shown = recorded.to_owned();
        }
    }
    // A save settles only the change its writer saw, not an incident recorded in the meantime.
    record_incident("INC-SOC2-2").await.unwrap();
    for (expected, still_changed) in [(2, true), (3, false)] {
        let (status, compared) = call(
            &app,
            Method::PUT,
            &letter_path,
            &manager,
            Some(json!({
                "workspaceId": workspace, "memberId": "priya", "expectedRevision": expected,
                "requestId": format!("soc2-letter-compare-{expected}"), "title": "Bridge letter",
                "details": letter_details,
                "sections": [{"key": "changes", "body": "Written by management.", "compared": shown}]
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{compared}");
        let changes = compared["document"]["sections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|section| section["key"] == "changes")
            .unwrap();
        assert_eq!(changes["recordsChanged"], still_changed, "{compared}");
        if let Some(recorded) = changes["recorded"].as_str() {
            shown = recorded.to_owned();
        }
    }
    // The system description counts incidents: Alex reads it, but not the incident register.
    let (status, description) = call(
        &app,
        Method::POST,
        "/api/soc2-documents",
        &manager,
        Some(json!({
            "workspaceId": workspace, "memberId": "priya", "requestId": "soc2-description",
            "kind": "system_description", "reportType": "type2",
            "details": {"periodFrom": "2025-12-01", "periodThrough": "2026-11-30"}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{description}");
    let path = format!(
        "/api/soc2-documents/{}",
        description["document"]["id"].as_str().unwrap()
    );
    let (status, read) = call(&app, Method::GET, &path, &alex, None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let read = read.to_string();
    assert!(read.contains("2 incidents are recorded"), "{read}");
    assert!(
        !read.contains("Mailbox opened") && !read.contains("INC-SOC2"),
        "{read}"
    );

    // Check exceptions: Alex sees only checks with exception proposals, decides the pending
    // exception, and receives byte-identical 404 on unrelated/foreign/missing checks.
    let (status, summaries) = call(&app, Method::GET, "/api/check-summaries", &alex, None).await;
    assert_eq!(status, StatusCode::OK, "{summaries}");
    let listed_checks: Vec<&str> = summaries["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|check| check["id"].as_str().unwrap())
        .collect();
    assert_eq!(listed_checks, [exc_check], "{summaries}");
    for path in [
        format!("/api/checks/{exc_check}"),
        format!("/api/checks/{exc_check}/review"),
        format!("/api/checks/{exc_check}/review/revisions/{check_digest}"),
        format!("/api/checks/{exc_check}/exceptions?evidenceRevisionDigest={check_digest}"),
        format!("/api/checks/{exc_check}/exceptions/earlier"),
        format!("/api/checks/{exc_check}/exceptions/{exception_id}/covered-runs"),
    ] {
        let (status, body) = call(&app, Method::GET, &path, &alex, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }
    let (status, decided_exc) = call(
        &app,
        Method::POST,
        &format!("/api/checks/{exc_check}/exceptions/{exception_id}/decision"),
        &alex,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alex",
            "requestId": "alex-exc-decide",
            "evidenceRevisionDigest": check_digest,
            "decision": "approved",
            "reason": "Acceptable while branch retires."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decided_exc}");
    assert_eq!(decided_exc["exception"]["state"], "approved");
    let (status, after_decision) = call(
        &app,
        Method::GET,
        &format!("/api/checks/{exc_check}"),
        &alex,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_decision}");

    sqlx::query(
        "UPDATE observations SET detail = 'Main now requires signed commits too.'
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(exc_check)
    .execute(&pool)
    .await
    .unwrap();
    let (status, updated_review) = call(
        &app,
        Method::GET,
        &format!("/api/checks/{exc_check}/review"),
        &manager,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated_review}");
    let linked_only_digest = updated_review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(linked_only_digest, check_digest);

    let (status, unrelated_review) = call(
        &app,
        Method::GET,
        &format!("/api/checks/{unrelated_check}/review"),
        &manager,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{unrelated_review}");
    let unrelated_digest = unrelated_review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, foreign_review) = call(
        &app,
        Method::GET,
        &format!("/api/checks/{foreign_check}/review"),
        &foreign_manager,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{foreign_review}");
    let foreign_digest = foreign_review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    let ctrl_id = control(&app, &workspace, ("priya", &manager), "priya").await;
    for (check_id, digest) in [
        (exc_check, linked_only_digest.as_str()),
        (unrelated_check, unrelated_digest.as_str()),
    ] {
        let (status, linked) = call(
            &app,
            Method::POST,
            &format!("/api/controls/{ctrl_id}/evidence-links"),
            &manager,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "expectedRevision": 1,
                "checkId": check_id,
                "evidenceRevisionDigest": digest
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{linked}");
    }
    let foreign_actor = ("noor", foreign_manager.as_str());
    let foreign_ctrl = control(&app, &foreign_workspace, foreign_actor, "noor").await;
    let (status, foreign_linked) = call(
        &app,
        Method::POST,
        &format!("/api/controls/{foreign_ctrl}/evidence-links"),
        &foreign_manager,
        Some(json!({
            "workspaceId": foreign_workspace,
            "memberId": "noor",
            "expectedRevision": 1,
            "checkId": foreign_check,
            "evidenceRevisionDigest": foreign_digest
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_linked}");

    // Operators read a control_evidence_links-only receipt; Approvers receive byte-identical 404.
    let (status, manager_receipt) = call(
        &app,
        Method::GET,
        &format!("/api/checks/{exc_check}/review/revisions/{linked_only_digest}"),
        &manager,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{manager_receipt}");
    let missing_digest = format!("sha256:{}", "0".repeat(64));
    assert_byte_identical_404(
        &app,
        &alex,
        &format!("/api/checks/{exc_check}/review/revisions/{linked_only_digest}"),
        &format!("/api/checks/{exc_check}/review/revisions/{missing_digest}"),
    )
    .await;

    for (hidden, digest) in [
        (unrelated_check, unrelated_digest.as_str()),
        (foreign_check, foreign_digest.as_str()),
    ] {
        for (hidden_path, missing_path) in [
            (
                format!("/api/checks/{hidden}"),
                "/api/checks/missing-check-329".to_owned(),
            ),
            (
                format!("/api/checks/{hidden}/review"),
                "/api/checks/missing-check-329/review".to_owned(),
            ),
            (
                format!("/api/checks/{hidden}/review/revisions/{digest}"),
                format!("/api/checks/missing-check-329/review/revisions/{check_digest}"),
            ),
            (
                format!("/api/checks/{hidden}/exceptions?evidenceRevisionDigest={digest}"),
                format!(
                    "/api/checks/missing-check-329/exceptions?evidenceRevisionDigest={check_digest}"
                ),
            ),
            (
                format!("/api/checks/{hidden}/exceptions/earlier"),
                "/api/checks/missing-check-329/exceptions/earlier".to_owned(),
            ),
            (
                format!("/api/checks/{hidden}/exceptions/{exception_id}/covered-runs"),
                format!("/api/checks/missing-check-329/exceptions/{exception_id}/covered-runs"),
            ),
        ] {
            assert_byte_identical_404(&app, &alex, &hidden_path, &missing_path).await;
        }
    }
    for (method, path) in [
        (Method::POST, format!("/api/checks/{exc_check}/exceptions")),
        (
            Method::POST,
            format!("/api/checks/{exc_check}/exceptions/{exception_id}/retest"),
        ),
        (Method::POST, format!("/api/checks/{exc_check}/export")),
        (Method::GET, "/api/remediations".to_owned()),
    ] {
        let body = (method != Method::GET).then(|| json!({}));
        assert_eq!(
            call(&app, method.clone(), &path, &alex, body).await,
            wrong_role(),
            "{method} {path}"
        );
    }

    // Risk acceptances: Alex sees only risks with acceptance proposals (or owned by them),
    // decides the pending acceptance, and receives byte-identical 404 on unrelated/foreign risks.
    let (status, risk_list) = call(&app, Method::GET, "/api/program/risks", &alex, None).await;
    assert_eq!(status, StatusCode::OK, "{risk_list}");
    let listed_risks: Vec<&str> = risk_list["risks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|risk| risk["id"].as_str().unwrap())
        .collect();
    assert_eq!(listed_risks, [accepted_risk_id.as_str()], "{risk_list}");
    for path in [
        format!("/api/program/risks/{accepted_risk_id}"),
        format!("/api/program/risks/{accepted_risk_id}/treatment-controls"),
        format!("/api/program/risks/{accepted_risk_id}/treatment-items"),
    ] {
        let (status, body) = call(&app, Method::GET, &path, &alex, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }
    let (status, decided_risk) = call(
        &app,
        Method::POST,
        &format!("/api/program/risks/{accepted_risk_id}/acceptances/{acceptance_id}/decision"),
        &alex,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alex",
            "requestId": "alex-risk-acc-decide",
            "decision": "approved",
            "reason": "Within appetite until Q3 collector upgrade."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decided_risk}");
    assert_eq!(decided_risk["risk"]["acceptance"]["state"], "approved");

    for hidden in [&unrelated_risk_id, &foreign_risk_id] {
        for suffix in ["", "/treatment-controls", "/treatment-items"] {
            assert_byte_identical_404(
                &app,
                &alex,
                &format!("/api/program/risks/{hidden}{suffix}"),
                &format!("/api/program/risks/999999999{suffix}"),
            )
            .await;
        }
    }
    for (method, path) in [
        (Method::POST, "/api/program/risks".to_owned()),
        (
            Method::GET,
            format!("/api/program/risks/{accepted_risk_id}/revisions"),
        ),
        (
            Method::POST,
            format!("/api/program/risks/{accepted_risk_id}/revisions"),
        ),
        (
            Method::POST,
            format!("/api/program/risks/{accepted_risk_id}/acceptances"),
        ),
    ] {
        let body = (method != Method::GET).then(|| json!({}));
        assert_eq!(
            call(&app, method.clone(), &path, &alex, body).await,
            wrong_role(),
            "{method} {path}"
        );
    }

    // With all three approval items decided, Alex's waiting queue is empty.
    let (status, queue_after) = call(&app, Method::GET, "/api/my-work", &alex, None).await;
    assert_eq!(status, StatusCode::OK, "{queue_after}");
    assert_eq!(
        queue_after["groups"]["waiting"]["total"], 0,
        "{queue_after}"
    );

    // ISO 27001: Alex reads the Statement of Applicability and the ISMS registers as a whole,
    // because the approval signs them as a whole, then approves both. Writing them, the readiness
    // page and the exports stay with program management, and a contributor gains nothing.
    let soa_draft = |ws: &str, member: &str| {
        Some(json!({"workspaceId": ws, "memberId": member, "requestId": "approver-soa"}))
    };
    let soa_versions = "/api/iso-27001/soa-versions";
    let (status, soa) = call(
        &app,
        Method::POST,
        soa_versions,
        &manager,
        soa_draft(&workspace, "priya"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{soa}");
    let soa_path = format!("{soa_versions}/{}", soa["version"]["id"].as_str().unwrap());
    let exclusion = |member: &str| {
        Some(json!({
            "workspaceId": workspace, "memberId": member, "expectedRevision": 1,
            "entries": [{"annexACode": "A.7.4", "applicable": false, "justification": "No offices."}]
        }))
    };
    let (status, decided) = call(&app, Method::PUT, &soa_path, &manager, exclusion("priya")).await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    let (status, foreign_soa) = call(
        &app,
        Method::POST,
        soa_versions,
        &foreign_manager,
        soa_draft(&foreign_workspace, "noor"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_soa}");
    let register_record = |ws: &str, member: &str, title: &str| {
        Some(json!({
            "workspaceId": ws, "memberId": member, "requestId": "approver-register",
            "expectedRevision": null, "kind": "context", "title": title, "details": "Impact",
            "response": "Response", "ownerMemberId": member, "reviewOn": future_date,
            "status": "active", "linkedControlIds": [], "reviewNote": null
        }))
    };
    let registers = "/api/iso-27001/registers";
    for (cookie, ws, member, title) in [
        (&manager, &workspace, "priya", "Remote work"),
        (
            &foreign_manager,
            &foreign_workspace,
            "noor",
            "Foreign issue",
        ),
    ] {
        let body = register_record(ws, member, title);
        let (status, created) = call(&app, Method::POST, registers, cookie, body).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
    }

    let register = format!("{registers}?kind=context");
    let register_approval = format!("{registers}/approvals?kind=context");
    let (status, versions) = call(&app, Method::GET, soa_versions, &alex, None).await;
    assert_eq!(status, StatusCode::OK, "{versions}");
    assert_eq!(versions["versions"].as_array().unwrap().len(), 1);
    let (status, read) = call(&app, Method::GET, &soa_path, &alex, None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["entries"], decided["entries"]);
    assert_byte_identical_404(
        &app,
        &alex,
        &format!(
            "{soa_versions}/{}",
            foreign_soa["version"]["id"].as_str().unwrap()
        ),
        &format!("{soa_versions}/999999999"),
    )
    .await;
    let (status, records) = call(&app, Method::GET, &register, &alex, None).await;
    assert_eq!(status, StatusCode::OK, "{records}");
    let records = records["records"].as_array().unwrap();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["title"], "Remote work");
    let (status, state) = call(&app, Method::GET, &register_approval, &alex, None).await;
    assert_eq!(status, StatusCode::OK, "{state}");

    let sam = sign_in_as(
        &pool,
        &app,
        &workspace,
        "sam",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    for path in [soa_versions, &soa_path, &register, &register_approval] {
        let (status, refused) = call(&app, Method::GET, path, &sam, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {refused}");
    }
    for (method, path, body) in [
        (Method::PUT, soa_path.as_str(), exclusion("alex")),
        (Method::POST, soa_versions, soa_draft(&workspace, "alex")),
        (
            Method::POST,
            registers,
            register_record(&workspace, "alex", "Mine"),
        ),
        (Method::GET, "/api/iso-27001/readiness", None),
    ] {
        let (status, refused) = call(&app, method, path, &alex, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {refused}");
        assert_eq!(refused["error"], "role_not_allowed");
    }

    let (status, approved) = call(
        &app,
        Method::POST,
        &format!("{soa_path}/approve"),
        &alex,
        Some(json!({
            "workspaceId": workspace, "memberId": "alex", "requestId": "approver-soa-approve",
            "expectedRevision": read["version"]["revision"], "approvalNote": null,
            "singleOperator": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    let (status, approved) = call(
        &app,
        Method::POST,
        &format!("{registers}/approvals"),
        &alex,
        Some(json!({
            "workspaceId": workspace, "memberId": "alex", "requestId": "approver-register-approve",
            "kind": "context", "expectedDigest": state["currentDigest"], "note": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn custom_roles_are_scoped_rechecked_on_assignment_and_logged() {
    const PATH: &str = "/api/workspace/roles";
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let ws = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let owner = sign_in_as(
        &pool,
        &app,
        &ws,
        "owner",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let admin = sign_in_as(
        &pool,
        &app,
        &ws,
        "admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let outside = sign_in_as(
        &pool,
        &app,
        &other,
        "owner",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let request = |workspace: &str, actor: &str, id: &str, change: &Value| {
        Some(json!({"workspaceId":workspace,"memberId":actor,"requestId":id,"change":change}))
    };
    let create = json!({"action":"create","name":"Policy decisions",
        "grants":[{"capability":"approval","reach":"workspace"}]});
    assert_eq!(
        call(
            &app,
            Method::POST,
            PATH,
            &admin,
            request(&ws, "admin", "create", &create)
        )
        .await,
        wrong_role()
    );
    let post = |id: &str, change: &Value| request(&ws, "owner", id, change);
    let (status, catalog) = call(&app, Method::POST, PATH, &owner, post("create", &create)).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    assert_eq!(
        call(&app, Method::POST, PATH, &owner, post("duplicate", &create))
            .await
            .0,
        StatusCode::CONFLICT
    );
    let id = catalog["roles"][0]["id"].as_str().unwrap();
    let assign = json!({"action":"assign","member":"admin","id":id});
    let hidden = send(
        &app,
        Method::POST,
        PATH,
        &outside,
        request(&other, "owner", "assign", &assign),
    )
    .await;
    assert_eq!(hidden.0, StatusCode::NOT_FOUND);
    assert_eq!(
        hidden,
        send(
            &app,
            Method::POST,
            PATH,
            &outside,
            request(
                &other,
                "owner",
                "assign",
                &json!({"action":"assign","member":"admin","id":"missing"})
            )
        )
        .await
    );
    assert_eq!(
        call(
            &app,
            Method::POST,
            PATH,
            &admin,
            request(&ws, "admin", "assign", &assign)
        )
        .await,
        wrong_role()
    );
    assert_eq!(
        call(&app, Method::POST, PATH, &admin, post("assign", &assign))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, Method::POST, PATH, &owner, post("create", &assign))
            .await
            .0,
        StatusCode::CONFLICT
    );
    for _ in 0..2 {
        assert_eq!(
            call(&app, Method::POST, PATH, &owner, post("assign", &assign))
                .await
                .0,
            StatusCode::OK
        );
    }
    let picker = format!(
        "/api/workspace/members?workspaceId={ws}&memberId=owner&role=operator&capability=approval&reach=workspace"
    );
    let (status, page) = call(&app, Method::GET, &picker, &owner, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(
        page["memberIds"]
            .as_array()
            .unwrap()
            .contains(&json!("admin"))
    );
    assert_eq!(
        call(&app, Method::GET, PATH, &admin, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let renewed = sign_in_as(
        &pool,
        &app,
        &ws,
        "admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let (_, session) = call(&app, Method::GET, "/api/session", &renewed, None).await;
    assert!(
        session["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["capability"] == "approval")
    );
    assert_eq!(session["customRoleName"], "Policy decisions");
    let (status, preferences) = call(
        &app,
        Method::GET,
        "/api/me/notifications/preferences",
        &renewed,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preferences}");
    assert!(
        preferences["categories"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["category"] == "approvals")
    );
    for action in ["remove", "delete"] {
        let mut body = json!({"action":action,"id":id});
        if action == "remove" {
            body["member"] = json!("admin");
        }
        assert_eq!(
            call(&app, Method::POST, PATH, &owner, post(action, &body))
                .await
                .0,
            StatusCode::OK
        );
    }
    let (_, page) = call(&app, Method::GET, &picker, &owner, None).await;
    assert!(
        !page["memberIds"]
            .as_array()
            .unwrap()
            .contains(&json!("admin"))
    );
    let events = sqlx::query_scalar::<_, String>(
        "SELECT kind FROM access_events WHERE workspace_id=$1 AND actor_member_id='owner'
         AND custom_role_change->>'id'=$2 ORDER BY id",
    )
    .bind(&ws)
    .bind(id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        [
            "custom_role_created",
            "custom_role_assigned",
            "custom_role_removed",
            "custom_role_deleted"
        ]
    );

    // An administrator by a custom role manages the members who may do no more than they may, and
    // gives nobody, themselves included, a role that may do more.
    let desk = sign_in_as(
        &pool,
        &app,
        &ws,
        "desk",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    sqlx::query(
        "WITH added AS (
            INSERT INTO workspace_custom_roles (workspace_id, name, grants)
            VALUES ($1, 'Help desk', $2) RETURNING id
         ), held AS (
            INSERT INTO workspace_members (workspace_id, member_id, role, presets)
            SELECT $1, member, 'operator', held::member_preset[] FROM (VALUES
                ('lead', ARRAY['compliance_manager']), ('kay', ARRAY['contributor'])) m(member, held)
         ), outside AS (
            INSERT INTO workspace_members (workspace_id, member_id, role)
            VALUES ($1, 'guest', 'participant')
         )
         UPDATE workspace_members SET custom_role_id = (SELECT id FROM added)
         WHERE workspace_id=$1 AND member_id='desk'",
    )
    .bind(&ws)
    // As much as the Administrator preset holds, and still not that preset, which gives out
    // every role.
    .bind(json!([
        {"capability":"workspace_administration","reach":"workspace"},
        {"capability":"test_settings","reach":"workspace"},
        {"capability":"legal_hold","reach":"workspace"},
        {"capability":"program_management","reach":"workspace"},
    ]))
    .execute(&pool)
    .await
    .unwrap();
    let person: i64 = sqlx::query_scalar(
        "INSERT INTO policy_directory_people (workspace_id, external_ref, display_name, active, member_id)
         VALUES ($1, 'lead', 'Lead', true, 'lead') RETURNING id",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    let group: i64 = sqlx::query_scalar(
        "INSERT INTO scim_groups (workspace_id, display_name, preset)
         VALUES ($1, 'Compliance', 'compliance_manager') RETURNING id",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    let by_desk = |path: &str, id: &str, extra: Value| {
        let mut body = json!({"workspaceId":ws,"memberId":"desk","requestId":id});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (app, desk, path) = (&app, &desk, format!("/api/{path}"));
        let method = if path.ends_with("/scim") {
            Method::PUT
        } else {
            Method::POST
        };
        async move { call(app, method, &path, desk, Some(body)).await }
    };
    let as_admin = json!({"role":"operator","presets":["administrator"]});
    let lead_role: String = sqlx::query_scalar(
        "WITH added AS (
            INSERT INTO workspace_custom_roles (workspace_id, name, grants)
            VALUES ($1, 'Reads work', '[{\"capability\":\"contribution\",\"reach\":\"assigned_work\"}]')
            RETURNING id
         )
         UPDATE workspace_members SET custom_role_id = (SELECT id FROM added)
         WHERE workspace_id = $1 AND member_id = 'lead' RETURNING custom_role_id",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    let leave = format!("program/policy-audience/people/{person}/leave");
    let more_rights = "member_has_more_rights";
    let not_held = "permissions_not_held";
    let mut answers = Vec::new();
    for (path, id, extra, refusal) in [
        ("members/lead/access-code", "link", json!({}), more_rights),
        ("members/owner/access-code", "owner", json!({}), more_rights),
        (
            "members/owner/email",
            "email",
            json!({"contactEmail":"desk@example.test"}),
            more_rights,
        ),
        ("members/kay/role", "raise", as_admin.clone(), not_held),
        // Without presets the member would get every one.
        (
            "members/guest/role",
            "unchosen",
            json!({"role":"operator"}),
            not_held,
        ),
        (
            "members/lead/role",
            "lower",
            json!({"role":"operator","presets":["contributor"]}),
            more_rights,
        ),
        (
            "members/lead/handover",
            "handover",
            json!({"reason":"Left","assignments":[{"kind":"control","ownerMemberId":"kay"}],
                "memberChange":{"action":"deactivate"}}),
            more_rights,
        ),
        ("members/lead/deactivate", "close", json!({}), more_rights),
        (
            leave.as_str(),
            "leave",
            json!({"closeMembership":true,"accountMemberId":"lead"}),
            more_rights,
        ),
        (
            "members",
            "add",
            json!({"displayName":"New","role":"operator","presets":["administrator"]}),
            not_held,
        ),
        ("members/desk/role", "own", as_admin, not_held),
        (
            "workspace/roles",
            "unassign",
            json!({"change":{"action":"remove","id":lead_role,"member":"lead"}}),
            more_rights,
        ),
        (
            "workspace/scim",
            "map",
            json!({"groupId":group.to_string(),"preset":null}),
            not_held,
        ),
    ] {
        let (status, answer) = by_desk(path, id, extra).await;
        if (status, &answer["error"]) != (StatusCode::CONFLICT, &json!(refusal)) {
            answers.push((id, status, answer));
        }
    }
    assert!(answers.is_empty(), "{answers:#?}");
    let (_, listed) = call(&app, Method::GET, "/api/members", &desk, None).await;
    assert_eq!(listed["givablePresets"], json!(["contributor"]));
    let beyond: Vec<_> = listed["members"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["hasMoreRights"] == true)
        .map(|row| row["memberId"].as_str().unwrap())
        .collect();
    assert!(
        beyond.contains(&"lead") && beyond.contains(&"owner"),
        "{beyond:?}"
    );
    assert!(
        !beyond.contains(&"kay") && !beyond.contains(&"desk"),
        "{beyond:?}"
    );
    assert_eq!(
        by_desk("members/kay/access-code", "kay-link", json!({}))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        by_desk("members/kay/deactivate", "kay-close", json!({}))
            .await
            .0,
        StatusCode::OK
    );

    // How members sign in, and how they are provisioned, is for the Administrator preset itself.
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, contact_email)
         VALUES ($1, 'owner', 'owner@example.org')
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET contact_email = excluded.contact_email",
    )
    .bind(&ws)
    .execute(&pool)
    .await
    .unwrap();
    let idp = crate::oidc_store::tests::OidcIdpFixture::start_for(
        "http://localhost:3000/api/sign-in/provider/callback",
    )
    .await;
    let token = |id: &str| {
        json!({"requestId":id,"name":"Directory","scopes":["scim"],
            "expiresOn":(chrono::Utc::now() + chrono::Duration::days(20)).date_naive()})
    };
    let relay = json!({"host":"smtp.example.org","port":465,"from":"desk@example.org"});
    let mut answers = Vec::new();
    for (method, path, body) in [
        (
            Method::PUT,
            "/api/workspace/saml",
            json!({
                "metadataXml": nornir_auth_saml::test_support::idp_metadata_xml("issuer", "https://idp.example.org/sso"),
                "emailAttribute":"email","nameAttribute":"name","domains":["example.org"],
                "recoveryMember":"owner","enforced":false,"allowIdpInitiated":false
            }),
        ),
        (Method::POST, "/api/workspace/saml/test", json!({})),
        (
            Method::DELETE,
            "/api/workspace/saml",
            json!({"revision":"previous"}),
        ),
        (
            Method::PUT,
            "/api/workspace/sign-in-providers",
            json!({"kind":"oidc","label":"Keycloak","issuer":idp.issuer,
                "clientId":"fixture-client","clientSecret":"synthetic-client-secret-for-test-only"}),
        ),
        (
            Method::DELETE,
            "/api/workspace/sign-in-providers/oidc",
            json!({}),
        ),
        (Method::POST, "/api/api-tokens", token("desk-scim")),
        (Method::PUT, "/api/email-settings", relay.clone()),
        (Method::POST, "/api/email-settings/test", relay),
        (Method::DELETE, "/api/email-settings", json!({})),
    ] {
        let answer = call(&app, method.clone(), path, &desk, Some(body)).await;
        if answer != wrong_role() {
            answers.push((method, path, answer.0, answer.1["error"].clone()));
        }
    }
    assert!(answers.is_empty(), "{answers:#?}");

    // A token such an administrator made before keeps provisioning, and the holders of the
    // preset are told which one it is.
    let (status, made) = call(
        &app,
        Method::POST,
        "/api/api-tokens",
        &owner,
        Some(token("owner-scim")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{made}");
    let marked = async |cookie: &str| {
        call(&app, Method::GET, "/api/workspace/scim", cookie, None)
            .await
            .1["tokens"][0]["replaceAdvised"]
            .clone()
    };
    assert_eq!(marked(&owner).await, Value::Null);
    sqlx::query("UPDATE api_tokens SET created_by_member_id = 'desk' WHERE workspace_id = $1")
        .bind(&ws)
        .execute(&pool)
        .await
        .unwrap();
    let users = Request::get(format!("/api/v1/scim/v2/{ws}/Users"))
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", made["value"].as_str().unwrap()),
        )
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(users).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(marked(&owner).await, true);
    assert_eq!(marked(&desk).await, Value::Null);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn contribution_from_a_custom_role_allows_an_evidence_assignment() {
    let pool = pool().await;
    let app = crate::app(state(pool.clone()), Path::new("unused"));
    let ws = access::random_token().unwrap();
    let owner = sign_in_as(&pool, &app, &ws, "priya", Role::Operator, &[]).await;
    let id = control(&app, &ws, ("priya", &owner), "priya").await;
    sign_in_as(
        &pool,
        &app,
        &ws,
        "dana",
        Role::Operator,
        &[Preset::Approver],
    )
    .await;
    let path = format!("/api/controls/{id}/evidence-requests");
    let ask = |key: &str| Some(evidence_request_body(&ws, "priya", key, "dana"));
    let (status, _) = call(&app, Method::POST, &path, &owner, ask("before")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    sqlx::query(
        "WITH added AS (
            INSERT INTO workspace_custom_roles (workspace_id, name, grants)
            VALUES ($1, 'Responders', $2) RETURNING id
         )
         UPDATE workspace_members SET custom_role_id = (SELECT id FROM added)
         WHERE workspace_id=$1 AND member_id='dana'",
    )
    .bind(&ws)
    .bind(json!([{"capability":"contribution","reach":"assigned_work"}]))
    .execute(&pool)
    .await
    .unwrap();
    let (status, body) = call(&app, Method::POST, &path, &owner, ask("after")).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["request"]["assigneeMemberId"], "dana");
    let (status, changed) = call(
        &app,
        Method::POST,
        "/api/members/dana/role",
        &owner,
        Some(
            json!({"workspaceId":ws,"memberId":"priya","requestId":"new-profile",
                    "role":"operator","presets":["contributor"]}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert!(changed["member"].get("customRoleName").is_none());
    let snapshot: Value = sqlx::query_scalar(
        "SELECT custom_role_change FROM access_events WHERE workspace_id=$1
         AND member_id='dana' AND actor_member_id='priya' AND kind='custom_role_removed'",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(snapshot["name"], "Responders");
    assert!(snapshot.get("workspace_id").is_none());
}
