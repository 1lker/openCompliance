//! Program responsibilities through the router: the register and its history, the default owner
//! of adopted starter controls, the open items a hand-over offers to move, and the setup
//! checklist step.

use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{ORIGIN, call, sign_in};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    control_register::starter_controls::library,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const RESPONSIBILITIES: &str = "/api/program/responsibilities";
const SOC2: &str = "/api/framework-packs/shipped/aicpa-soc2-security/2017";

async fn setup() -> (PgPool, Router) {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    (pool, app)
}

async fn put(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::put(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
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

fn change(
    workspace: &str,
    request: &str,
    revision: i64,
    name: &str,
    holder: Option<&str>,
) -> Value {
    json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": request,
        "expectedRevision": revision, "name": name,
        "description": "Answers for systems and networks.", "holderMemberId": holder
    })
}

fn responsibility<'a>(list: &'a Value, key: &str) -> &'a Value {
    list["responsibilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["key"] == key)
        .unwrap()
}

async fn control_owner(pool: &PgPool, workspace: &str, entry: &str) -> String {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT control.definition->>'ownerMemberId'
         FROM control_adoption_entries entry
         JOIN ({controls}) control ON control.id = entry.control_id
         WHERE entry.workspace_id = $1 AND entry.library_entry_id = $2",
        controls = crate::control_register::current_control_definitions(),
    )))
    .bind(workspace)
    .bind(entry)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn control_id(pool: &PgPool, workspace: &str, entry: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT control_id FROM control_adoption_entries
         WHERE workspace_id = $1 AND library_entry_id = $2",
    )
    .bind(workspace)
    .bind(entry)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn step_count(checklist: &Value, key: &str) -> (i64, i64) {
    let step = checklist["stages"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|stage| stage["steps"].as_array().unwrap())
        .find(|step| step["key"] == key)
        .unwrap();
    let count = &step["counts"][0];
    (
        count["done"].as_i64().unwrap(),
        count["total"].as_i64().unwrap(),
    )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_holder_owns_new_starter_controls_and_a_handover_moves_their_open_items() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "infra", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "infra_next", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "staff", Role::Participant).await;

    // A new workspace has the five responsibilities with their shipped words and no holder.
    let (status, fresh) = call(&app, RESPONSIBILITIES, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{fresh}");
    assert_eq!(fresh["responsibilities"].as_array().unwrap().len(), 5);
    let infrastructure = responsibility(&fresh, "infrastructure");
    assert_eq!(infrastructure["revision"], 0);
    assert_eq!(infrastructure["holderMemberId"], Value::Null);
    assert_eq!(infrastructure["name"], "Infrastructure");
    assert_eq!(fresh["history"], json!([]));
    let (_, checklist) = call(
        &app,
        "/api/workspace/setup-checklist",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(step_count(&checklist, "responsibilities_assigned"), (0, 5));

    // Assigning infrastructure records revision 1; an exact retry replays it, a changed body
    // under the same request ID and a stale revision are refused.
    let path = format!("{RESPONSIBILITIES}/infrastructure");
    let first = change(
        &workspace,
        "assign-infra",
        0,
        "Infrastructure",
        Some("infra"),
    );
    let (status, assigned) = put(&app, &path, &operator, first.clone()).await;
    assert_eq!(status, StatusCode::OK, "{assigned}");
    assert_eq!(assigned["responsibility"]["revision"], 1);
    assert_eq!(assigned["responsibility"]["holderMemberId"], "infra");
    assert!(assigned["responsibility"]["heldSince"].is_string());
    let (status, replayed) = put(&app, &path, &operator, first).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["responsibility"]["revision"], 1);
    let (status, _) = put(
        &app,
        &path,
        &operator,
        change(&workspace, "assign-infra", 0, "Systems", Some("infra")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = put(
        &app,
        &path,
        &operator,
        change(&workspace, "stale", 0, "Infrastructure", Some("infra_next")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    // A holder must belong to the workspace; an unknown responsibility is missing.
    let (status, _) = put(
        &app,
        &path,
        &operator,
        change(
            &workspace,
            "stranger",
            1,
            "Infrastructure",
            Some("stranger"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = put(
        &app,
        &format!("{RESPONSIBILITIES}/legal"),
        &operator,
        change(&workspace, "legal", 0, "Legal", Some("infra")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A participant may hold privacy, but may not own controls.
    let (status, _) = put(
        &app,
        &format!("{RESPONSIBILITIES}/privacy"),
        &operator,
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "assign-privacy",
            "expectedRevision": 0, "name": "Privacy",
            "description": "Answers for personal data.", "holderMemberId": "staff"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, checklist) = call(
        &app,
        "/api/workspace/setup-checklist",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(step_count(&checklist, "responsibilities_assigned"), (2, 5));

    // Adopting starter controls: the infrastructure entry goes to its holder, an entry whose
    // responsibility has no holder and one whose holder may not own controls go to the owner the
    // adoption names.
    let (status, body) = call(
        &app,
        &format!("{SOC2}/activation"),
        Some(&operator),
        Some(json!({"workspaceId":workspace,"memberId":"operator","requestId":"activate","active":true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let version = library::shipped().map_err(|_| ()).unwrap().version;
    let (status, adopted) = call(
        &app,
        "/api/starter-controls/adoptions",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "adopt",
            "libraryVersion": version,
            "packs": [{"framework": "aicpa-soc2-security", "edition": "2017"}],
            "entryIds": ["backups", "access-review", "privacy-notices"],
            "shownEntryIds": ["backups", "access-review", "privacy-notices"],
            "ownerMemberId": "operator"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    assert_eq!(control_owner(&pool, &workspace, "backups").await, "infra");
    assert_eq!(
        control_owner(&pool, &workspace, "access-review").await,
        "operator"
    );
    assert_eq!(
        control_owner(&pool, &workspace, "privacy-notices").await,
        "operator"
    );
    let (_, library_view) = call(&app, "/api/starter-controls", Some(&operator), None).await;
    let backups = library_view["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == "backups")
        .unwrap();
    assert_eq!(backups["responsibility"], "infrastructure");

    // The open items infra holds in infrastructure: the backups control.
    let (status, open) = call(
        &app,
        &format!("{path}/open-items?member=infra"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{open}");
    let items = open["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{open}");
    assert_eq!(items[0]["kind"], "control");

    // Handing the responsibility over keeps both holders, with dates, in its history.
    let (status, handed) = put(
        &app,
        &path,
        &operator,
        change(
            &workspace,
            "hand-over",
            1,
            "Infrastructure",
            Some("infra_next"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{handed}");
    let history = handed["history"].as_array().unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0]["holderMemberId"], "infra_next");
    assert_eq!(history[0]["previousHolderMemberId"], "infra");
    assert_eq!(history[0]["holderChanged"], true);
    assert_eq!(history[1]["holderMemberId"], "infra");
    assert!(history[1]["changedAt"].is_string());

    // A new evidence request is offered the holder of the control's responsibility before the
    // control's owner (backups: held by infra_next, still owned by infra), a participant who
    // holds one (privacy notices), and the owner where nobody holds it (access review).
    for (entry, member, source) in [
        ("backups", "infra_next", "responsibility"),
        ("privacy-notices", "staff", "responsibility"),
        ("access-review", "operator", "control_owner"),
    ] {
        let id = control_id(&pool, &workspace, entry).await;
        let (status, offered) = call(
            &app,
            &format!("/api/controls/{id}/evidence-request-default"),
            Some(&operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{entry}: {offered}");
        assert_eq!(offered["assignee"]["memberId"], member, "{entry}");
        assert_eq!(offered["assignee"]["source"], source, "{entry}");
    }

    // A policy drafted from a template goes to the holder of its main control's responsibility
    // when that holder is an operator; a participant holder, and a policy without a template,
    // leave it with whoever drafts it.
    for (request, template, owner) in [
        ("policy-backup", Some("backup-policy"), "infra_next"),
        ("policy-privacy", Some("data-protection-policy"), "operator"),
        ("policy-own", None, "operator"),
    ] {
        let mut body = json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": request,
            "title": format!("Policy {request}"), "content": "Policy text."
        });
        if let Some(id) = template {
            body["template"] = json!({"id": id, "version": 1});
        }
        let (status, created) =
            call(&app, "/api/program/policies", Some(&operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{request}: {created}");
        let stored: String = sqlx::query_scalar(
            "SELECT owner_member_id FROM program_policies
             WHERE workspace_id = $1 AND request_id = $2",
        )
        .bind(&workspace)
        .bind(request)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(stored, owner, "{request}");
    }

    // Each change of holder is one activity event that names its change: two assignments and
    // the hand-over. The replayed request and the refused ones recorded none.
    let holder_events: Vec<String> = sqlx::query_scalar(
        "SELECT change.holder_member_id
         FROM access_events event
         JOIN program_responsibility_changes change
           ON (change.workspace_id, change.id::text) = (event.workspace_id, event.audit_item_id)
         WHERE event.workspace_id = $1 AND event.kind = 'program_responsibility_holder_changed'
         ORDER BY event.id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(holder_events, ["infra", "staff", "infra_next"]);
    let (status, activity) = call(
        &app,
        "/api/workspace/activity?kind=program_responsibility_holder_changed",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let latest = &activity["events"][0]["responsibility"];
    assert_eq!(latest["name"], "Infrastructure", "{activity}");
    assert_eq!(latest["holder"]["id"], "infra_next");
    assert_eq!(latest["previousHolder"]["id"], "infra");

    // The member handover moves the listed item to the new holder.
    let assignments: Vec<Value> = items
        .iter()
        .map(|item| json!({"kind": item["kind"], "id": item["id"], "ownerMemberId": "infra_next"}))
        .collect();
    let (status, moved) = call(
        &app,
        "/api/members/infra/handover",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "move-infra",
            "reason": "Infrastructure handed over", "assignments": assignments
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{moved}");
    assert_eq!(
        control_owner(&pool, &workspace, "backups").await,
        "infra_next"
    );

    // Another workspace reads only its own register.
    let other = access::random_token().unwrap();
    let foreign = sign_in(&pool, &app, &other, "operator", Role::Operator).await;
    let (_, theirs) = call(&app, RESPONSIBILITIES, Some(&foreign), None).await;
    assert_eq!(responsibility(&theirs, "infrastructure")["revision"], 0);
    assert_eq!(theirs["history"], json!([]));
    // Another workspace's control answers its evidence request default exactly like no control.
    let backups = control_id(&pool, &workspace, "backups").await;
    let (status, hidden) = call(
        &app,
        &format!("/api/controls/{backups}/evidence-request-default"),
        Some(&foreign),
        None,
    )
    .await;
    let (missing_status, missing) = call(
        &app,
        "/api/controls/9223372036854775806/evidence-request-default",
        Some(&foreign),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{hidden}");
    assert_eq!((status, hidden), (missing_status, missing));
}
