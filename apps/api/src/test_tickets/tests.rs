//! Tickets against mock trackers on this machine; nothing here reaches Linear or Jira.

use std::sync::{Arc, Mutex};

use axum::{
    Extension, Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{Method, Request, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use open_compliance_core::server_secret::EncryptionSecret;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use super::{Origins, Setup, read_statuses};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    test_catalog::tests::{GOOGLE, ORIGIN, app, database, get, record_failing_google, sign_in},
};

/// What the mock trackers hold and how they answer next.
#[derive(Default)]
struct Mock {
    /// Every new issue, as sent.
    created: Vec<Value>,
    /// The state type of each Linear issue and the status category of each Jira one.
    state: &'static str,
    /// Creates the issue, then answers as a broken gateway would.
    loses_answers: bool,
    refuses_key: bool,
    /// Shows no issue, as after a deletion, a move or a lost permission.
    hides_issues: bool,
    /// Answers Jira's reads like a visitor who is not signed in: nothing exists, and no 401.
    anonymous: bool,
}

type Shared = Arc<Mutex<Mock>>;

fn linear_issue(mock: &Mock, id: &Value) -> Value {
    json!({"id": id, "identifier": "ENG-7", "url": "https://linear.app/northwind/issue/ENG-7",
           "trashed": false, "state": {"name": mock.state, "type": mock.state}})
}

async fn mock(State(shared): State<Shared>, method: Method, uri: Uri, body: String) -> Response {
    let mut mock = shared.lock().unwrap();
    let sent: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    if mock.refuses_key {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let query = sent["query"].as_str().unwrap_or_default();
    let lost = StatusCode::BAD_GATEWAY.into_response();
    let jira = "/ex/jira/cloud-1/rest/api/3";
    Json(match (method.as_str(), uri.path()) {
        ("POST", "/graphql") if query.contains("teams") => {
            let only = &sent["variables"]["filter"]["id"]["eq"];
            let teams: Vec<Value> = [
                ("team-1", "ENG", "Platform"),
                ("team-2", "OPS", "Operations"),
            ]
            .iter()
            .filter(|(id, ..)| only.is_null() || only == id)
            .map(|(id, key, name)| json!({"id": id, "key": key, "name": name}))
            .collect();
            json!({"data": {"organization": {"id": "org-1", "name": "Northwind"},
                            "teams": {"nodes": teams, "pageInfo": {"hasNextPage": false}}}})
        }
        ("POST", "/graphql") if query.contains("issueCreate") => {
            let input = sent["variables"]["input"].clone();
            let issue = linear_issue(&mock, &input["id"]);
            mock.created.push(input);
            if mock.loses_answers {
                return lost;
            }
            json!({"data": {"issueCreate": {"success": true, "issue": issue}}})
        }
        ("POST", "/graphql") if mock.hides_issues => json!({"data": {"issues": {"nodes": []}}}),
        ("POST", "/graphql") => json!({"data": {"issues": {
            "nodes": [linear_issue(&mock, &sent["variables"]["id"])]}}}),
        ("GET", "/_edge/tenant_info") => json!({"cloudId": "cloud-1"}),
        ("GET", path) if path == format!("{jira}/project/search") && mock.anonymous => {
            json!({"isLast": true, "values": []})
        }
        ("GET", path) if path == format!("{jira}/project/search") => {
            json!({"isLast": true, "values": [{
            "id": "10", "key": "PLAT", "name": "Platform",
            "issueTypes": [{"id": "3", "name": "Task", "subtask": false}]}]})
        }
        ("POST", path) if path == format!("{jira}/issue") => {
            mock.created.push(sent["fields"].clone());
            if mock.loses_answers {
                return lost;
            }
            json!({"id": "501", "key": "PLAT-9"})
        }
        ("GET", path) if path == format!("{jira}/issue/501") && !mock.anonymous => {
            json!({"fields": {"status": {"name": "To Do", "statusCategory": {"key": mock.state}}}})
        }
        _ => return StatusCode::NOT_FOUND.into_response(),
    })
    .into_response()
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A person sends exactly the text they saw, one ticket at a time, and only from a failing test of
/// their workspace; the key never comes back, and a closed ticket changes no result.
pub(crate) async fn tickets_leave_once_as_approved_and_never_change_a_result() {
    let pool = database().await;
    let shared: Shared = Arc::default();
    shared.lock().unwrap().state = "started";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let server = Router::new().fallback(mock).with_state(shared.clone());
    tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
    let setup = Arc::new(Setup {
        origins: Origins {
            linear: origin.clone(),
            jira_gateway: origin.clone(),
            jira_site: Some(origin),
        },
        secret: Some(EncryptionSecret::from_bytes(&[7; 32])),
    });
    let app = app(&pool, None).layer(Extension(Arc::clone(&setup)));
    let workspace = access::random_token().unwrap();
    let foreign = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign_operator = sign_in(&pool, &app, &foreign, "operator", Role::Operator).await;
    // Both workspaces have a member "operator": a ticket must name the one of its own workspace.
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'operator', 'Ours'), ($2, 'operator', 'Theirs')
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = EXCLUDED.display_name",
    )
    .bind(&workspace)
    .bind(&foreign)
    .execute(&pool)
    .await
    .unwrap();
    record_failing_google(&pool, &workspace, "2026-11-20T09:00:00Z").await;
    let path = format!("/api/test-catalog/{GOOGLE}/ticket");
    let written = json!({"title": "Turn on *2SV*", "description": "Failing:\n- 201\nhttps://oc.example.org/t"});
    // The text with the destination the form showed, and whether the person asked for another one.
    let ticket = |destination: &Value, another: bool| {
        let mut body = written.clone();
        body["destination"] = destination.clone();
        body["another"] = json!(another);
        body
    };
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let platform = json!({"provider": "linear", "accountId": "org-1", "accountName": "Northwind",
                          "targetId": "team-1", "targetName": "Platform (ENG)"});
    let text = ticket(&platform, false);

    // Nothing can be sent before an administrator connects a tracker, nor by a reviewer.
    let (status, body) = send(&app, Method::POST, &path, &operator, text.clone()).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::CONFLICT, &json!("tickets_not_connected"))
    );
    for path in [path.as_str(), "/api/ticket-connection"] {
        assert_eq!(get(&app, path, &reviewer).await.0, StatusCode::FORBIDDEN);
    }

    let key = format!("lin_api_{}", access::random_token().unwrap());
    let account = json!({"provider": "linear", "token": key});
    let save = json!({"account": account, "targetId": "team-1"});
    let other = json!({"account": account, "targetId": "team-2"});
    let settings = "/api/ticket-connection";
    let (status, body) = send(&app, Method::PUT, settings, &reviewer, save.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let elsewhere = json!({"account": account, "targetId": "team-3"});
    let (status, _) = send(&app, Method::PUT, settings, &operator, elsewhere).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = send(&app, Method::PUT, settings, &operator, save).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, read) = get(&app, settings, &operator).await;
    assert_eq!(read["connection"]["targetName"], "Platform (ENG)");
    assert_eq!(read["connection"]["readable"], true);
    assert!(!body.to_string().contains(&key) && !read.to_string().contains(&key));
    // The saved key is never tried anywhere but where it was saved for.
    let jira =
        json!({"provider": "jira", "site": "northwind.atlassian.net", "email": "bot@example.org"});
    let targets = "/api/ticket-connection/targets";
    let input = json!({"account": jira});
    let (status, _) = send(&app, Method::POST, targets, &operator, input).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The draft names what fails and sends nothing; another workspace has no such failure.
    let draft = format!("{path}/draft");
    let (status, body) = get(&app, &draft, &operator).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["destination"], platform);
    assert_eq!(body["failing"].as_array().unwrap().len(), 1, "{body}");
    // An account is a person: the draft keeps it apart from the names a ticket carries.
    let failing = &body["failing"][0];
    assert_eq!(failing["resources"], json!([]), "{body}");
    assert_eq!(
        failing["mayIdentify"].as_array().unwrap().len(),
        1,
        "{body}"
    );
    assert!(shared.lock().unwrap().created.is_empty());
    let (status, body) = send(&app, Method::POST, &path, &foreign_operator, text.clone()).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::CONFLICT, &json!("tickets_not_connected"))
    );

    // Two members press the button at once: one ticket leaves, although its answer is lost.
    shared.lock().unwrap().loses_answers = true;
    let ((first, one), (second, two)) = tokio::join!(
        send(&app, Method::POST, &path, &operator, text.clone()),
        send(&app, Method::POST, &path, &operator, text.clone()),
    );
    let mut answers = [first, second];
    answers.sort();
    assert_eq!(
        answers,
        [StatusCode::CREATED, StatusCode::CONFLICT],
        "{one} {two}"
    );
    {
        let mock = shared.lock().unwrap();
        assert_eq!(mock.created.len(), 1);
        assert_eq!(mock.created[0]["teamId"], "team-1");
        assert_eq!(mock.created[0]["title"], written["title"]);
        let sent = mock.created[0]["description"].as_str().unwrap();
        assert!(sent.contains("https://oc.example.org/t"), "{sent}");
    }
    let (_, view) = get(&app, &path, &operator).await;
    assert_eq!(view["ticket"]["key"], "ENG-7");
    assert_eq!(view["ticket"]["state"], "open");
    assert_eq!(view["ticket"]["openedBy"]["displayName"], "Ours");
    let (_, theirs) = get(&app, &path, &foreign_operator).await;
    assert_eq!(theirs["ticket"], Value::Null);
    let (status, body) = send(&app, Method::POST, &path, &operator, text.clone()).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::CONFLICT, &json!("ticket_already_open"))
    );

    // A ticket the key is not shown is not gone: a second one needs a yes, and it can come back.
    shared.lock().unwrap().hides_issues = true;
    read_statuses(&state, &setup).await.unwrap();
    let (_, view) = get(&app, &path, &operator).await;
    assert_eq!(view["ticket"]["state"], "not_visible");
    let (status, body) = send(&app, Method::POST, &path, &operator, text.clone()).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::CONFLICT, &json!("ticket_may_exist"))
    );
    // A refused key says nothing about the ticket and is shown to administrators.
    {
        let mut mock = shared.lock().unwrap();
        mock.hides_issues = false;
        mock.refuses_key = true;
    }
    read_statuses(&state, &setup).await.unwrap();
    let (_, view) = get(&app, &path, &operator).await;
    assert_eq!(view["ticket"]["state"], "not_visible");
    let (_, read) = get(&app, settings, &operator).await;
    assert!(read["connection"]["keyRefusedAt"].is_string(), "{read}");
    shared.lock().unwrap().refuses_key = false;
    read_statuses(&state, &setup).await.unwrap();
    let (_, view) = get(&app, &path, &operator).await;
    assert_eq!(view["ticket"]["state"], "open");
    let (_, read) = get(&app, settings, &operator).await;
    assert_eq!(read["connection"]["keyRefusedAt"], Value::Null, "{read}");

    // Once tickets go to another team, a form that still shows the first one sends nothing.
    let (status, body) = send(&app, Method::PUT, settings, &operator, other).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, view) = get(&app, &path, &operator).await;
    assert_eq!(view["ticket"]["state"], "unfollowed");
    let operations = &view["destination"];
    for (body, expected) in [
        (ticket(&platform, true), "tickets_not_connected"),
        (ticket(operations, false), "ticket_may_exist"),
    ] {
        let (status, body) = send(&app, Method::POST, &path, &operator, body).await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::CONFLICT, &json!(expected))
        );
    }
    assert_eq!(shared.lock().unwrap().created.len(), 1);
    let body = ticket(operations, true);
    let (status, body) = send(&app, Method::POST, &path, &operator, body).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(shared.lock().unwrap().created[1]["teamId"], "team-2");

    // A server that stopped while it was sending leaves no link; Linear is asked for the ticket.
    sqlx::query(
        "UPDATE test_tickets SET state = 'sending', remote_id = NULL, remote_key = NULL, url = NULL,
             opened_at = opened_at - interval '1 hour'
         WHERE workspace_id = $1 AND state = 'open'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM test_tickets WHERE workspace_id = $1 AND state = 'unfollowed'")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    read_statuses(&state, &setup).await.unwrap();
    let (_, view) = get(&app, &path, &operator).await;
    assert_eq!(view["ticket"]["state"], "open");
    assert_eq!(view["ticket"]["key"], "ENG-7");

    // Closing it in the tracker shows here and leaves the test failed.
    shared.lock().unwrap().state = "completed";
    read_statuses(&state, &setup).await.unwrap();
    let (_, view) = get(&app, &path, &operator).await;
    assert_eq!(view["ticket"]["state"], "closed");
    let (_, detail) = get(&app, &format!("/api/test-catalog/{GOOGLE}"), &operator).await;
    assert_eq!(detail["entry"]["scopes"][0]["result"], "failed");

    // Jira gives no way to look a lost create up, so the person is told it may exist.
    let mut account = jira;
    account["token"] = json!(access::random_token().unwrap());
    let save = json!({"account": account, "targetId": "10", "issueTypeId": "3"});
    let (status, body) = send(&app, Method::PUT, settings, &operator, save).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, view) = get(&app, &path, &operator).await;
    let text = ticket(&view["destination"], false);
    let another = ticket(&view["destination"], true);
    let (status, body) = send(&app, Method::POST, &path, &operator, text.clone()).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_GATEWAY, &json!("ticket_outcome_unknown"))
    );
    let (_, view) = get(&app, &path, &operator).await;
    assert_eq!(view["ticket"]["state"], "unconfirmed");
    let (status, body) = send(&app, Method::POST, &path, &operator, text).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::CONFLICT, &json!("ticket_may_exist"))
    );
    {
        let mut mock = shared.lock().unwrap();
        mock.loses_answers = false;
        mock.refuses_key = true;
        mock.state = "new";
    }
    let (status, body) = send(&app, Method::POST, &path, &operator, another.clone()).await;
    assert_eq!(
        (status, &body["error"]),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!("tracker_key_refused")
        )
    );
    shared.lock().unwrap().refuses_key = false;
    let (status, body) = send(&app, Method::POST, &path, &operator, another).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        body["ticket"]["url"],
        "https://northwind.atlassian.net/browse/PLAT-9"
    );
    let sent = shared.lock().unwrap().created.last().unwrap().clone();
    assert_eq!(
        (&sent["project"]["id"], &sent["issuetype"]["id"]),
        (&json!("10"), &json!("3"))
    );

    // An ended key may be answered as if nothing existed: the ticket stays, and the key is named.
    shared.lock().unwrap().anonymous = true;
    read_statuses(&state, &setup).await.unwrap();
    let (_, view) = get(&app, &path, &operator).await;
    assert_eq!(view["ticket"]["state"], "open");
    let (_, read) = get(&app, settings, &operator).await;
    assert!(read["connection"]["keyRefusedAt"].is_string(), "{read}");

    // Without the connection the link stays and nothing more is sent.
    let (status, _) = send(&app, Method::DELETE, settings, &operator, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let (_, view) = get(&app, &path, &operator).await;
    assert_eq!(view["ticket"]["state"], "unfollowed");
    assert_eq!(view["destination"], Value::Null);
    let (_, activity) = get(&app, "/api/workspace/activity", &operator).await;
    let requested = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["kind"] == "test_ticket_requested")
        .unwrap_or_else(|| panic!("{activity}"));
    assert_eq!(requested["testRuleId"], GOOGLE);
}
