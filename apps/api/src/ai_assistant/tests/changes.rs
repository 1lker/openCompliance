//! AI assistants that change the workspace: only with their member's grant, only through the tools
//! that change it, as the member, and only where the member's role may.

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    ACCESS, TOKENS, call, control_with_missing_evidence, create_token_allowing, rpc, sign_in,
    token, turn,
};
use crate::{
    access::{self, AccessPolicy, Role, assistant::Assistant},
    api_tokens::tests::{Credentials, app, database, send},
    capabilities::Preset,
    route_guard::{Requirement, with_parameters},
};
use open_compliance_core::api_tokens::{ApiToken, Scope};

/// A test every workspace has, so a comment needs no record made first.
const RULE: &str = "github.change-approval";

/// A tool that changes the workspace is listed only to a member its route admits, so whom it says
/// the route admits is whom the route is registered to admit.
#[test]
fn each_change_tool_admits_whom_its_route_admits() {
    let access = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let routes = crate::api_routes(&access);
    let unnamed = |path: &str| with_parameters(path, "{}");
    let tools: Vec<_> =
        open_compliance_identity::ai_assistant::test_support::write_tool_routes().collect();
    assert!(!tools.is_empty());
    for (name, path, method, expected) in tools {
        let registered: Vec<Requirement> = routes
            .declared()
            .iter()
            .filter(|route| route.method == method && unnamed(&route.path) == unnamed(path))
            .map(|route| route.requirement)
            .collect();
        assert_eq!(registered, [expected], "{name}");
    }
}

/// A token whose member allowed changes: its ID and its value.
async fn changing_token(app: &Router, cookie: &str, request_id: &str) -> (String, String) {
    let created = create_token_allowing(app, cookie, request_id, Some(true)).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text);
    assert_eq!(created.body["token"]["scopes"], json!(["ai_assistant"]));
    assert_eq!(created.body["token"]["allowsChanges"], true);
    (
        created.body["token"]["id"].as_str().unwrap().to_owned(),
        created.body["value"].as_str().unwrap().to_owned(),
    )
}

async fn tool_names(app: &Router, value: &str) -> Vec<String> {
    let listed = rpc(app, value, 3, "tools/list", json!({})).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text);
    listed.body["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_owned())
        .collect()
}

async fn events(
    pool: &PgPool,
    workspace: &str,
    kind: &str,
) -> Vec<(String, Option<String>, Option<i64>)> {
    sqlx::query_as(
        "SELECT member_id, ai_assistant_tool, api_token_id FROM access_events
         WHERE workspace_id = $1 AND kind = $2 ORDER BY id",
    )
    .bind(workspace)
    .bind(kind)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn record_token(app: &Router, cookie: &str, request_id: &str) -> super::Answer {
    record_grant(app, cookie, request_id, false).await
}

pub(super) async fn record_grant(
    app: &Router,
    cookie: &str,
    request_id: &str,
    extended: bool,
) -> super::Answer {
    let settings = send(app, Method::GET, ACCESS, Credentials::Session(cookie), None).await;
    send(
        app,
        Method::POST,
        TOKENS,
        Credentials::Session(cookie),
        Some(json!({
            "requestId": request_id,
            "name": "Claude Desktop",
            "expiresOn": settings.body["expiry"]["defaultExpiresOn"],
            "allowChanges": true,
            "allowRecordChanges": true,
            "allowExtendedRecords": extended,
        })),
    )
    .await
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn record_changes_require_fresh_consent_even_for_a_program_manager() {
    let pool = database().await;
    let app = app(
        &pool,
        Some(open_compliance_core::api_tokens::Settings {
            requests_per_minute: 500,
            ..Default::default()
        }),
    );
    let workspace = access::random_token().unwrap();
    let manager = sign_in(
        &pool,
        &app,
        &workspace,
        "manager",
        Role::Operator,
        &[Preset::Administrator, Preset::ComplianceManager],
    )
    .await;
    assert_eq!(turn(&app, &manager, true).await.status, StatusCode::OK);
    let (_, legacy) = changing_token(&app, &manager, "legacy").await;
    let policy = json!({"idempotency_key":"policy", "title": "Access", "content": "Review access quarterly."});
    let names = tool_names(&app, &legacy).await;
    assert!(names.iter().any(|name| name == "create_task"));
    assert!(!names.iter().any(|name| name == "create_policy"));
    let denied = rpc(
        &app,
        &legacy,
        1,
        "tools/call",
        json!({"name": "create_policy", "arguments": policy}),
    )
    .await;
    assert_eq!(denied.body["error"]["code"], -32602);

    let replay = record_token(&app, &manager, "legacy").await;
    assert_eq!(replay.status, StatusCode::CONFLICT);
    let fresh = record_token(&app, &manager, "fresh").await;
    assert_eq!(fresh.status, StatusCode::OK);
    assert_eq!(fresh.body["token"]["allowsRecordChanges"], true);
    let key = fresh.body["value"].as_str().unwrap();
    let names = tool_names(&app, key).await;
    assert!(names.iter().any(|n| n == "create_policy"));
    // Even with fresh consent, neither discovery nor direct calls expose approvals.
    for name in [
        "review_policy",
        "publish_policy",
        "approve_vendor",
        "review_evidence_request",
        "review_corrective_action",
        "update_access_review",
        "sign_off_access_review",
        "release_audit",
        "complete_audit",
        "close_incident",
    ] {
        assert!(!names.iter().any(|n| n == name), "{name}");
        let denied = rpc(&app, key, 2, "tools/call", json!({"name": name})).await;
        assert_eq!(denied.body["error"]["code"], -32602, "{name}");
    }
    let (failed, text) = call(&app, key, "create_policy", policy).await;
    assert!(!failed, "{text}");
    let marked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND api_token_id = $2 AND ai_assistant_tool = 'create_policy'
           AND kind = 'policy_revision_recorded'",
    )
    .bind(&workspace)
    .bind(
        fresh.body["token"]["id"]
            .as_str()
            .unwrap()
            .parse::<i64>()
            .unwrap(),
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(marked, 1);

    // Original record consent cannot be replayed into a broader grant.
    assert_eq!(
        record_grant(&app, &manager, "fresh", true).await.status,
        StatusCode::CONFLICT
    );
    let expanded = record_grant(&app, &manager, "registers", true).await;
    assert_eq!(
        expanded.body["token"]["allowsExtendedRecords"], true,
        "{}",
        expanded.status
    );
    let writer = expanded.body["value"].as_str().unwrap();
    let extended_names = tool_names(&app, writer).await;
    for name in [
        "publish_cookie_notice",
        "publish_trust_center_update",
        "update_trust_center_document",
        "get_data_subject_requester",
    ] {
        assert!(extended_names.iter().any(|n| n == name), "{name}");
        assert!(!names.iter().any(|n| n == name), "{name}");
    }
    let hidden = rpc(
        &app,
        key,
        3,
        "tools/call",
        json!({"name":"get_data_subject_requester","arguments":{"id":"1"}}),
    )
    .await;
    assert_eq!(hidden.body["error"]["code"], -32602);
    let (failed, text) = call(
        &app,
        writer,
        "get_data_subject_requester",
        json!({"id":"9223372036854775807"}),
    )
    .await;
    assert!(failed && text.starts_with("Not found"), "{text}");
    let public_update = json!({"title":"Example","body":"Example text"});
    let (failed, text) = call(&app, writer, "publish_trust_center_update", public_update).await;
    assert!(failed && text.contains("idempotency_key"), "{text}");
    let approver = sign_in(
        &pool,
        &app,
        &workspace,
        "approver",
        Role::Operator,
        &[Preset::Approver],
    )
    .await;
    let restricted = record_grant(&app, &approver, "restricted", true).await;
    let restricted = restricted.body["value"].as_str().unwrap();
    let offered = tool_names(&app, restricted).await;
    for name in [
        "publish_cookie_notice",
        "publish_trust_center_update",
        "create_asset",
        "update_asset",
        "create_planned_audit",
        "create_change",
        "update_change",
        "submit_change",
        "propose_exception",
        "add_evidence_item",
        "record_manual_evidence",
        "create_custom_rule",
        "update_custom_rule",
        "create_data_subject_request",
        "update_data_subject_request",
        "create_finding",
        "update_finding",
        "set_framework_activation",
        "create_governance_record",
        "update_governance_record",
        "create_hipaa_assessment",
        "complete_incident_follow_up",
        "create_internal_audit",
        "update_internal_audit",
        "create_security_objective",
        "update_security_objective",
        "create_isms_record",
        "update_isms_record",
        "create_soa_version",
        "update_soa_version",
        "create_management_review",
        "update_management_review",
        "create_processing_activity",
        "update_processing_activity",
        "create_applicability_statement",
        "create_offboarding_system",
        "set_person_manager",
        "create_person",
        "create_policy_group",
        "update_responsibility",
        "create_risk_snapshot",
        "create_risk_treatment_item",
        "update_risk_treatment_item",
        "create_scope_entry",
        "update_scope_entry",
        "create_training",
        "update_training",
        "record_training_completion",
        "create_questionnaire_answer",
        "update_questionnaire_answer",
        "record_restore_drill",
        "assign_remediation",
        "record_remediation_fix",
        "place_legal_hold",
        "create_questionnaire",
        "answer_questionnaire_question",
        "change_test_owner",
        "update_trust_center_document",
        "record_transfer_assessment",
        "create_vulnerability",
        "update_vulnerability",
        "assign_audit_request",
        "create_audit_population",
        "create_document_redaction",
        "create_management_review_action",
        "record_audit_finding",
        "append_incident_timeline_entry",
        "update_incident_exercise",
        "create_message_template",
        "update_message_template",
        "update_audit_phases",
        "respond_audit_follow_up",
        "create_policy_round",
        "create_policy_exclusion",
        "respond_check_follow_up",
        "replace_vendor_services",
        "replace_vendor_stakeholders",
        "replace_vendor_subprocessors",
        "replace_vendor_agreements",
    ] {
        assert!(!names.iter().any(|old| old == name), "{name}");
        assert!(!offered.iter().any(|tool| tool == name), "{name}");
        // Even a fully authorised writer cannot redirect the request.
        let (failed, text) = call(&app, writer, name, json!({"workspace_id":"outside"})).await;
        assert!(failed && text.contains("not an argument"), "{name}: {text}");
        for (token, reason) in [(key, "additional registers"), (restricted, "role")] {
            let refused = rpc(
                &app,
                token,
                2,
                "tools/call",
                json!({"name": name, "arguments": {"workspace_id": "outside"}}),
            )
            .await;
            assert_eq!(
                refused.body["error"]["code"], -32602,
                "{name}: {}",
                refused.text
            );
            assert!(
                refused.body["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains(reason),
                "{name}: {}",
                refused.text
            );
        }
    }

    for (name, args) in [
        (
            "submit_change",
            json!({"change_id":"systems","idempotency_key":"reserved"}),
        ),
        ("retire_policy", json!({"policy_id":"templates"})),
        (
            "update_change",
            json!({"change_id":"settings","category":"cloud-console-and-iam","change_type":"normal","title":"Change"}),
        ),
    ] {
        let (failed, text) = call(&app, writer, name, args).await;
        assert!(
            failed && text.contains("Reserved path segment"),
            "{name}: {text}"
        );
    }

    let attempts = events(&pool, &workspace, "ai_assistant_write_refused").await;
    assert!(
        attempts.iter().any(
            |(member, tool, _)| member == "manager" && tool.as_deref() == Some("submit_change")
        )
    );
    // A route without a native request ID reserves the key in its mutation transaction.
    let create = "create_offboarding_system";
    let mut args = json!({"name":"Example system", "kind":"system"});
    let (failed, text) = call(&app, writer, create, args.clone()).await;
    assert!(failed && text.contains("idempotency_key"), "{text}");
    args["idempotency_key"] = json!("system-retry");
    let (a, b) = tokio::join!(
        call(&app, writer, create, args.clone()),
        call(&app, writer, create, args.clone()),
    );
    assert!(!a.0 && !b.0, "{a:?} {b:?}");
    let results = [a.1, b.1].map(|text| serde_json::from_str::<Value>(&text).unwrap());
    assert_eq!(
        results.iter().filter(|row| row["replayed"] == true).count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|row| row["system"]["id"].is_string())
            .count(),
        1
    );
    args["name"] = json!("Different system");
    let (failed, text) = call(&app, writer, create, args.clone()).await;
    assert!(failed && text.contains("idempotency_key_reused"), "{text}");

    // The live receipt blocks changed input for 30 days. Expiry permits
    // reuse before the sweeper runs, and the replacement has its own window.
    let expire = "UPDATE ai_assistant_write_receipts
        SET expires_at = statement_timestamp() - interval '1 minute'
        WHERE workspace_id = $1 AND expires_at BETWEEN
            statement_timestamp() + interval '719 hours' AND statement_timestamp() + interval '720 hours'";
    assert_eq!(
        sqlx::query(expire)
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap()
            .rows_affected(),
        1
    );
    let (failed, text) = call(&app, writer, create, args.clone()).await;
    assert!(!failed, "{text}");
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap()["system"]["name"],
        "Different system"
    );
    let (failed, text) = call(&app, writer, create, args).await;
    assert!(!failed, "{text}");
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap(),
        json!({"replayed":true})
    );
    assert_eq!(
        sqlx::query(expire)
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap()
            .rows_affected(),
        1
    );
    open_compliance_core::route_guard::record_writes::purge_expired(&pool)
        .await
        .unwrap();
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ai_assistant_write_receipts WHERE workspace_id=$1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining, 0);

    let person = json!({"idempotency_key":"person","display_name":"Example Person","email":"person@example.test"});
    let (failed, text) = call(&app, writer, "create_person", person).await;
    assert!(!failed, "{text}");
    let created: Value = serde_json::from_str(&text).unwrap();
    let person_id = &created["person"]["id"];
    assert_eq!(created["person"]["email"], "person@example.test");
    let (failed, text) = call(
        &app,
        writer,
        "create_policy_group",
        json!({"idempotency_key":"group","name":"Example team","person_ids":[person_id]}),
    )
    .await;
    assert!(!failed, "{text}");
    let group: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(group["group"]["members"][0]["email"], "person@example.test");
    let args = json!({"id":group["group"]["id"]});
    for (connection, personal) in [(key, false), (writer, true)] {
        let (failed, text) = call(&app, connection, "get_policy_group", args.clone()).await;
        assert!(!failed, "{text}");
        assert_eq!(text.contains("person@example.test"), personal);
        assert_eq!(text.contains("Example Person"), personal);
    }

    // Repeating a create with the same key uses the route's receipt. A second
    // workspace cannot see or edit that ID, even with the new grant.
    let input = json!({"question":"Who reviews changes?", "answer":"The service owner.", "idempotency_key":"example"});
    let (failed, text) = call(&app, writer, "create_questionnaire_answer", input.clone()).await;
    assert!(!failed, "{text}");
    let saved: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(saved["access"]["memberId"], "manager");
    let id = &saved["answer"]["id"];
    let (failed, text) = call(&app, writer, "create_questionnaire_answer", input).await;
    assert!(!failed, "{text}");
    assert_eq!(
        &serde_json::from_str::<Value>(&text).unwrap()["answer"]["id"],
        id
    );
    let other = access::random_token().unwrap();
    let outside = sign_in(
        &pool,
        &app,
        &other,
        "manager",
        Role::Operator,
        &[Preset::Administrator, Preset::ComplianceManager],
    )
    .await;
    assert_eq!(turn(&app, &outside, true).await.status, StatusCode::OK);
    let other_grant = record_grant(&app, &outside, "registers", true).await;
    let foreign = other_grant.body["value"].as_str().unwrap();
    // Browser calls still require an origin. MCP calls have no browser and
    // must reach the record checks through the same authenticated guard.
    let review = (chrono::Utc::now().date_naive() + chrono::Days::new(30)).to_string();
    let input =
        json!({"name":"Example inventory","review_due_on":review,"idempotency_key":"stock"});
    let (failed, text) = call(&app, writer, "create_asset", input.clone()).await;
    assert!(!failed, "{text}");
    let asset = serde_json::from_str::<Value>(&text).unwrap()["asset"]["id"].clone();
    let (failed, text) = call(&app, writer, "create_asset", input).await;
    assert!(!failed, "{text}");
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap()["asset"]["id"],
        asset
    );
    let update = json!({"asset_id":asset,"classification":[],"review_due_on":review,"description":"Tracked"});
    let (failed, text) = call(&app, writer, "update_asset", update.clone()).await;
    assert!(!failed, "{text}");
    let (failed, text) = call(
        &app,
        writer,
        "record_remediation_fix",
        json!({
            "idempotency_key":"fix","remediation_id":"9223372036854775807","document_id":"1","document_version":1
        }),
    )
    .await;
    assert!(failed && text.starts_with("Not found"), "{text}");
    for (tool, field, record, mut args) in [
        ("get_asset", "id", &asset, json!({})),
        ("update_asset", "asset_id", &asset, update),
        ("get_questionnaire_answer", "id", id, json!({})),
        (
            "update_questionnaire_answer",
            "questionnaire_answer_id",
            id,
            json!({"question":"Who reviews changes?", "answer":"Different", "revision":1}),
        ),
    ] {
        args[field] = record.clone();
        let result = call(&app, foreign, tool, args.clone()).await;
        assert!(
            result.0 && result.1.starts_with("Not found"),
            "{tool}: {result:?}"
        );
        args[field] = json!("9223372036854775807");
        assert_eq!(result, call(&app, foreign, tool, args).await);
    }
    let recorded: (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE kind <> 'ai_assistant_write_refused'),
                count(*) FILTER (WHERE kind = 'ai_assistant_write_refused')
         FROM access_events WHERE workspace_id=$1 AND member_id='manager'
           AND ai_assistant_tool='create_questionnaire_answer' AND api_token_id=$2",
    )
    .bind(&workspace)
    .bind(
        expanded.body["token"]["id"]
            .as_str()
            .unwrap()
            .parse::<i64>()
            .unwrap(),
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    // One refused workspace override, then the create and its matching retry.
    assert_eq!(recorded, (2, 1));

    // An expanded grant can edit an existing task but cannot overwrite a newer version.
    let mut task = json!({
        "title": "Review accounts",
        "owner_member_id": "manager",
        "due_on": (chrono::Utc::now().date_naive() + chrono::Days::new(14)).to_string(),
        "repeat": "none",
    });
    let (failed, text) = call(&app, &legacy, "create_task", {
        let mut args = task.clone();
        args["idempotency_key"] = json!("review-accounts");
        args
    })
    .await;
    assert!(!failed, "{text}");
    let saved: Value = serde_json::from_str(&text).unwrap();
    task["task_id"] = saved["id"].clone();
    task["expected_version"] = saved["version"].clone();
    task["title"] = json!("Review administrator accounts");
    let (failed, text) = call(&app, key, "update_task", task.clone()).await;
    assert!(!failed, "{text}");
    task["title"] = json!("Stale edit");
    let (failed, text) = call(&app, key, "update_task", task).await;
    assert!(failed && text.contains("revision_changed"), "{text}");
    let id = json!({"task_id": saved["id"]});
    let (failed, text) = call(&app, key, "get_task", id.clone()).await;
    assert!(!failed && text.contains("Review administrator accounts"));
    let (failed, text) = call(&app, key, "complete_task", id).await;
    assert!(!failed, "{text}");

    // Exercise the document routes as an extended assistant, without a browser session.
    // Only the metadata edit is exposed as an MCP tool.
    let assistant = Assistant::for_token(&ApiToken {
        workspace_id: workspace.clone(),
        id: expanded.body["token"]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap(),
        actor_id: "manager".to_owned(),
        creator: access::Member::new(
            &workspace,
            "manager",
            Role::Operator,
            &[Preset::ComplianceManager],
        ),
        service_account_id: None,
        name: "registers".to_owned(),
        scopes: vec![Scope::AiAssistant, Scope::AiAssistantWrite],
        allows_record_changes: true,
        allows_extended_records: true,
    })
    .unwrap();
    assert!(assistant.extended());
    let document: i64 = sqlx::query_scalar(
        "WITH doc AS (
            INSERT INTO evidence_documents
                (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
            VALUES ($1, 'Report', 'internal', 'manager', 'manager', 'report')
            RETURNING id
         )
         INSERT INTO evidence_document_versions
             (workspace_id, document_id, version, content_digest, size_bytes, content_type,
              file_name, uploaded_by_member_id, request_id)
         SELECT $1, id, 1, repeat('a', 64), 1024, 'application/pdf', 'report.pdf', 'manager', 'version'
         FROM doc RETURNING document_id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let publish = send(
        &app,
        Method::POST,
        "/api/trust-center/documents",
        Credentials::None,
        Some(json!({
            "workspaceId": workspace, "memberId": "manager",
            "documentId": document.to_string(), "requestId": "publish",
            "confirmNonPublicDisclosure": true
        })),
    );
    let published = assistant
        .clone()
        .changing("publish_trust_center_document", publish)
        .await;
    assert_eq!(published.status, StatusCode::CREATED, "{}", published.text);
    let publication = published.body["document"]["id"].as_str().unwrap();
    let (failed, text) = call(
        &app,
        writer,
        "update_trust_center_document",
        json!({
            "trust_center_document_id": publication,
            "public_title": "Revised report",
            "idempotency_key": "report-title"
        }),
    )
    .await;
    assert!(!failed, "{text}");
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap()["document"]["publicTitle"],
        "Revised report"
    );
    let withdrawn = assistant
        .changing(
            "withdraw_trust_center_document",
            send(
                &app,
                Method::POST,
                &format!("/api/trust-center/documents/{publication}/withdraw"),
                Credentials::None,
                Some(json!({"workspaceId": workspace, "memberId": "manager"})),
            ),
        )
        .await;
    assert_eq!(withdrawn.status, StatusCode::OK, "{}", withdrawn.text);
    assert_eq!(withdrawn.body["document"]["status"], "withdrawn");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn record_writes_hide_foreign_tasks_and_evidence_requests_as_missing() {
    let pool = database().await;
    let app = app(&pool, None);
    let presets = [Preset::Administrator, Preset::ComplianceManager];
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let manager = sign_in(&pool, &app, &workspace, "manager", Role::Operator, &presets).await;
    let outsider = sign_in(&pool, &app, &other, "manager", Role::Operator, &presets).await;
    for cookie in [&manager, &outsider] {
        assert_eq!(turn(&app, cookie, true).await.status, StatusCode::OK);
    }
    let owner_token = record_token(&app, &manager, "owner").await;
    let other_token = record_token(&app, &outsider, "other").await;
    let owner = owner_token.body["value"].as_str().unwrap();
    let writer = other_token.body["value"].as_str().unwrap();

    let due = (chrono::Utc::now().date_naive() + chrono::Days::new(14)).to_string();
    let mut task = json!({
        "title": "Review accounts", "owner_member_id": "manager", "due_on": due, "repeat": "none"
    });
    let (failed, text) = call(&app, owner, "create_task", {
        let mut args = task.clone();
        args["idempotency_key"] = json!("review-accounts");
        args
    })
    .await;
    assert!(!failed, "{text}");
    let saved: Value = serde_json::from_str(&text).unwrap();
    task["task_id"] = saved["id"].clone();
    task["expected_version"] = saved["version"].clone();
    task["title"] = json!("Foreign edit");

    let control = control_with_missing_evidence(&app, &manager, &workspace, "manager").await;
    let (failed, text) = call(
        &app,
        owner,
        "create_evidence_request",
        json!({
            "idempotency_key":"request", "control_id": control, "expected_revision": 1, "assignee_member_id": "manager",
            "due_on": due, "prompt": "Provide the access review."
        }),
    )
    .await;
    assert!(!failed, "{text}");
    let request: Value = serde_json::from_str(&text).unwrap();
    // The caller owns the parent, so the route must also scope the request ID.
    let local = control_with_missing_evidence(&app, &outsider, &other, "manager").await;
    let reassign = json!({
        "control_id": local, "evidence_request_id": request["request"]["id"],
        "assignee_member_id": "manager", "reason": "Foreign reassignment"
    });

    // MCP maps only an HTTP 404 to this result. Compare the complete message.
    for (tool, foreign, field) in [
        ("update_task", task, "task_id"),
        ("update_evidence_request", reassign, "evidence_request_id"),
    ] {
        let mut missing = foreign.clone();
        missing[field] = json!("9223372036854775807");
        let result = call(&app, writer, tool, foreign).await;
        assert!(
            result.0 && result.1.contains("Not found"),
            "{tool}: {result:?}"
        );
        assert_eq!(result, call(&app, writer, tool, missing).await, "{tool}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_assistant_changes_the_workspace_only_with_its_members_grant_and_as_that_member() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let manager = sign_in(
        &pool,
        &app,
        &workspace,
        "manager",
        Role::Operator,
        &[Preset::Administrator, Preset::ComplianceManager],
    )
    .await;
    let participant = sign_in(
        &pool,
        &app,
        &workspace,
        "participant",
        Role::Participant,
        &[],
    )
    .await;
    assert_eq!(turn(&app, &manager, true).await.status, StatusCode::OK);
    let comment = |body: &str| json!({"idempotency_key":body,"record_kind": "test", "record_id": RULE, "body": body});

    // A token made without the grant is offered no tool that changes the workspace, and its call
    // of one is recorded as refused without making a change.
    let (reader_id, reader) = token(&app, &manager, "reader").await;
    let names = tool_names(&app, &reader).await;
    assert!(names.iter().any(|name| name == "list_controls"));
    assert!(!names.iter().any(|name| name == "add_comment"), "{names:?}");
    let refused = rpc(
        &app,
        &reader,
        4,
        "tools/call",
        json!({"name": "add_comment", "arguments": comment("From a reader")}),
    )
    .await;
    assert_eq!(refused.status, StatusCode::OK, "{}", refused.text);
    assert_eq!(refused.body["error"]["code"], -32602, "{}", refused.text);
    assert!(
        events(&pool, &workspace, "ai_assistant_write")
            .await
            .is_empty()
    );
    let reader_refusal = (
        "manager".to_owned(),
        Some("add_comment".to_owned()),
        Some(reader_id.parse().unwrap()),
    );
    assert_eq!(
        events(&pool, &workspace, "ai_assistant_write_refused").await,
        std::slice::from_ref(&reader_refusal)
    );

    // A token the member allowed to change lists the reads and the changes.
    let (writer_id, writer) = changing_token(&app, &manager, "writer").await;
    let writer_id: i64 = writer_id.parse().unwrap();
    let names = tool_names(&app, &writer).await;
    for tool in [
        "list_controls",
        "add_comment",
        "resolve_comment_thread",
        "reopen_comment_thread",
    ] {
        assert!(names.iter().any(|name| name == tool), "{tool}: {names:?}");
    }

    // It comments as the member.
    let (failed, text) = call(
        &app,
        &writer,
        "add_comment",
        comment("Checked the failing runs."),
    )
    .await;
    assert!(!failed, "{text}");
    let added: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(added["author"]["id"], "manager");
    let thread = added["id"].as_str().unwrap().to_owned();

    // Fields the tool does not name, such as whose comment it is, never reach the route.
    let mut smuggled = comment("As someone else");
    smuggled["memberId"] = json!("participant");
    let (failed, text) = call(&app, &writer, "add_comment", smuggled).await;
    assert!(failed && text.contains("memberId"), "{text}");

    // It resolves the thread, which then takes no reply, and reopens it.
    let (failed, text) = call(
        &app,
        &writer,
        "resolve_comment_thread",
        json!({"comment_id": thread}),
    )
    .await;
    assert!(!failed, "{text}");
    let resolved: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(resolved["resolution"]["by"]["id"], "manager");
    // Resolving it again changes nothing and answers the thread as it stands; Activity still
    // records the call, so each call is recorded once.
    let (failed, text) = call(
        &app,
        &writer,
        "resolve_comment_thread",
        json!({"comment_id": thread}),
    )
    .await;
    assert!(!failed, "{text}");
    let again: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(again["resolution"], resolved["resolution"]);
    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND ai_assistant_tool = 'resolve_comment_thread'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(recorded, 2);
    let mut reply = comment("A reply");
    reply["reply_to_id"] = json!(thread);
    let (failed, text) = call(&app, &writer, "add_comment", reply.clone()).await;
    assert!(
        failed && text.contains("comment_thread_resolved") && text.contains("Nothing changed"),
        "{text}"
    );
    let (failed, text) = call(
        &app,
        &writer,
        "reopen_comment_thread",
        json!({"comment_id": thread}),
    )
    .await;
    assert!(!failed, "{text}");
    let (failed, text) = call(&app, &writer, "add_comment", reply).await;
    assert!(!failed, "{text}");

    // The grant changes nothing a role may do: a participant reads no test, so their assistant
    // cannot comment on one.
    let (participant_token, participants) = changing_token(&app, &participant, "participant").await;
    let (failed, text) = call(
        &app,
        &participants,
        "add_comment",
        comment("From a participant"),
    )
    .await;
    assert!(failed, "{text}");

    // Two comments, both the member's, each under its own request ID.
    let saved: Vec<(String, String)> = sqlx::query_as(
        "SELECT author_member_id, request_id FROM record_comments
         WHERE workspace_id = $1 ORDER BY id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(saved.len(), 2, "{saved:?}");
    assert!(
        saved
            .iter()
            .all(|(author, request)| author == "manager" && request.starts_with("mcp-"))
    );
    assert_ne!(saved[0].1, saved[1].1);

    // Activity records each change under the member as in the browser, and the event the route
    // recorded names the token and the tool. A call that changed nothing is recorded under the
    // token as a read, and a change the route refused apart from both.
    let marked = |tool: &str| ("manager".to_owned(), Some(tool.to_owned()), Some(writer_id));
    for (kind, made) in [
        (
            "record_comment_added",
            vec![marked("add_comment"), marked("add_comment")],
        ),
        (
            "record_comment_thread_resolved",
            vec![marked("resolve_comment_thread")],
        ),
        (
            "record_comment_thread_reopened",
            vec![marked("reopen_comment_thread")],
        ),
    ] {
        assert_eq!(events(&pool, &workspace, kind).await, made, "{kind}");
    }
    assert!(
        events(&pool, &workspace, "ai_assistant_write")
            .await
            .is_empty()
    );
    let refusals = events(&pool, &workspace, "ai_assistant_write_refused").await;
    assert_eq!(
        refusals,
        [
            reader_refusal,
            marked("add_comment"),
            (
                "manager".to_owned(),
                Some("add_comment".to_owned()),
                Some(writer_id)
            ),
            (
                "participant".to_owned(),
                Some("add_comment".to_owned()),
                Some(participant_token.parse().unwrap())
            ),
        ]
    );
    assert_eq!(
        events(&pool, &workspace, "ai_assistant_read").await,
        [marked("resolve_comment_thread")]
    );

    // A member whose role may make no change cannot allow one, and Settings says so; a grant from
    // a role the member no longer holds offers and makes no change.
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;
    for (cookie, may) in [(&manager, true), (&participant, true), (&tester, false)] {
        let read = send(
            &app,
            Method::GET,
            ACCESS,
            Credentials::Session(cookie),
            None,
        )
        .await;
        assert_eq!(read.body["mayAllowChanges"], may, "{}", read.text);
    }
    let refused = create_token_allowing(&app, &tester, "tester-writer", Some(true)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.text);
    let (_, testers) = token(&app, &tester, "tester-reader").await;
    assert!(
        !tool_names(&app, &testers)
            .await
            .iter()
            .any(|name| name == "add_comment")
    );
    // Inbox reads remain permitted after the demotion. Only the extended
    // projection should change, even though the token flags are unchanged.
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'participant', 'Example Participant')
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = EXCLUDED.display_name",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let extended = record_grant(&app, &participant, "before-demotion", true).await;
    let extended = extended.body["value"].as_str().unwrap();
    let (failed, text) = call(&app, extended, "list_inbox_items", json!({})).await;
    assert!(!failed, "{text}");
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap()["access"]["displayName"],
        "Example Participant"
    );
    sqlx::query(
        "UPDATE workspace_members SET role = 'tester'
         WHERE workspace_id = $1 AND member_id = 'participant'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        !tool_names(&app, &participants)
            .await
            .iter()
            .any(|name| name == "add_comment")
    );
    let (failed, text) = call(&app, extended, "list_inbox_items", json!({})).await;
    assert!(!failed, "{text}");
    let inbox = serde_json::from_str::<Value>(&text).unwrap();
    assert_eq!(inbox["access"]["memberId"], "participant");
    assert!(inbox["access"].get("displayName").is_none());
    let demoted = rpc(
        &app,
        &participants,
        5,
        "tools/call",
        json!({"name": "add_comment", "arguments": comment("After the role changed")}),
    )
    .await;
    assert_eq!(demoted.body["error"]["code"], -32602, "{}", demoted.text);
    assert_eq!(
        events(&pool, &workspace, "record_comment_added")
            .await
            .len(),
        2
    );
    assert_eq!(
        events(&pool, &workspace, "ai_assistant_write_refused")
            .await
            .len(),
        refusals.len() + 1
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_change_is_refused_without_the_grant_and_once_the_token_is_revoked() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let presets = [Preset::Administrator, Preset::ComplianceManager];
    let manager = sign_in(&pool, &app, &workspace, "manager", Role::Operator, &presets).await;
    assert_eq!(turn(&app, &manager, true).await.status, StatusCode::OK);
    let (writer_id, _) = changing_token(&app, &manager, "writer").await;
    let (reader_id, _) = token(&app, &manager, "reader").await;
    let assistant = |id: &str, scopes: Vec<Scope>| {
        Assistant::for_token(&ApiToken {
            allows_record_changes: false,
            allows_extended_records: false,
            workspace_id: workspace.clone(),
            id: id.parse().unwrap(),
            name: "test".to_owned(),
            service_account_id: None,
            actor_id: "manager".to_owned(),
            creator: access::Member::new(&workspace, "manager", Role::Operator, &presets),
            scopes,
        })
        .unwrap()
    };
    // The comment route as the MCP server sends it: no session, no browser origin.
    let comment = |request_id: &str| {
        Request::builder()
            .method(Method::POST)
            .uri("/api/comments")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "workspaceId": workspace,
                    "memberId": "manager",
                    "requestId": request_id,
                    "recordKind": "test",
                    "recordId": RULE,
                    "body": "From an assistant",
                })
                .to_string(),
            ))
            .unwrap()
    };
    let status = |response: axum::response::Response| response.status();

    let writer = assistant(
        &writer_id,
        vec![Scope::AiAssistant, Scope::AiAssistantWrite],
    );
    assert!(writer.allows_changes());
    // Reading, even a token allowed to change changes nothing.
    let read = writer
        .clone()
        .reading(app.clone().oneshot(comment("reading")))
        .await;
    assert_eq!(status(read.unwrap()), StatusCode::FORBIDDEN);
    // A token without the grant changes nothing, whatever it runs as.
    let reader = assistant(&reader_id, vec![Scope::AiAssistant]);
    assert!(!reader.allows_changes());
    let refused = reader
        .changing("add_comment", app.clone().oneshot(comment("no-grant")))
        .await;
    assert_eq!(status(refused.unwrap()), StatusCode::FORBIDDEN);
    // Without an assistant the request has no session and no origin.
    let nobody = app.clone().oneshot(comment("nobody")).await;
    assert_eq!(status(nobody.unwrap()), StatusCode::FORBIDDEN);
    // Changing, the token's member comments.
    let made = writer
        .clone()
        .changing("add_comment", app.clone().oneshot(comment("changing")))
        .await;
    assert_eq!(status(made.unwrap()), StatusCode::CREATED);

    // A grant the token's row does not hold is refused inside the route's transaction.
    let claimed = assistant(
        &reader_id,
        vec![Scope::AiAssistant, Scope::AiAssistantWrite],
    );
    let refused = claimed
        .changing("add_comment", app.clone().oneshot(comment("claimed")))
        .await;
    assert_eq!(status(refused.unwrap()), StatusCode::UNAUTHORIZED);
    // So is a change of a token revoked since its call proved it.
    let revoked = send(
        &app,
        Method::POST,
        &format!("{TOKENS}/{writer_id}/revoke"),
        Credentials::Session(&manager),
        None,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text);
    assert_eq!(revoked.body["token"]["allowsChanges"], true);
    let refused = writer
        .changing("add_comment", app.clone().oneshot(comment("revoked")))
        .await;
    assert_eq!(status(refused.unwrap()), StatusCode::UNAUTHORIZED);

    let made: i64 =
        sqlx::query_scalar("SELECT count(*) FROM record_comments WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(made, 1);
    assert_eq!(
        events(&pool, &workspace, "record_comment_added").await,
        [(
            "manager".to_owned(),
            Some("add_comment".to_owned()),
            Some(writer_id.parse::<i64>().unwrap())
        )]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_assistant_creates_a_task_only_for_a_member_who_manages_the_program() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let presets = [Preset::Administrator, Preset::ComplianceManager];
    let manager = sign_in(&pool, &app, &workspace, "manager", Role::Operator, &presets).await;
    let owner = sign_in(
        &pool,
        &app,
        &workspace,
        "owner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    assert_eq!(turn(&app, &manager, true).await.status, StatusCode::OK);
    let today = chrono::Utc::now().date_naive();
    let due_on = (today + chrono::Days::new(14)).to_string();
    let task = |title: &str| {
        json!({
            "idempotency_key":title,
            "title": title,
            "details": "Both keys.\nThen the runbook.",
            "owner_member_id": "owner",
            "due_on": due_on,
            "repeat": "quarterly",
        })
    };

    // Without the grant, no tool that changes the workspace is offered, and a call of one is
    // recorded as refused without making a change.
    let (reader_id, reader) = token(&app, &manager, "reader").await;
    let names = tool_names(&app, &reader).await;
    assert!(
        names.iter().any(|name| name == "list_comments"),
        "{names:?}"
    );
    for tool in ["create_task", "add_comment"] {
        assert!(!names.iter().any(|name| name == tool), "{tool}: {names:?}");
    }
    let refused = rpc(
        &app,
        &reader,
        4,
        "tools/call",
        json!({"name": "create_task", "arguments": task("From a reader")}),
    )
    .await;
    assert_eq!(refused.body["error"]["code"], -32602, "{}", refused.text);

    // A member who comments but does not manage the program is offered add_comment and not
    // create_task, and a call of it is refused the same way.
    let (owner_id, owners) = changing_token(&app, &owner, "owner-writer").await;
    let names = tool_names(&app, &owners).await;
    assert!(names.iter().any(|name| name == "add_comment"), "{names:?}");
    assert!(!names.iter().any(|name| name == "create_task"), "{names:?}");
    let refused = rpc(
        &app,
        &owners,
        5,
        "tools/call",
        json!({"name": "create_task", "arguments": task("From the owner")}),
    )
    .await;
    assert_eq!(refused.body["error"]["code"], -32602, "{}", refused.text);
    assert!(
        events(&pool, &workspace, "ai_assistant_write")
            .await
            .is_empty()
    );
    let rejected = [
        (
            "manager".to_owned(),
            Some("create_task".to_owned()),
            Some(reader_id.parse().unwrap()),
        ),
        (
            "owner".to_owned(),
            Some("create_task".to_owned()),
            Some(owner_id.parse().unwrap()),
        ),
    ];
    assert_eq!(
        events(&pool, &workspace, "ai_assistant_write_refused").await,
        rejected
    );

    // A program manager's connection with the grant creates the task as the member.
    let (writer_id, writer) = changing_token(&app, &manager, "writer").await;
    let writer_id: i64 = writer_id.parse().unwrap();
    let names = tool_names(&app, &writer).await;
    assert!(names.iter().any(|name| name == "create_task"), "{names:?}");
    let (failed, text) = call(&app, &writer, "create_task", task("Rotate the deploy keys")).await;
    assert!(!failed, "{text}");
    let created: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(created["createdBy"]["id"], "manager", "{text}");
    assert_eq!(created["owner"]["id"], "owner");
    assert_eq!(created["title"], "Rotate the deploy keys");
    assert_eq!(created["details"], "Both keys.\nThen the runbook.");
    assert_eq!(created["dueOn"], due_on);
    assert_eq!(created["repeat"], "quarterly");

    // Fields the tool does not name, such as who creates it, never reach the route, and the
    // route still refuses what it refuses in the browser.
    let mut smuggled = task("As the owner");
    smuggled["memberId"] = json!("owner");
    let (failed, text) = call(&app, &writer, "create_task", smuggled).await;
    assert!(failed && text.contains("memberId"), "{text}");
    let mut late = task("Already late");
    late["due_on"] = json!((today - chrono::Days::new(1)).to_string());
    let (failed, text) = call(&app, &writer, "create_task", late).await;
    assert!(
        failed && text.contains("invalid_due_date") && text.contains("Nothing changed"),
        "{text}"
    );

    // One task, the member's, under a request ID of its own.
    let saved: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT created_by, owner_member_id, request_id FROM ad_hoc_tasks WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(saved.len(), 1, "{saved:?}");
    assert_eq!(
        (saved[0].0.as_str(), saved[0].1.as_str()),
        ("manager", "owner")
    );
    assert!(saved[0].2.as_deref().unwrap().starts_with("mcp-"));

    // Activity records the task under the member as in the browser, naming the token and the
    // tool, and the call the route refused under the token apart from it.
    let call = (
        "manager".to_owned(),
        Some("create_task".to_owned()),
        Some(writer_id),
    );
    assert_eq!(
        events(&pool, &workspace, "ad_hoc_task_recorded").await,
        std::slice::from_ref(&call)
    );
    let [reader, owner] = rejected;
    assert_eq!(
        events(&pool, &workspace, "ai_assistant_write_refused").await,
        [reader, owner, call.clone(), call]
    );
    assert!(
        events(&pool, &workspace, "ai_assistant_write")
            .await
            .is_empty()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_assistant_reads_the_comment_threads_of_its_own_workspace_only() {
    let pool = database().await;
    let app = app(&pool, None);
    let presets = [Preset::Administrator, Preset::ComplianceManager];
    let workspace = access::random_token().unwrap();
    let manager = sign_in(&pool, &app, &workspace, "manager", Role::Operator, &presets).await;
    assert_eq!(turn(&app, &manager, true).await.status, StatusCode::OK);
    let (_, writer) = changing_token(&app, &manager, "writer").await;
    let control = control_with_missing_evidence(&app, &manager, &workspace, "manager").await;
    let mut opened = Vec::new();
    for (kind, id) in [("test", RULE), ("control", control.as_str())] {
        let (failed, text) = call(
            &app,
            &writer,
            "add_comment",
            json!({"idempotency_key":kind,"record_kind": kind, "record_id": id, "body": "Checked the failing runs."}),
        )
        .await;
        assert!(!failed, "{text}");
        opened.push(serde_json::from_str::<Value>(&text).unwrap()["id"].clone());
    }

    // The member's own assistant reads each thread, named by its opening comment.
    let (_, reader) = token(&app, &manager, "reader").await;
    let (failed, text) = call(
        &app,
        &reader,
        "list_comments",
        json!({"record_kind": "control", "record_id": control}),
    )
    .await;
    assert!(!failed, "{text}");
    let read: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(read["total"], 1, "{text}");
    assert_eq!(read["threads"][0]["comment"]["id"], opened[1], "{text}");
    assert_eq!(
        read["threads"][0]["comment"]["body"],
        "Checked the failing runs."
    );
    let (failed, text) = call(
        &app,
        &reader,
        "list_comments",
        json!({"record_kind": "test"}),
    )
    .await;
    assert!(failed && text.contains("record_id: required"), "{text}");

    // Another workspace's assistant reads none of it: its own test carries no thread, and the
    // control reads exactly as one that does not exist.
    let other = access::random_token().unwrap();
    let other_manager = sign_in(&pool, &app, &other, "manager", Role::Operator, &presets).await;
    assert_eq!(
        turn(&app, &other_manager, true).await.status,
        StatusCode::OK
    );
    let (_, others) = token(&app, &other_manager, "reader").await;
    let (failed, text) = call(
        &app,
        &others,
        "list_comments",
        json!({"record_kind": "test", "record_id": RULE}),
    )
    .await;
    assert!(!failed, "{text}");
    let read: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(read["total"], 0, "{text}");
    assert_eq!(read["threads"], json!([]), "{text}");
    let (failed, foreign) = call(
        &app,
        &others,
        "list_comments",
        json!({"record_kind": "control", "record_id": control}),
    )
    .await;
    let (_, missing) = call(
        &app,
        &others,
        "list_comments",
        json!({"record_kind": "control", "record_id": "999999999"}),
    )
    .await;
    assert!(failed && foreign.contains("Not found"), "{foreign}");
    assert_eq!(foreign, missing);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspaces_record_answers_a_change_exactly_like_a_missing_one() {
    let pool = database().await;
    let app = app(&pool, None);
    let presets = [Preset::Administrator, Preset::ComplianceManager];
    let workspace = access::random_token().unwrap();
    let manager = sign_in(&pool, &app, &workspace, "manager", Role::Operator, &presets).await;
    assert_eq!(turn(&app, &manager, true).await.status, StatusCode::OK);
    let (_, writer) = changing_token(&app, &manager, "writer").await;
    let control = control_with_missing_evidence(&app, &manager, &workspace, "manager").await;
    let (failed, text) = call(
        &app,
        &writer,
        "add_comment",
        json!({"idempotency_key":"note","record_kind": "control", "record_id": control, "body": "Checked the runs."}),
    )
    .await;
    assert!(!failed, "{text}");
    let thread = serde_json::from_str::<Value>(&text).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let other = access::random_token().unwrap();
    let other_manager = sign_in(&pool, &app, &other, "manager", Role::Operator, &presets).await;
    assert_eq!(
        turn(&app, &other_manager, true).await.status,
        StatusCode::OK
    );
    let (others_id, others) = changing_token(&app, &other_manager, "writer").await;
    let comment = |record_id: &str| json!({"idempotency_key":record_id,"record_kind": "control", "record_id": record_id, "body": "From elsewhere"});

    // Through the MCP server, a comment on the other workspace's control and the resolution of its
    // thread answer exactly as for a control and a comment that do not exist.
    for (tool, foreign, missing) in [
        (
            "add_comment",
            comment(control.as_str()),
            comment("999999999"),
        ),
        (
            "resolve_comment_thread",
            json!({"comment_id": thread}),
            json!({"comment_id": "999999999"}),
        ),
    ] {
        let (failed, foreign) = call(&app, &others, tool, foreign).await;
        let (_, missing) = call(&app, &others, tool, missing).await;
        assert!(failed && foreign.contains("Not found"), "{tool}: {foreign}");
        assert_eq!(foreign, missing, "{tool}");
    }

    // The routes the tools send to answer 404 with the same body for both.
    let assistant = Assistant::for_token(&ApiToken {
        allows_record_changes: false,
        allows_extended_records: false,
        workspace_id: other.clone(),
        id: others_id.parse().unwrap(),
        name: "writer".to_owned(),
        service_account_id: None,
        actor_id: "manager".to_owned(),
        creator: access::Member::new(&other, "manager", Role::Operator, &presets),
        scopes: vec![Scope::AiAssistant, Scope::AiAssistantWrite],
    })
    .unwrap();
    let routed = |path: String, body: Value| {
        let (app, assistant) = (app.clone(), assistant.clone());
        async move {
            let request = Request::post(path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = assistant
                .changing("add_comment", app.oneshot(request))
                .await
                .unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, body)
        }
    };
    let new_comment = |record_id: &str, request_id: &str| {
        json!({
            "workspaceId": other, "memberId": "manager", "requestId": request_id,
            "recordKind": "control", "recordId": record_id, "body": "From elsewhere",
        })
    };
    let binding = json!({"workspaceId": other, "memberId": "manager"});
    for (foreign, missing) in [
        (
            routed(
                "/api/comments".to_owned(),
                new_comment(control.as_str(), "foreign"),
            )
            .await,
            routed(
                "/api/comments".to_owned(),
                new_comment("999999999", "missing"),
            )
            .await,
        ),
        (
            routed(format!("/api/comments/{thread}/resolve"), binding.clone()).await,
            routed(
                "/api/comments/999999999/resolve".to_owned(),
                binding.clone(),
            )
            .await,
        ),
    ] {
        assert_eq!(foreign.0, StatusCode::NOT_FOUND);
        assert_eq!(foreign, missing);
    }

    // Nothing changed in either workspace.
    let comments: Vec<(String, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
        "SELECT workspace_id, resolved_at FROM record_comments
         WHERE workspace_id = $1 OR workspace_id = $2",
    )
    .bind(&workspace)
    .bind(&other)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(comments, [(workspace, None)]);
}

/// The member, tool and token the newest `kind` event of `workspace` names, and whether the
/// transaction that recorded it also wrote the newest row of `table`, the change it records.
async fn newest(
    pool: &PgPool,
    workspace: &str,
    kind: &str,
    table: &'static str,
) -> (String, Option<String>, Option<i64>, bool) {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT e.member_id, e.ai_assistant_tool, e.api_token_id,
                COALESCE(e.xmin = (SELECT r.xmin FROM {table} r WHERE r.workspace_id = e.workspace_id
                                   ORDER BY r.id DESC LIMIT 1), false)
         FROM access_events e
         WHERE e.workspace_id = $1 AND e.kind = $2
         ORDER BY e.id DESC LIMIT 1"
    )))
    .bind(workspace)
    .bind(kind)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_assistants_change_and_its_mark_commit_together_or_not_at_all() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let presets = [Preset::Administrator, Preset::ComplianceManager];
    let manager = sign_in(&pool, &app, &workspace, "manager", Role::Operator, &presets).await;
    assert_eq!(turn(&app, &manager, true).await.status, StatusCode::OK);
    let (writer_id, _) = changing_token(&app, &manager, "writer").await;
    let writer_id: i64 = writer_id.parse().unwrap();
    let writer = Assistant::for_token(&ApiToken {
        allows_record_changes: false,
        allows_extended_records: false,
        workspace_id: workspace.clone(),
        id: writer_id,
        name: "writer".to_owned(),
        service_account_id: None,
        actor_id: "manager".to_owned(),
        creator: access::Member::new(&workspace, "manager", Role::Operator, &presets),
        scopes: vec![Scope::AiAssistant, Scope::AiAssistantWrite],
    })
    .unwrap();
    let due_on = (chrono::Utc::now().date_naive() + chrono::Days::new(14)).to_string();
    // The comment and task routes' bodies, as the browser and the MCP server send them.
    let comment = |request_id: &str| {
        json!({
            "workspaceId": workspace, "memberId": "manager", "requestId": request_id,
            "recordKind": "test", "recordId": RULE, "body": "Checked the failing runs.",
        })
    };
    let task = |request_id: &str| {
        json!({
            "workspaceId": workspace, "memberId": "manager", "requestId": request_id,
            "title": "Rotate the deploy keys", "ownerMemberId": "manager", "dueOn": due_on,
            "repeat": "none",
        })
    };
    // The changes go through a pool of one connection, so each runs on the connection the one
    // before it used: the browser's change after the assistant's runs where the mark was set.
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let single = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(crate::test_support::test_connect_options(&url))
        .await
        .unwrap();
    let backend = || {
        let single = single.clone();
        async move {
            sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
                .fetch_one(&single)
                .await
                .unwrap()
        }
    };
    let connection = backend().await;
    let one = crate::api_tokens::tests::app(&single, None);
    let browser = |path: &'static str, body: Value| {
        let (app, manager) = (one.clone(), manager.clone());
        async move {
            send(
                &app,
                Method::POST,
                path,
                Credentials::Session(&manager),
                Some(body),
            )
            .await
            .status
        }
    };
    let assistant = |tool: &'static str, path: &'static str, body: Value| {
        let (app, writer) = (one.clone(), writer.clone());
        async move {
            let request = Request::post(path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            writer
                .changing(tool, app.oneshot(request))
                .await
                .unwrap()
                .status()
        }
    };
    let by_browser = ("manager".to_owned(), None, None, true);
    let by = |tool: &str| {
        (
            "manager".to_owned(),
            Some(tool.to_owned()),
            Some(writer_id),
            true,
        )
    };

    // In the browser the route's event names no token; an assistant's change the route records in
    // the same transaction as the change, naming the token and the tool. The mark ends with that
    // transaction: the browser's next change names no token again.
    let requests = ["browser", "assistant", "browser-again"];
    for (tool, path, kind, table, [first, through_assistant, again]) in [
        (
            "add_comment",
            "/api/comments",
            "record_comment_added",
            "record_comments",
            requests.map(comment),
        ),
        (
            "create_task",
            "/api/work-items/ad-hoc",
            "ad_hoc_task_recorded",
            "ad_hoc_tasks",
            requests.map(task),
        ),
    ] {
        assert_eq!(browser(path, first).await, StatusCode::CREATED);
        assert_eq!(newest(&pool, &workspace, kind, table).await, by_browser);
        assert_eq!(
            assistant(tool, path, through_assistant).await,
            StatusCode::CREATED
        );
        assert_eq!(newest(&pool, &workspace, kind, table).await, by(tool));
        assert_eq!(browser(path, again).await, StatusCode::CREATED);
        assert_eq!(newest(&pool, &workspace, kind, table).await, by_browser);
    }
    assert_eq!(backend().await, connection);

    // Activity shows the assistant's changes under the member, naming the token and the tool.
    let read = send(
        &app,
        Method::GET,
        "/api/workspace/activity",
        Credentials::Session(&manager),
        None,
    )
    .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.text);
    let shown: Vec<Value> = read.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| {
            event["kind"] == "record_comment_added" || event["kind"] == "ad_hoc_task_recorded"
        })
        .map(|event| {
            json!([
                event["kind"],
                event["memberId"],
                event["apiTokenName"],
                event["aiAssistantTool"]
            ])
        })
        .collect();
    let in_browser = |kind: &str| json!([kind, "manager", null, null]);
    assert_eq!(
        shown,
        [
            in_browser("ad_hoc_task_recorded"),
            json!([
                "ad_hoc_task_recorded",
                "manager",
                "Claude Desktop",
                "create_task"
            ]),
            in_browser("ad_hoc_task_recorded"),
            in_browser("record_comment_added"),
            json!([
                "record_comment_added",
                "manager",
                "Claude Desktop",
                "add_comment"
            ]),
            in_browser("record_comment_added"),
        ],
        "{}",
        read.text
    );

    // When the mark cannot be recorded, here a tool name Activity refuses, the route's transaction
    // fails: neither the change nor any event of it is kept.
    let counts = || {
        let pool = pool.clone();
        let workspace = workspace.clone();
        async move {
            sqlx::query_as::<_, (i64, i64, i64)>(
                "SELECT (SELECT count(*) FROM record_comments WHERE workspace_id = $1),
                        (SELECT count(*) FROM ad_hoc_tasks WHERE workspace_id = $1),
                        (SELECT count(*) FROM access_events WHERE workspace_id = $1)",
            )
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let before = counts().await;
    assert_eq!((before.0, before.1), (3, 3));
    for (path, body) in [
        ("/api/comments", comment("unmarked")),
        ("/api/work-items/ad-hoc", task("unmarked")),
    ] {
        let status = assistant("Not a tool", path, body).await;
        assert!(status.is_server_error(), "{path}: {status}");
    }
    assert_eq!(counts().await, before);
}
