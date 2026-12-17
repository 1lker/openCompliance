//! Router-driven tests of AI assistant access and the MCP server.

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    access::{self, Role, assistant::Assistant},
    api_tokens::tests::{Answer, Credentials, app, database, send},
    capabilities::Preset,
};
use open_compliance_core::api_tokens::{ApiToken, Scope};

const ACCESS: &str = "/api/ai-assistant";
const TOKENS: &str = "/api/ai-assistant/tokens";
const MCP: &str = "/api/v1/mcp";

async fn sign_in(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .bind(presets)
    .execute(pool)
    .await
    .unwrap();
    let answer = send(
        app,
        Method::POST,
        "/api/session",
        Credentials::None,
        Some(json!({ "code": code })),
    )
    .await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.text);
    answer.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn turn(app: &Router, cookie: &str, enabled: bool) -> Answer {
    send(
        app,
        Method::PUT,
        ACCESS,
        Credentials::Session(cookie),
        Some(json!({ "enabled": enabled })),
    )
    .await
}

async fn create_token(app: &Router, cookie: &str, request_id: &str) -> Answer {
    create_token_allowing(app, cookie, request_id, None).await
}

/// Creates an AI assistant token, sending `allowChanges` when it is given.
async fn create_token_allowing(
    app: &Router,
    cookie: &str,
    request_id: &str,
    allow_changes: Option<bool>,
) -> Answer {
    let read = send(app, Method::GET, ACCESS, Credentials::Session(cookie), None).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.text);
    let mut body = json!({
        "requestId": request_id,
        "name": "Claude Desktop",
        "expiresOn": read.body["expiry"]["defaultExpiresOn"],
    });
    if let Some(allow_changes) = allow_changes {
        body["allowChanges"] = json!(allow_changes);
    }
    send(
        app,
        Method::POST,
        TOKENS,
        Credentials::Session(cookie),
        Some(body),
    )
    .await
}

async fn token(app: &Router, cookie: &str, request_id: &str) -> (String, String) {
    let created = create_token(app, cookie, request_id).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text);
    assert_eq!(created.body["token"]["scopes"], json!(["ai_assistant"]));
    assert_eq!(created.body["token"]["allowsChanges"], false);
    (
        created.body["token"]["id"].as_str().unwrap().to_owned(),
        created.body["value"].as_str().unwrap().to_owned(),
    )
}

async fn rpc(app: &Router, value: &str, id: i64, method: &str, params: Value) -> Answer {
    send(
        app,
        Method::POST,
        MCP,
        Credentials::Token(value),
        Some(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})),
    )
    .await
}

/// Calls a tool; whether it answered with an error, and its text.
async fn call(app: &Router, value: &str, tool: &str, arguments: Value) -> (bool, String) {
    let answer = rpc(
        app,
        value,
        7,
        "tools/call",
        json!({"name": tool, "arguments": arguments}),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    let result = &answer.body["result"];
    (
        result["isError"].as_bool().unwrap(),
        result["content"][0]["text"].as_str().unwrap().to_owned(),
    )
}

async fn reads_recorded(pool: &PgPool, workspace: &str) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT member_id, ai_assistant_tool FROM access_events
         WHERE workspace_id = $1 AND kind = 'ai_assistant_read' ORDER BY id",
    )
    .bind(workspace)
    .fetch_all(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_mcp_server_refuses_every_call_while_it_is_off() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator, Preset::ComplianceManager],
    )
    .await;
    let manager = sign_in(
        &pool,
        &app,
        &workspace,
        "manager",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    // It starts off, and no token can be made while it is.
    let read = send(
        &app,
        Method::GET,
        ACCESS,
        Credentials::Session(&manager),
        None,
    )
    .await;
    assert_eq!(read.body["enabled"], false);
    assert_eq!(read.body["serverPath"], MCP);
    let refused = create_token(&app, &manager, "while-off").await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.error(), "ai_assistant_access_off");

    // Only an administrator turns it on.
    assert_eq!(
        turn(&app, &manager, true).await.status,
        StatusCode::FORBIDDEN
    );
    let on = turn(&app, &admin, true).await;
    assert_eq!(on.status, StatusCode::OK, "{}", on.text);
    assert_eq!(on.body["enabled"], true);
    assert_eq!(on.body["changedBy"]["id"], "admin");
    let (_, value) = token(&app, &manager, "first").await;
    let initialized = rpc(
        &app,
        &value,
        1,
        "initialize",
        json!({"protocolVersion": "2025-06-18"}),
    )
    .await;
    assert_eq!(initialized.status, StatusCode::OK, "{}", initialized.text);
    assert_eq!(initialized.body["result"]["protocolVersion"], "2025-06-18");

    // Off again, every call is refused, the protocol's and the tools' alike.
    assert_eq!(turn(&app, &admin, false).await.status, StatusCode::OK);
    for method in ["initialize", "tools/list", "tools/call", "ping"] {
        let answer = rpc(&app, &value, 2, method, json!({"name": "list_controls"})).await;
        assert_eq!(
            answer.status,
            StatusCode::FORBIDDEN,
            "{method}: {}",
            answer.text
        );
        assert_eq!(answer.error(), "ai_assistant_access_off");
    }
    assert!(reads_recorded(&pool, &workspace).await.is_empty());

    // Turning it on and off is recorded once per change.
    turn(&app, &admin, false).await;
    let changes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'ai_assistant_access_changed'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(changes, 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_assistant_reads_what_its_member_reads_and_every_call_is_recorded() {
    let pool = database().await;
    let app = app(
        &pool,
        Some(open_compliance_core::api_tokens::Settings {
            requests_per_minute: 500,
            ..Default::default()
        }),
    );
    let workspace = access::random_token().unwrap();
    let admin = sign_in(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let manager = sign_in(
        &pool,
        &app,
        &workspace,
        "manager",
        Role::Operator,
        &[Preset::ComplianceManager],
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
    assert_eq!(turn(&app, &admin, true).await.status, StatusCode::OK);
    let (_, managers) = token(&app, &manager, "manager").await;
    let (participant_token, participants) = token(&app, &participant, "participant").await;

    let listed = rpc(&app, &managers, 3, "tools/list", json!({})).await;
    let tools = listed.body["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|tool| tool["name"] == "list_controls"));
    assert!(
        tools
            .iter()
            .all(|tool| tool["annotations"]["readOnlyHint"] == true)
    );

    // The program manager reads the registers and the check results.
    let (failed, text) = call(&app, &managers, "list_controls", json!({})).await;
    assert!(!failed, "{text}");
    assert!(serde_json::from_str::<Value>(&text).is_ok(), "{text}");
    let (failed, text) = call(&app, &managers, "list_risks", json!({"status": "open"})).await;
    assert!(!failed, "{text}");
    let (failed, text) = call(&app, &managers, "my_work", json!({"scope": "everyone"})).await;
    assert!(!failed, "{text}");

    // A participant's assistant reads only the participant's own work, and no register.
    let (failed, text) = call(&app, &participants, "my_work", json!({})).await;
    assert!(!failed, "{text}");
    for (tool, arguments) in [
        ("my_work", json!({"scope": "everyone"})),
        ("list_controls", json!({})),
        ("list_risks", json!({})),
        ("list_policies", json!({})),
        ("list_vendors", json!({})),
        ("list_incidents", json!({})),
        ("list_vulnerabilities", json!({})),
        ("list_frameworks", json!({})),
        ("needs_attention", json!({})),
    ] {
        let (failed, text) = call(&app, &participants, tool, arguments).await;
        assert!(failed, "{tool} answered a participant: {text}");
    }

    // Arguments a tool does not name never reach the route, and an unknown tool is refused.
    let (failed, text) = call(
        &app,
        &managers,
        "list_controls",
        json!({"owner": "x", "sort": "worst"}),
    )
    .await;
    assert!(failed && text.contains("sort"), "{text}");
    let unknown = rpc(
        &app,
        &managers,
        4,
        "tools/call",
        json!({"name": "delete_controls"}),
    )
    .await;
    assert_eq!(unknown.body["error"]["code"], -32602);

    // Every tool call is recorded under the token's member; protocol messages are not.
    let recorded = reads_recorded(&pool, &workspace).await;
    assert_eq!(recorded.len(), 13, "{recorded:?}");
    assert_eq!(
        recorded[0],
        ("manager".to_owned(), "list_controls".to_owned())
    );
    assert!(
        recorded[3..13]
            .iter()
            .all(|(member, _)| member == "participant")
    );

    // A member revokes only their own token; a revoked token is refused.
    let path = format!("{TOKENS}/{participant_token}/revoke");
    let foreign = send(
        &app,
        Method::POST,
        &path,
        Credentials::Session(&manager),
        None,
    )
    .await;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND);
    let revoked = send(
        &app,
        Method::POST,
        &path,
        Credentials::Session(&participant),
        None,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text);
    assert_eq!(revoked.body["token"]["state"], "revoked");
    let refused = rpc(&app, &participants, 5, "ping", json!({})).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refused.error(), "api_token_revoked");

    // The member's own list shows only their tokens; the administrators' register shows them all.
    let own = send(
        &app,
        Method::GET,
        ACCESS,
        Credentials::Session(&manager),
        None,
    )
    .await;
    assert_eq!(own.body["tokens"].as_array().unwrap().len(), 1);
    let register = send(
        &app,
        Method::GET,
        "/api/api-tokens",
        Credentials::Session(&admin),
        None,
    )
    .await;
    assert_eq!(register.body["tokens"].as_array().unwrap().len(), 2);

    let (_, participants) = token(&app, &participant, "registers").await;
    // Each new read must still go through the browser guard. Participants can read
    // changes and testers can read findings, so use the opposite role in those rows.
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;
    let (_, testers) = token(&app, &tester, "tester").await;
    let (_, admins) = token(&app, &admin, "admin").await;
    let other = access::random_token().unwrap();
    let outsider = sign_in(
        &pool,
        &app,
        &other,
        "outsider",
        Role::Operator,
        &[Preset::Administrator, Preset::ComplianceManager],
    )
    .await;
    assert_eq!(turn(&app, &outsider, true).await.status, StatusCode::OK);
    let (_, outsiders) = token(&app, &outsider, "other").await;
    let mut failures = Vec::new();
    #[rustfmt::skip]
    let reads = [
        ("list_assets", json!({}), &participants, &managers),
        ("get_asset", json!({"id": "987654321"}), &participants, &managers),
        ("list_changes", json!({}), &testers, &managers),
        ("get_change", json!({"id": "987654321"}), &testers, &managers),
        ("list_findings", json!({}), &participants, &managers),
        ("get_finding", json!({"id": "987654321"}), &participants, &managers),
        ("list_internal_audits", json!({}), &participants, &managers),
        ("get_internal_audit", json!({"id": "987654321"}), &participants, &managers),
        ("list_management_reviews", json!({}), &participants, &managers),
        ("get_management_review", json!({"id": "987654321"}), &participants, &managers),
        ("list_processing_activities", json!({}), &participants, &managers),
        ("get_processing_activity", json!({"id": "987654321"}), &participants, &managers),
        ("list_data_subject_requests", json!({}), &participants, &managers),
        ("get_data_subject_request", json!({"id": "987654321"}), &participants, &managers),
        ("list_questionnaires", json!({}), &participants, &managers),
        ("get_questionnaire", json!({"id": "987654321"}), &participants, &managers),
        ("list_remediations", json!({}), &participants, &managers),
        ("get_remediation", json!({"id": "987654321"}), &participants, &managers),
        ("list_offboardings", json!({}), &participants, &managers),
        ("get_offboarding", json!({"id": "987654321"}), &participants, &managers),
        ("list_scope_entries", json!({}), &participants, &managers),
        ("get_scope_entry", json!({"id": "987654321"}), &participants, &managers),
        ("list_applicability_statements", json!({}), &participants, &managers),
        ("get_applicability_statement", json!({"id": "987654321"}), &participants, &managers),
        ("list_risk_snapshots", json!({}), &participants, &managers),
        ("get_risk_snapshot", json!({"id": "987654321"}), &participants, &managers),
        ("list_hipaa_assessments", json!({}), &participants, &managers),
        ("get_hipaa_assessment", json!({"id": "987654321"}), &participants, &managers),
        ("list_soa_versions", json!({}), &participants, &managers),
        ("get_soa_version", json!({"id": "987654321"}), &participants, &managers),
        ("list_restore_drills", json!({}), &participants, &admins),
        ("get_restore_drill", json!({"id": "987654321"}), &participants, &admins),
        ("list_custom_rules", json!({}), &participants, &managers),
        ("get_custom_rule", json!({"id": "987654321"}), &participants, &managers),
        ("list_prowler_scans", json!({}), &participants, &managers),
        ("get_prowler_scan", json!({"id": "987654321"}), &participants, &managers),
        ("list_audit_request_lists", json!({}), &participants, &managers),
        ("get_audit_request_list", json!({"id": "987654321"}), &participants, &managers),
        ("list_trainings", json!({}), &participants, &managers),
        ("get_training", json!({"id": "987654321"}), &participants, &managers),
        ("get_evidence_document", json!({"id": "987654321"}), &participants, &managers),
        ("list_people", json!({}), &participants, &managers),
        ("get_person", json!({"id": "987654321"}), &participants, &managers),
        ("list_devices", json!({}), &participants, &managers),
        ("get_device", json!({"id": "987654321", "provider": "intune"}), &participants, &managers),
        ("list_incident_follow_ups", json!({}), &participants, &managers),
        ("get_incident_follow_up", json!({"id": "987654321"}), &participants, &managers),
        ("list_questionnaire_answers", json!({}), &participants, &managers),
        ("get_questionnaire_answer", json!({"id": "987654321"}), &participants, &managers),
        ("list_trust_center_documents", json!({}), &participants, &managers),
        ("get_trust_center_document", json!({"id": "987654321"}), &participants, &managers),
        ("list_trust_center_updates", json!({}), &participants, &managers),
        ("get_trust_center_update", json!({"id": "987654321"}), &participants, &managers),
        ("list_trust_center_access_requests", json!({}), &participants, &managers),
        ("get_trust_center_access_request", json!({"id": "987654321"}), &participants, &managers),
        ("list_security_objectives", json!({}), &participants, &managers),
        ("get_security_objective", json!({"id": "987654321"}), &participants, &managers),
        ("list_responsibilities", json!({}), &participants, &managers),
        ("get_responsibility", json!({"id": "987654321"}), &participants, &managers),
        ("list_legal_holds", json!({}), &participants, &managers),
        ("get_legal_hold", json!({"id": "987654321"}), &participants, &managers),
        ("list_change_systems", json!({}), &testers, &managers),
        ("get_change_system", json!({"id": "987654321"}), &testers, &managers),
        ("list_policy_groups", json!({}), &participants, &managers),
        ("get_policy_group", json!({"id": "987654321"}), &participants, &managers),
        ("list_custom_roles", json!({}), &participants, &admins),
        ("get_custom_role", json!({"id": "987654321"}), &participants, &admins),
        ("list_offboarding_systems", json!({}), &participants, &managers),
        ("get_offboarding_system", json!({"id": "987654321"}), &participants, &managers),
        ("list_exceptions", json!({}), &participants, &managers),
        ("get_exception", json!({"id": "987654321"}), &participants, &managers),
        ("list_obligations", json!({}), &participants, &managers),
        ("get_obligation", json!({"id": "987654321"}), &participants, &managers),
        ("list_ai_systems", json!({}), &participants, &managers),
        ("get_ai_system", json!({"id": "987654321"}), &participants, &managers),
        ("list_isms_records", json!({"kind": "context"}), &participants, &managers),
        ("get_isms_record", json!({"id": "987654321", "kind": "context"}), &participants, &managers),
        ("list_audit_requests", json!({"audit_id": "987654321"}), &participants, &managers),
        ("get_audit_request", json!({"audit_id": "987654321", "id": "987654321"}), &participants, &managers),
        ("list_audit_populations", json!({"audit_id": "987654321"}), &participants, &managers),
        ("get_audit_population", json!({"audit_id": "987654321", "id": "987654321"}), &participants, &managers),
        ("list_audit_follow_ups", json!({"audit_id": "987654321"}), &participants, &managers),
        ("get_audit_follow_up", json!({"audit_id": "987654321", "id": "987654321"}), &participants, &managers),
        ("list_dpias", json!({"activity_id": "987654321"}), &participants, &managers),
        ("get_dpia", json!({"activity_id": "987654321", "id": "987654321"}), &participants, &managers),
        ("list_dpia_screenings", json!({"activity_id": "987654321"}), &participants, &managers),
        ("get_dpia_screening", json!({"activity_id": "987654321", "id": "987654321"}), &participants, &managers),
        ("list_transfer_assessments", json!({"vendor_id": "987654321"}), &participants, &managers),
        ("get_transfer_assessment", json!({"vendor_id": "987654321", "id": "987654321"}), &participants, &managers),
        ("list_risk_treatment_items", json!({"risk_id": "987654321"}), &participants, &managers),
        ("get_risk_treatment_item", json!({"risk_id": "987654321", "id": "987654321"}), &participants, &managers),
        ("list_members", json!({}), &participants, &admins),
        ("get_member", json!({"id": "987654321"}), &participants, &admins),
        ("list_activity_events", json!({}), &participants, &admins),
        ("get_activity_event", json!({"id": "987654321"}), &participants, &admins),
        ("list_planned_audits", json!({}), &participants, &managers),
        ("get_planned_audit", json!({"id": "987654321"}), &participants, &managers),
        ("list_audit_phases", json!({"audit_id": "987654321"}), &participants, &managers),
        ("get_audit_phase", json!({"audit_id": "987654321", "id": "987654321"}), &participants, &managers),
        ("list_manual_evidence", json!({"control_id": "987654321"}), &participants, &managers),
        ("get_manual_evidence", json!({"control_id": "987654321", "id": "987654321"}), &participants, &managers),
        ("list_control_reviews", json!({"control_id": "987654321"}), &participants, &managers),
        ("get_control_review", json!({"control_id": "987654321", "id": "987654321"}), &participants, &managers),
        ("list_policy_rounds", json!({"policy_id": "987654321"}), &participants, &managers),
        ("get_policy_round", json!({"policy_id": "987654321", "id": "987654321"}), &participants, &managers),
        ("list_prowler_findings", json!({"scan_id": "987654321"}), &participants, &managers),
        ("get_prowler_finding", json!({"scan_id": "987654321", "id": "987654321"}), &participants, &managers),
        ("list_message_templates", json!({}), &participants, &admins),
        ("get_message_template", json!({"id": "987654321"}), &participants, &admins),
        ("list_policy_exclusions", json!({}), &participants, &managers),
        ("get_policy_exclusion", json!({"id": "987654321"}), &participants, &managers),
        ("list_policy_templates", json!({}), &participants, &managers),
        ("get_policy_template", json!({"id": "987654321"}), &participants, &managers),
        ("list_cookie_observations", json!({}), &participants, &managers),
        ("get_cookie_observation", json!({"id": "987654321"}), &participants, &managers),
        ("list_audit_exports", json!({"audit_id": "987654321"}), &participants, &managers),
        ("get_audit_export", json!({"audit_id": "987654321", "id": "987654321"}), &participants, &managers),
    ];
    for (name, args, denied, allowed) in reads {
        let mut redirected = args.clone();
        redirected["workspace_id"] = json!(other);
        let (failed, text) = call(&app, allowed, name, redirected).await;
        assert!(failed && text.contains("not an argument"), "{name}: {text}");
        let (failed, text) = call(&app, denied, name, args.clone()).await;
        if !failed || !text.contains("role") || !text.contains("Nothing was read") {
            failures.push(format!("{name} wrong role: {text}"));
        }
        let scoped = args
            .as_object()
            .unwrap()
            .keys()
            .any(|key| key.ends_with("id"));
        let (failed, text) = call(&app, allowed, name, args.clone()).await;
        let (foreign_failed, foreign) = call(&app, &outsiders, name, args).await;
        if scoped {
            if !failed || !text.starts_with("Not found") || !foreign_failed || text != foreign {
                failures.push(format!("{name} missing or foreign: {text} / {foreign}"));
            }
        } else if failed || foreign_failed || text.contains(&other) || foreign.contains(&workspace)
        {
            failures.push(format!("{name} workspace scope: {text} / {foreign}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    // These routes admit every signed-in role. Reject an unauthenticated call
    // and keep both the participant and the other workspace on their own records.
    for (tool, args) in [
        ("list_inbox_items", json!({})),
        ("get_inbox_item", json!({"id": "987654321"})),
        ("list_signature_requests", json!({})),
        ("get_signature_request", json!({"id": "987654321"})),
        ("list_policy_acknowledgements", json!({})),
        ("get_policy_acknowledgement", json!({"id": "987654321"})),
    ] {
        let unauthenticated = rpc(
            &app,
            "invalid",
            1,
            "tools/call",
            json!({"name":tool,"arguments":args}),
        )
        .await;
        assert_eq!(unauthenticated.status, StatusCode::UNAUTHORIZED, "{tool}");
        for (key, outside) in [(&participants, &other), (&outsiders, &workspace)] {
            let (failed, text) = call(&app, key, tool, args.clone()).await;
            assert_eq!(failed, tool.starts_with("get_"), "{tool}: {text}");
            if failed {
                assert!(text.starts_with("Not found"), "{tool}: {text}");
            }
            assert!(!text.contains(outside), "{tool}");
        }
    }
    // A value that matches a literal sibling must not redirect a tool, even
    // when both endpoints admit the same operator.
    for (tool, args) in [
        ("get_offboarding", json!({"id":"export"})),
        ("get_processing_activity", json!({"id":"exports"})),
        ("get_change", json!({"id":"systems"})),
        ("get_finding", json!({"id":"message-templates"})),
        ("get_remediation", json!({"id":"github"})),
        ("get_remediation", json!({"id":"due-dates"})),
        ("get_prowler_scan", json!({"id":"settings"})),
        ("get_prowler_scan", json!({"id":"catalog"})),
        ("get_risk", json!({"id":"method"})),
        ("get_vendor", json!({"id":"catalog"})),
        ("get_audit", json!({"audit_id":"reviewers"})),
        (
            "list_audit_requests",
            json!({"audit_id":"evidence-candidates"}),
        ),
    ] {
        let (failed, text) = call(&app, &managers, tool, args).await;
        assert!(
            failed && text.contains("Reserved path segment"),
            "{tool}: {text}"
        );
    }

    // Create actual records through the other workspace's browser routes.
    // One detail uses a path ID, the other selects a row of a scoped page.
    let due = (chrono::Utc::now().date_naive() + chrono::Days::new(30)).to_string();
    for (route, input, field, tool) in [
        (
            "/api/assets",
            json!({"name":"Outside inventory","requestId":"inventory","reviewDueOn":due}),
            "asset",
            "get_asset",
        ),
        (
            "/api/program/policy-audience/groups",
            json!({"workspaceId":other,"memberId":"outsider","name":"Outside group","requestId":"group"}),
            "group",
            "get_policy_group",
        ),
    ] {
        let created = send(
            &app,
            Method::POST,
            route,
            Credentials::Session(&outsider),
            Some(input),
        )
        .await;
        assert!(created.status.is_success(), "{tool}: {}", created.text);
        let id = created.body[field]["id"].as_str().unwrap();
        let args = json!({"id":id});
        let (failed, text) = call(&app, &outsiders, tool, args.clone()).await;
        assert!(!failed, "{tool}: {text}");
        let detail: Value = serde_json::from_str(&text).unwrap();
        let record = detail.get(field).unwrap_or(&detail);
        assert_eq!(record["id"], id);
        let foreign = call(&app, &managers, tool, args).await;
        assert!(
            foreign.0 && foreign.1.starts_with("Not found"),
            "{tool}: {foreign:?}"
        );
        assert_eq!(
            foreign,
            call(&app, &managers, tool, json!({"id":"9223372036854775807"})).await
        );
    }
    // Real records in each workspace, including a successful lookup and a foreign ID.
    for (key, local, foreign) in [
        (&admins, "admin", "outsider"),
        (&outsiders, "outsider", "admin"),
    ] {
        let (failed, text) = call(&app, key, "get_member", json!({"id": local})).await;
        assert!(!failed, "{text}");
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap()["memberId"],
            local
        );
        assert_eq!(
            call(&app, key, "get_member", json!({"id": foreign})).await,
            call(&app, key, "get_member", json!({"id": "absent"})).await
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_assistant_changes_nothing_and_administrators_cannot_make_one_for_someone_else() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator, Preset::ComplianceManager],
    )
    .await;

    // Reading as the member, a write route refuses before its handler runs.
    let assistant = Assistant::for_token(&ApiToken {
        allows_record_changes: false,
        allows_extended_records: false,
        workspace_id: workspace.clone(),
        id: 1,
        name: "test".to_owned(),
        service_account_id: None,
        actor_id: "admin".to_owned(),
        creator: access::Member::new(
            &workspace,
            "admin",
            Role::Operator,
            &[Preset::Administrator],
        ),
        scopes: vec![Scope::AiAssistant],
    })
    .unwrap();
    for (method, path, body) in [
        (Method::PUT, ACCESS, json!({"enabled": true})),
        (Method::POST, "/api/program/risks", json!({})),
        (
            Method::PUT,
            "/api/workspace/name",
            json!({"name": "Changed"}),
        ),
    ] {
        let request = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(header::ORIGIN, "http://127.0.0.1:3000")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = assistant
            .clone()
            .reading(app.clone().oneshot(request))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }
    let read = Request::builder().uri(ACCESS).body(Body::empty()).unwrap();
    let response = assistant
        .clone()
        .reading(app.clone().oneshot(read))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // Without the assistant, no session reads nothing.
    let read = Request::builder().uri(ACCESS).body(Body::empty()).unwrap();
    assert_eq!(
        app.clone().oneshot(read).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    // Another kind of token never reads as its creator.
    assert!(
        Assistant::for_token(&ApiToken {
            allows_record_changes: false,
            allows_extended_records: false,
            workspace_id: workspace.clone(),
            id: 1,
            name: "test".to_owned(),
            service_account_id: None,
            actor_id: "admin".to_owned(),
            creator: access::Member::new(
                &workspace,
                "admin",
                Role::Operator,
                &[Preset::Administrator]
            ),
            scopes: vec![Scope::ReadStatus, Scope::AiAssistant],
        })
        .is_none()
    );

    // The administrators' register does not make AI assistant tokens.
    let register = send(
        &app,
        Method::GET,
        "/api/api-tokens",
        Credentials::Session(&admin),
        None,
    )
    .await;
    let answer = send(
        &app,
        Method::POST,
        "/api/api-tokens",
        Credentials::Session(&admin),
        Some(json!({
            "requestId": "assistant",
            "name": "Assistant",
            "scopes": ["ai_assistant"],
            "expiresOn": register.body["expiry"]["defaultExpiresOn"],
        })),
    )
    .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.text);
    // Nor the write grant, which is no scope an administrator can name.
    for scopes in [
        json!(["ai_assistant_write"]),
        json!(["read_status", "ai_assistant_write"]),
    ] {
        let answer = send(
            &app,
            Method::POST,
            "/api/api-tokens",
            Credentials::Session(&admin),
            Some(json!({
                "requestId": "assistant-write",
                "name": "Assistant",
                "scopes": scopes,
                "expiresOn": register.body["expiry"]["defaultExpiresOn"],
            })),
        )
        .await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.text);
    }
}

mod changes;
mod oauth;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_active_token_stays_listed_so_it_can_be_revoked() {
    use crate::ai_assistant::MAX_ACTIVE_TOKENS;
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator, Preset::ComplianceManager],
    )
    .await;
    assert_eq!(turn(&app, &admin, true).await.status, StatusCode::OK);

    // Many revoked tokens, newer than the first active one.
    let (oldest, _) = token(&app, &admin, "oldest-active").await;
    for index in 0..60 {
        let (id, _) = token(&app, &admin, &format!("revoked-{index}")).await;
        let revoked = send(
            &app,
            Method::POST,
            &format!("{TOKENS}/{id}/revoke"),
            Credentials::Session(&admin),
            None,
        )
        .await;
        assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text);
    }
    let read = send(
        &app,
        Method::GET,
        ACCESS,
        Credentials::Session(&admin),
        None,
    )
    .await;
    let listed = read.body["tokens"].as_array().unwrap();
    assert_eq!(listed.len(), 50);
    assert_eq!(
        listed[0]["id"],
        json!(oldest),
        "the active token is listed first"
    );

    // A member holds at most MAX_ACTIVE_TOKENS active tokens at once.
    for index in 1..MAX_ACTIVE_TOKENS {
        token(&app, &admin, &format!("active-{index}")).await;
    }
    let refused = create_token(&app, &admin, "one-too-many").await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.text);
    assert_eq!(refused.body["error"], json!("ai_assistant_token_limit"));
    // Repeating a request that already made a token still answers it.
    assert_eq!(
        create_token(&app, &admin, "active-1").await.status,
        StatusCode::OK
    );
    // Revoking one makes room again.
    let revoked = send(
        &app,
        Method::POST,
        &format!("{TOKENS}/{oldest}/revoke"),
        Credentials::Session(&admin),
        None,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text);
    token(&app, &admin, "after-revoke").await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_contacts_require_interactive_access_or_extended_consent() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let manager = sign_in(
        &pool,
        &app,
        &workspace,
        "manager",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    assert_eq!(turn(&app, &admin, true).await.status, StatusCode::OK);
    let (_, key) = token(&app, &manager, "vendor-read").await;
    let result = send(
        &app,
        Method::POST,
        "/api/vendors",
        Credentials::Session(&manager),
        Some(json!({
            "workspaceId":workspace,"memberId":"manager","requestId":"vendor-contact",
            "name":"Example Hosting","service":"Hosting","country":"Canada","ownerMemberId":"manager",
            "dataShared":"none","processingRole":"none","contacts":[{"name":"Alex","email":"alex@example.invalid"}]
        })),
    )
    .await;
    assert_eq!(result.status, StatusCode::CREATED, "{}", result.text);
    assert_eq!(result.body["vendor"]["contacts"][0]["name"], "Alex");
    let full = changes::record_grant(&app, &manager, "contacts", true).await;
    let full_key = full.body["value"].as_str().unwrap();
    let original = changes::record_grant(&app, &manager, "original", false).await;
    let original_key = original.body["value"].as_str().unwrap();
    let input = json!({"name":"Example service","service":"Hosting","country":"Canada",
        "owner_member_id":"manager","data_shared":"none","processing_role":"none",
        "contacts":[{"name":"Sam","phone":"+1 555 0100"}],"idempotency_key":"contacts"});
    let (failed, text) = call(&app, original_key, "create_vendor", input.clone()).await;
    assert!(failed && text.contains("not an argument"), "{text}");
    let (failed, text) = call(&app, full_key, "create_vendor", input).await;
    assert!(!failed && text.contains("+1 555 0100"), "{text}");
    for (tool, args) in [
        ("list_vendors", json!({})),
        ("get_vendor", json!({"id":result.body["vendor"]["id"]})),
    ] {
        let (failed, text) = call(&app, full_key, tool, args.clone()).await;
        assert!(!failed && text.contains("alex@example.invalid"), "{text}");
        let (failed, text) = call(&app, &key, tool, args).await;
        assert!(!failed && text.contains("Example Hosting"), "{text}");
        assert!(
            !text.contains("Alex")
                && !text.contains("alex@example.invalid")
                && !text.contains("vendor_contact:")
        );
    }
}

/// A control the member owns, and an evidence item on it that nothing has provided yet.
async fn control_with_missing_evidence(
    app: &Router,
    cookie: &str,
    workspace: &str,
    member: &str,
) -> String {
    let binding =
        |request: &str| json!({"workspaceId": workspace, "memberId": member, "requestId": request});
    let mut control = binding("evidence-control");
    control["title"] = json!("Quarterly access review");
    control["objective"] = json!("Access to production is reviewed every quarter.");
    control["scope"] = json!("Production");
    control["ownerMemberId"] = json!(member);
    control["applicability"] = json!("applicable");
    control["nextReviewOn"] = json!(chrono::Utc::now().date_naive() + chrono::Days::new(90));
    let created = send(
        app,
        Method::POST,
        "/api/controls",
        Credentials::Session(cookie),
        Some(control),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let control = created.body["control"]["id"].as_str().unwrap().to_owned();

    let mut item = binding("evidence-item");
    item["name"] = json!("Access review export");
    item["description"] = json!("The reviewed list of accounts with production access.");
    item["type"] = json!("record");
    item["cadence"] = json!("periodic");
    item["interval"] = json!("quarterly");
    item["providingRole"] = json!("Engineering");
    item["need"] = json!("required");
    item["requiredWhen"] = Value::Null;
    item["rule"] = Value::Null;
    let added = send(
        app,
        Method::POST,
        &format!("/api/controls/{control}/evidence-items"),
        Credentials::Session(cookie),
        Some(item),
    )
    .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.text);
    control
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_assistant_reads_evidence_status_through_the_same_routes_and_scope_as_its_member() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let manager = sign_in(
        &pool,
        &app,
        &workspace,
        "manager",
        Role::Operator,
        &[Preset::ComplianceManager],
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
    assert_eq!(turn(&app, &admin, true).await.status, StatusCode::OK);
    let (_, managers) = token(&app, &manager, "manager").await;
    let (_, participants) = token(&app, &participant, "participant").await;
    let control = control_with_missing_evidence(&app, &manager, &workspace, "manager").await;

    let tools = rpc(&app, &managers, 3, "tools/list", json!({})).await;
    let names: Vec<&str> = tools.body["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for tool in [
        "list_control_evidence",
        "list_evidence_documents",
        "get_connector_coverage",
    ] {
        assert!(names.contains(&tool), "{tool} is not listed");
    }

    // A control's evidence items, each with its state.
    let (failed, text) = call(
        &app,
        &managers,
        "list_control_evidence",
        json!({"id": control}),
    )
    .await;
    assert!(!failed, "{text}");
    let items: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(items["items"].as_array().unwrap().len(), 1, "{text}");
    assert_eq!(items["items"][0]["name"], "Access review export");
    assert_eq!(items["items"][0]["state"], "missing");

    // The document library answers with its paging, and its filters reach the route.
    for arguments in [
        json!({}),
        json!({"query": "audit", "classification": "restricted"}),
    ] {
        let (failed, text) = call(&app, &managers, "list_evidence_documents", arguments).await;
        assert!(!failed, "{text}");
        let documents: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(documents["documents"], json!([]), "{text}");
        assert_eq!(documents["total"], 0, "{text}");
    }

    // Connector coverage lists every connector the release supports.
    let (failed, text) = call(&app, &managers, "get_connector_coverage", json!({})).await;
    assert!(!failed, "{text}");
    let coverage: Value = serde_json::from_str(&text).unwrap();
    assert!(!coverage["connectors"].as_array().unwrap().is_empty());
    assert!(coverage["frameworks"].is_array());

    // A control that does not exist, and arguments a tool does not name, reach no route.
    let (failed, text) = call(
        &app,
        &managers,
        "list_control_evidence",
        json!({"id": "999999999"}),
    )
    .await;
    assert!(failed && text.contains("Not found"), "{text}");
    let (failed, text) = call(
        &app,
        &managers,
        "list_evidence_documents",
        json!({"classification": "public"}),
    )
    .await;
    assert!(failed && text.contains("classification"), "{text}");
    let (failed, text) = call(
        &app,
        &managers,
        "get_connector_coverage",
        json!({"provider": "github"}),
    )
    .await;
    assert!(failed && text.contains("not an argument"), "{text}");

    // A participant's assistant reads none of it: the routes refuse the role.
    for (tool, arguments) in [
        ("list_control_evidence", json!({"id": control})),
        ("list_evidence_documents", json!({})),
        ("get_connector_coverage", json!({})),
    ] {
        let (failed, text) = call(&app, &participants, tool, arguments).await;
        assert!(
            failed && text.contains("role"),
            "{tool} answered a participant: {text}"
        );
    }

    // Another workspace's assistant reads that control exactly as it reads a missing one.
    let other = access::random_token().unwrap();
    let other_admin = sign_in(
        &pool,
        &app,
        &other,
        "admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let other_manager = sign_in(
        &pool,
        &app,
        &other,
        "manager",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    assert_eq!(turn(&app, &other_admin, true).await.status, StatusCode::OK);
    let (_, others) = token(&app, &other_manager, "manager").await;
    let (failed, foreign) = call(
        &app,
        &others,
        "list_control_evidence",
        json!({"id": control}),
    )
    .await;
    let (_, missing) = call(
        &app,
        &others,
        "list_control_evidence",
        json!({"id": "999999999"}),
    )
    .await;
    assert!(failed && foreign.contains("Not found"), "{foreign}");
    assert_eq!(foreign, missing);

    // Each call is recorded under the member whose token made it.
    let recorded: Vec<(String, String)> = reads_recorded(&pool, &workspace).await;
    let expected: Vec<(&str, &str)> = vec![
        ("manager", "list_control_evidence"),
        ("manager", "list_evidence_documents"),
        ("manager", "list_evidence_documents"),
        ("manager", "get_connector_coverage"),
        ("manager", "list_control_evidence"),
        ("participant", "list_control_evidence"),
        ("participant", "list_evidence_documents"),
        ("participant", "get_connector_coverage"),
    ];
    assert_eq!(
        recorded
            .iter()
            .map(|(member, tool)| (member.as_str(), tool.as_str()))
            .collect::<Vec<_>>(),
        expected
    );
}
