//! Decision 1: a token never carries more than its creator can do in the browser, at creation or
//! later. Deactivating the creator or revoking the right the token was made with makes the token
//! stop working with the exact same refusal as an unknown token, so nothing leaks.

use super::*;

fn unknown_token() -> String {
    format!("oct_{}_{}", "0".repeat(16), "f".repeat(64))
}

fn assert_same_as_unknown(actual: &Answer, unknown: &Answer, context: &str) {
    assert_eq!(
        actual.status,
        StatusCode::UNAUTHORIZED,
        "{context}: {}",
        actual.text
    );
    assert_eq!(actual.status, unknown.status, "{context}");
    assert_eq!(actual.text, unknown.text, "{context}");
    assert_eq!(actual.error(), "api_token_invalid", "{context}");
    assert_eq!(
        actual.headers.get(header::WWW_AUTHENTICATE),
        unknown.headers.get(header::WWW_AUTHENTICATE),
        "{context}"
    );
    assert_eq!(
        actual
            .headers
            .get(header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok()),
        Some("Bearer"),
        "{context}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_member_cannot_create_an_upload_token_for_a_control_or_request_they_cannot_upload_to_in_the_browser()
 {
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let pure_admin = fixture
        .member_with_presets("pure-admin", &[Preset::Administrator])
        .await;
    let admin_owner = fixture
        .member_with_presets(
            "admin-owner",
            &[Preset::Administrator, Preset::ControlOwner],
        )
        .await;
    let admin_contrib = fixture
        .member_with_presets(
            "admin-contrib",
            &[Preset::Administrator, Preset::Contributor],
        )
        .await;

    let operator_control = fixture
        .control_owned_by("Operator control", "operator", "ctrl-op")
        .await;
    let owner_control = fixture
        .control_owned_by("Owner control", "admin-owner", "ctrl-owner")
        .await;
    let operator_request = fixture
        .request_for(&operator_control, "operator", "req-op")
        .await;
    let owner_request = fixture
        .request_for(&owner_control, "admin-owner", "req-owner")
        .await;
    let contrib_request = fixture
        .request_for(&operator_control, "admin-contrib", "req-contrib")
        .await;

    // 1. Pure Administrator (no Contribution) cannot list upload targets or create upload tokens.
    for path in [
        "/api/api-tokens/upload-targets/controls",
        "/api/api-tokens/upload-targets/evidence-requests",
    ] {
        let answer = send(
            &fixture.app,
            Method::GET,
            path,
            Credentials::Session(&pure_admin),
            None,
        )
        .await;
        assert_eq!(
            answer.status,
            StatusCode::FORBIDDEN,
            "{path}: {}",
            answer.text
        );
        assert_eq!(answer.error(), "role_not_allowed", "{path}");
    }
    for (name, body) in [
        (
            "Pure admin control",
            json!({"scopes":["upload_evidence"],"controls":[operator_control]}),
        ),
        (
            "Pure admin missing control",
            json!({"scopes":["upload_evidence"],"controls":["999999999"]}),
        ),
        (
            "Pure admin request",
            json!({"scopes":["upload_evidence"],"evidenceRequests":[operator_request]}),
        ),
    ] {
        let refused = fixture.create_token_as(&pure_admin, name, body).await;
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "{name}: {}",
            refused.text
        );
        assert_eq!(refused.error(), "role_not_allowed", "{name}");
    }

    // 2. Administrator + Contributor cannot list or target controls, sees only their own assigned
    //    requests, and learns nothing about requests assigned to others.
    let contrib_controls = send(
        &fixture.app,
        Method::GET,
        "/api/api-tokens/upload-targets/controls",
        Credentials::Session(&admin_contrib),
        None,
    )
    .await;
    assert_eq!(contrib_controls.status, StatusCode::FORBIDDEN);
    assert_eq!(contrib_controls.error(), "role_not_allowed");
    let contrib_requests = send(
        &fixture.app,
        Method::GET,
        "/api/api-tokens/upload-targets/evidence-requests",
        Credentials::Session(&admin_contrib),
        None,
    )
    .await;
    assert_eq!(
        contrib_requests.status,
        StatusCode::OK,
        "{}",
        contrib_requests.text
    );
    let listed: Vec<&str> = contrib_requests.body["evidenceRequests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(listed, vec![contrib_request.as_str()]);
    let refused_ctrl = fixture
        .create_token_as(
            &admin_contrib,
            "Contrib control",
            json!({"scopes":["upload_evidence"],"controls":[operator_control]}),
        )
        .await;
    assert_eq!(refused_ctrl.status, StatusCode::FORBIDDEN);
    assert_eq!(refused_ctrl.error(), "role_not_allowed");
    let refused_other_req = fixture
        .create_token_as(
            &admin_contrib,
            "Contrib other req",
            json!({"scopes":["upload_evidence"],"evidenceRequests":[operator_request]}),
        )
        .await;
    let refused_missing_req = fixture
        .create_token_as(
            &admin_contrib,
            "Contrib missing req",
            json!({"scopes":["upload_evidence"],"evidenceRequests":["999999999"]}),
        )
        .await;
    assert_eq!(refused_other_req.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused_other_req.text, refused_missing_req.text);
    let allowed_contrib = fixture
        .create_token_as(
            &admin_contrib,
            "Contrib own req",
            json!({"scopes":["upload_evidence"],"evidenceRequests":[contrib_request]}),
        )
        .await;
    assert_eq!(
        allowed_contrib.status,
        StatusCode::OK,
        "{}",
        allowed_contrib.text
    );

    // 3. Administrator + ControlOwner lists only controls they own and requests assigned to them;
    //    cannot create a token for another owner's control or another assignee's request.
    let owner_controls = send(
        &fixture.app,
        Method::GET,
        "/api/api-tokens/upload-targets/controls",
        Credentials::Session(&admin_owner),
        None,
    )
    .await;
    assert_eq!(
        owner_controls.status,
        StatusCode::OK,
        "{}",
        owner_controls.text
    );
    let owner_control_ids: Vec<&str> = owner_controls.body["controls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(owner_control_ids, vec![owner_control.as_str()]);
    let owner_requests = send(
        &fixture.app,
        Method::GET,
        "/api/api-tokens/upload-targets/evidence-requests",
        Credentials::Session(&admin_owner),
        None,
    )
    .await;
    assert_eq!(
        owner_requests.status,
        StatusCode::OK,
        "{}",
        owner_requests.text
    );
    let owner_request_ids: Vec<&str> = owner_requests.body["evidenceRequests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(owner_request_ids, vec![owner_request.as_str()]);
    let refused_other_ctrl = fixture
        .create_token_as(
            &admin_owner,
            "Owner other ctrl",
            json!({"scopes":["upload_evidence"],"controls":[operator_control]}),
        )
        .await;
    let refused_missing_ctrl = fixture
        .create_token_as(
            &admin_owner,
            "Owner missing ctrl",
            json!({"scopes":["upload_evidence"],"controls":["999999999"]}),
        )
        .await;
    assert_eq!(refused_other_ctrl.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused_other_ctrl.error(), "unknown_evidence_target");
    assert_eq!(refused_other_ctrl.text, refused_missing_ctrl.text);
    let refused_other_req = fixture
        .create_token_as(
            &admin_owner,
            "Owner other req",
            json!({"scopes":["upload_evidence"],"evidenceRequests":[operator_request]}),
        )
        .await;
    let refused_missing_req_owner = fixture
        .create_token_as(
            &admin_owner,
            "Owner missing req",
            json!({"scopes":["upload_evidence"],"evidenceRequests":["999999999"]}),
        )
        .await;
    assert_eq!(refused_other_req.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused_other_req.error(), "unknown_evidence_target");
    assert_eq!(refused_other_req.text, refused_missing_req_owner.text);
    let allowed_owner = fixture
        .create_token_as(
            &admin_owner,
            "Owner own targets",
            json!({"scopes":["upload_evidence"],"controls":[owner_control],"evidenceRequests":[owner_request]}),
        )
        .await;
    assert_eq!(
        allowed_owner.status,
        StatusCode::OK,
        "{}",
        allowed_owner.text
    );

    // 4. Administrator + ComplianceManager sees all controls, but only requests assigned to them,
    //    and cannot create an upload token for another member's evidence request.
    let manager_requests = fixture
        .get("/api/api-tokens/upload-targets/evidence-requests")
        .await;
    let manager_request_ids: Vec<&str> = manager_requests["evidenceRequests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(manager_request_ids, vec![operator_request.as_str()]);
    let refused_manager_other_req = fixture
        .create_token(
            "Manager other req",
            json!({"scopes":["upload_evidence"],"evidenceRequests":[contrib_request]}),
        )
        .await;
    let refused_manager_missing_req = fixture
        .create_token(
            "Manager missing req",
            json!({"scopes":["upload_evidence"],"evidenceRequests":["999999999"]}),
        )
        .await;
    assert_eq!(
        refused_manager_other_req.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(refused_manager_other_req.error(), "unknown_evidence_target");
    assert_eq!(
        refused_manager_other_req.text,
        refused_manager_missing_req.text
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reassigned_request_or_moved_control_owner_refuses_token_creation_with_422_while_lost_admin_gets_403()
 {
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let admin_manager = fixture
        .member_with_presets(
            "admin-manager",
            &[Preset::Administrator, Preset::ComplianceManager],
        )
        .await;
    let admin_owner = fixture
        .member_with_presets(
            "admin-owner",
            &[Preset::Administrator, Preset::ControlOwner],
        )
        .await;
    let non_admin = fixture
        .member_with_presets("non-admin", &[Preset::ComplianceManager])
        .await;

    let manager_control = fixture
        .control_owned_by("Manager target control", "operator", "ctrl-mgr-268-22")
        .await;
    let manager_request = fixture
        .request_for(&manager_control, "admin-manager", "req-mgr-268-22")
        .await;
    let owner_control = fixture
        .control_owned_by("Owner target control", "admin-owner", "ctrl-own-268-22")
        .await;
    let owner_request = fixture
        .request_for(&owner_control, "admin-owner", "req-own-268-22")
        .await;
    let non_admin_control = fixture
        .control_owned_by("Non-admin control", "non-admin", "ctrl-non-admin-268-22")
        .await;

    // Both targets initially appear in the creator's upload-target choices.
    let initial_mgr_reqs = send(
        &fixture.app,
        Method::GET,
        "/api/api-tokens/upload-targets/evidence-requests",
        Credentials::Session(&admin_manager),
        None,
    )
    .await;
    assert_eq!(initial_mgr_reqs.status, StatusCode::OK);
    assert_eq!(
        initial_mgr_reqs.body["evidenceRequests"][0]["id"],
        json!(manager_request)
    );
    let initial_owner_ctrls = send(
        &fixture.app,
        Method::GET,
        "/api/api-tokens/upload-targets/controls",
        Credentials::Session(&admin_owner),
        None,
    )
    .await;
    assert_eq!(initial_owner_ctrls.status, StatusCode::OK);
    assert_eq!(
        initial_owner_ctrls.body["controls"][0]["id"],
        json!(owner_control)
    );

    let register = send(
        &fixture.app,
        Method::GET,
        TOKENS,
        Credentials::Session(&admin_manager),
        None,
    )
    .await;
    assert_eq!(register.status, StatusCode::OK);
    let expires_on = register.body["expiry"]["defaultExpiresOn"].clone();

    let missing_req = fixture
        .create_token_as(
            &admin_manager,
            "Missing request",
            json!({"scopes":["upload_evidence"],"evidenceRequests":["999999999"]}),
        )
        .await;
    assert_eq!(missing_req.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(missing_req.error(), "unknown_evidence_target");

    let missing_ctrl = fixture
        .create_token_as(
            &admin_owner,
            "Missing control",
            json!({"scopes":["upload_evidence"],"controls":["999999999"]}),
        )
        .await;
    assert_eq!(missing_ctrl.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(missing_ctrl.error(), "unknown_evidence_target");

    // 1. Reassigning the evidence request before creation returns 422 unknown_evidence_target with
    //    the exact same body as a missing target (for both ComplianceManager and ControlOwner).
    let (status, reassigned_mgr) = call(
        &fixture.app,
        &format!("{CONTROLS}/{manager_control}/evidence-requests/{manager_request}/reassign"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "reassign-mgr-268-22",
            "assigneeMemberId": "operator", "reason": "Reassigned before token creation."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reassigned_mgr}");
    let mgr_after_reassign = fixture
        .create_token_as(
            &admin_manager,
            "Manager stale request",
            json!({"scopes":["upload_evidence"],"evidenceRequests":[manager_request]}),
        )
        .await;
    assert_eq!(
        mgr_after_reassign.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        mgr_after_reassign.text
    );
    assert_eq!(mgr_after_reassign.error(), "unknown_evidence_target");
    assert_eq!(mgr_after_reassign.text, missing_req.text);

    let (status, reassigned_owner) = call(
        &fixture.app,
        &format!("{CONTROLS}/{owner_control}/evidence-requests/{owner_request}/reassign"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "reassign-own-268-22",
            "assigneeMemberId": "operator", "reason": "Reassigned before token creation."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reassigned_owner}");
    let owner_after_reassign = fixture
        .create_token_as(
            &admin_owner,
            "Owner stale request",
            json!({"scopes":["upload_evidence"],"evidenceRequests":[owner_request]}),
        )
        .await;
    assert_eq!(
        owner_after_reassign.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        owner_after_reassign.text
    );
    assert_eq!(owner_after_reassign.error(), "unknown_evidence_target");
    assert_eq!(owner_after_reassign.text, missing_req.text);

    // 2. Moving the control's owner away before creation returns 422 unknown_evidence_target with
    //    the exact same body as a missing target.
    let (status, revised_owner) = call(
        &fixture.app,
        &format!("{CONTROLS}/{owner_control}/revisions"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "reown-268-22",
            "expectedRevision": 1, "title": "Owner target control",
            "objective": "Review who can reach production.", "scope": "Production",
            "ownerMemberId": "operator", "applicability": "applicable", "nextReviewOn": "2030-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised_owner}");
    let owner_after_reown = fixture
        .create_token_as(
            &admin_owner,
            "Owner stale control",
            json!({"scopes":["upload_evidence"],"controls":[owner_control]}),
        )
        .await;
    assert_eq!(
        owner_after_reown.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        owner_after_reown.text
    );
    assert_eq!(owner_after_reown.error(), "unknown_evidence_target");
    assert_eq!(owner_after_reown.text, missing_ctrl.text);

    // 3. A caller without workspace administration still gets 403 role_not_allowed.
    for (request_id, scopes, controls) in [
        (
            "non-admin-upload",
            json!(["upload_evidence"]),
            json!([non_admin_control]),
        ),
        ("non-admin-status", json!(["read_status"]), json!([])),
    ] {
        let refused = send(
            &fixture.app,
            Method::POST,
            TOKENS,
            Credentials::Session(&non_admin),
            Some(json!({
                "requestId": request_id,
                "name": "Without workspace administration",
                "scopes": scopes,
                "controls": controls,
                "expiresOn": expires_on,
            })),
        )
        .await;
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "{request_id}: {}",
            refused.text
        );
        assert_eq!(refused.error(), "role_not_allowed", "{request_id}");
    }

    assert_eq!(fixture.count("api_tokens").await, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_token_stops_working_like_an_unknown_token_when_its_creator_is_deactivated_or_loses_its_rights()
 {
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let alice = fixture
        .member_with_presets("alice", &[Preset::Administrator, Preset::ComplianceManager])
        .await;
    let bob = fixture
        .member_with_presets("bob", &[Preset::Administrator, Preset::ControlOwner])
        .await;
    let charlie = fixture
        .member_with_presets(
            "charlie",
            &[Preset::Administrator, Preset::ComplianceManager],
        )
        .await;

    let alice_control = fixture
        .control_owned_by("Alice control", "alice", "ctrl-alice")
        .await;
    let bob_control = fixture
        .control_owned_by("Bob control", "bob", "ctrl-bob")
        .await;
    let charlie_control = fixture
        .control_owned_by("Charlie control", "operator", "ctrl-charlie")
        .await;
    let alice_request = fixture
        .request_for(&alice_control, "alice", "req-alice")
        .await;

    let alice_status = fixture
        .create_token_as(&alice, "Alice status", json!({"scopes":["read_status"]}))
        .await
        .body["value"]
        .as_str()
        .unwrap()
        .to_owned();
    let alice_upload = fixture
        .create_token_as(
            &alice,
            "Alice upload",
            json!({"scopes":["upload_evidence"],"controls":[alice_control],"evidenceRequests":[alice_request]}),
        )
        .await
        .body["value"]
        .as_str()
        .unwrap()
        .to_owned();
    let bob_upload = fixture
        .create_token_as(
            &bob,
            "Bob upload",
            json!({"scopes":["upload_evidence"],"controls":[bob_control]}),
        )
        .await
        .body["value"]
        .as_str()
        .unwrap()
        .to_owned();
    let charlie_upload = fixture
        .create_token_as(
            &charlie,
            "Charlie upload",
            json!({"scopes":["upload_evidence"],"controls":[charlie_control]}),
        )
        .await
        .body["value"]
        .as_str()
        .unwrap()
        .to_owned();

    let unknown = unknown_token();
    let unknown_upload = upload(
        &fixture.app,
        &unknown,
        &control_files(&alice_control),
        &pdf("unknown"),
    )
    .await;
    let unknown_status = send(
        &fixture.app,
        Method::GET,
        "/api/v1/status",
        Credentials::Token(&unknown),
        None,
    )
    .await;

    // Case 1: Reassigning Alice's evidence request to operator stops Alice's token for that request.
    let (status, reassigned) = call(
        &fixture.app,
        &format!("{CONTROLS}/{alice_control}/evidence-requests/{alice_request}/reassign"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "reassign-alice",
            "assigneeMemberId": "operator", "reason": "Handed off to operator."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reassigned}");
    let after_reassign = upload(
        &fixture.app,
        &alice_upload,
        &request_files(&alice_request),
        &pdf("after-reassign"),
    )
    .await;
    assert_same_as_unknown(&after_reassign, &unknown_upload, "reassigned request");

    // Case 2: Changing Bob's control owner away from Bob stops Bob's ControlOwner token.
    let (status, revised) = call(
        &fixture.app,
        &format!("{CONTROLS}/{bob_control}/revisions"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "reown-bob",
            "expectedRevision": 1, "title": "Bob control", "objective": "Review who can reach production.",
            "scope": "Production", "ownerMemberId": "operator", "applicability": "applicable",
            "nextReviewOn": "2030-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    let after_reown = upload(
        &fixture.app,
        &bob_upload,
        &control_files(&bob_control),
        &pdf("after-reown"),
    )
    .await;
    assert_same_as_unknown(&after_reown, &unknown_upload, "control owner changed");

    // Case 3: Downgrading Charlie from ComplianceManager to ControlOwner (does not own charlie_control)
    //         stops Charlie's upload token for charlie_control; then downgrading to pure
    //         Administrator stops it even before scope checks.
    let (status, changed) = call(
        &fixture.app,
        "/api/members/charlie/role",
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "downgrade-charlie-owner",
            "role": "operator", "presets": ["administrator", "control_owner"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    let after_downgrade_owner = upload(
        &fixture.app,
        &charlie_upload,
        &control_files(&charlie_control),
        &pdf("after-downgrade-owner"),
    )
    .await;
    assert_same_as_unknown(
        &after_downgrade_owner,
        &unknown_upload,
        "downgraded to control_owner",
    );

    let (status, changed) = call(
        &fixture.app,
        "/api/members/charlie/role",
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "downgrade-charlie-admin",
            "role": "operator", "presets": ["administrator"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    let after_downgrade_admin = upload(
        &fixture.app,
        &charlie_upload,
        &control_files(&charlie_control),
        &pdf("after-downgrade-admin"),
    )
    .await;
    assert_same_as_unknown(
        &after_downgrade_admin,
        &unknown_upload,
        "lost contribution preset",
    );

    // Case 4: Removing Administrator preset from Alice stops BOTH her status and upload tokens.
    let (status, changed) = call(
        &fixture.app,
        "/api/members/alice/role",
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "remove-alice-admin",
            "role": "operator", "presets": ["compliance_manager"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    let status_no_admin = send(
        &fixture.app,
        Method::GET,
        "/api/v1/status",
        Credentials::Token(&alice_status),
        None,
    )
    .await;
    assert_same_as_unknown(
        &status_no_admin,
        &unknown_status,
        "lost administrator (status)",
    );
    let upload_no_admin = upload(
        &fixture.app,
        &alice_upload,
        &control_files(&alice_control),
        &pdf("no-admin"),
    )
    .await;
    assert_same_as_unknown(
        &upload_no_admin,
        &unknown_upload,
        "lost administrator (upload)",
    );

    // Restore Alice's presets, verify her tokens work again, then deactivate her.
    let (status, restored) = call(
        &fixture.app,
        "/api/members/alice/role",
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "restore-alice",
            "role": "operator", "presets": ["administrator", "compliance_manager"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    let status_ok = send(
        &fixture.app,
        Method::GET,
        "/api/v1/status",
        Credentials::Token(&alice_status),
        None,
    )
    .await;
    assert_eq!(status_ok.status, StatusCode::OK, "{}", status_ok.text);

    // Case 5: Deactivating Alice stops every token she created with the exact unknown-token refusal.
    // She allowed an assistant a moment ago, and its sign-in code is not traded yet.
    sqlx::query(
        "WITH client AS (
             INSERT INTO oauth_clients (id, name, redirect_uris)
             VALUES ('occ_' || md5($1), 'Assistant', ARRAY['https://example.org/callback'])
             RETURNING id)
         INSERT INTO oauth_authorization_codes
             (code_digest, workspace_id, member_id, client_id, redirect_uri, code_challenge, expires_at)
         SELECT sha256($1::bytea), $1, 'alice', id, 'https://example.org/callback', repeat('a', 43),
                statement_timestamp() + interval '5 minutes' FROM client",
    )
    .bind(&fixture.workspace)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let (status, deactivated) = call(
        &fixture.app,
        "/api/members/alice/deactivate",
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "deactivate-alice"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deactivated}");
    let status_deactivated = send(
        &fixture.app,
        Method::GET,
        "/api/v1/status",
        Credentials::Token(&alice_status),
        None,
    )
    .await;
    assert_same_as_unknown(&status_deactivated, &unknown_status, "deactivated (status)");
    let upload_deactivated = upload(
        &fixture.app,
        &alice_upload,
        &control_files(&alice_control),
        &pdf("deactivated"),
    )
    .await;
    assert_same_as_unknown(&upload_deactivated, &unknown_upload, "deactivated (upload)");

    // Each token's end is in Activity, under who removed her, and the unused code is gone.
    let (ended, codes): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM access_events event JOIN api_tokens token
                     ON (token.workspace_id, token.id) = (event.workspace_id, event.api_token_id)
                 WHERE event.workspace_id = $1 AND event.kind = 'api_token_revoked'
                   AND event.member_id = 'operator' AND token.created_by_member_id = 'alice'),
                (SELECT count(*) FROM oauth_authorization_codes
                 WHERE workspace_id = $1 AND member_id = 'alice')",
    )
    .bind(&fixture.workspace)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    assert_eq!((ended, codes), (2, 0));

    // Adding Alice again does not bring her tokens back.
    let (status, added) = call(
        &fixture.app,
        "/api/members",
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "return-alice",
            "newMemberId": "alice", "displayName": "Alice", "role": "operator",
            "presets": ["administrator", "compliance_manager"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    let returned = send(
        &fixture.app,
        Method::GET,
        "/api/v1/status",
        Credentials::Token(&alice_status),
        None,
    )
    .await;
    assert_eq!(returned.status, StatusCode::UNAUTHORIZED);
    assert_eq!(returned.error(), "api_token_revoked");

    // The update does the same for a member who was removed and added again before it.
    let migration = open_compliance_migrations::MIGRATOR
        .iter()
        .find(|step| step.description == "end api tokens of removed members")
        .unwrap();
    let mut before = fixture.pool.begin().await.unwrap();
    sqlx::query(
        "UPDATE api_tokens SET revoked_at = NULL, revoked_by_member_id = NULL
         WHERE workspace_id = $1 AND created_by_member_id = 'alice'",
    )
    .bind(&fixture.workspace)
    .execute(&mut *before)
    .await
    .unwrap();
    sqlx::raw_sql(migration.sql.clone())
        .execute(&mut *before)
        .await
        .unwrap();
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM api_tokens
         WHERE workspace_id = $1 AND created_by_member_id = 'alice' AND revoked_at IS NULL",
    )
    .bind(&fixture.workspace)
    .fetch_one(&mut *before)
    .await
    .unwrap();
    assert_eq!(live, 0);
    before.rollback().await.unwrap();

    // Nothing was uploaded by any refused attempt.
    assert_eq!(fixture.count("evidence_documents").await, 0);
    assert_eq!(fixture.object_count(), 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_administrator_contributor_token_uploads_to_an_assigned_request_until_reassigned_or_contributor_is_removed()
 {
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let contrib = fixture
        .member_with_presets("contrib", &[Preset::Administrator, Preset::Contributor])
        .await;
    let control = fixture
        .control_owned_by(
            "Contributor target control",
            "operator",
            "ctrl-contrib-268-23",
        )
        .await;
    let req_upload = fixture
        .request_for(&control, "contrib", "req-contrib-upload")
        .await;
    let req_reassign = fixture
        .request_for(&control, "contrib", "req-contrib-reassign")
        .await;
    let req_demote = fixture
        .request_for(&control, "contrib", "req-contrib-demote")
        .await;

    let created = fixture
        .create_token_as(
            &contrib,
            "Contributor upload",
            json!({
                "scopes": ["upload_evidence"],
                "evidenceRequests": [req_upload, req_reassign, req_demote],
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text);
    let token = created.body["value"].as_str().unwrap().to_owned();

    // 1. Positive upload succeeds (201 Created) and records the contributor as submitter.
    let stored = upload(
        &fixture.app,
        &token,
        &request_files(&req_upload),
        &pdf("contrib-first"),
    )
    .await;
    assert_eq!(stored.status, StatusCode::CREATED, "{}", stored.text);
    assert_eq!(stored.body["controlId"], json!(control));
    assert_eq!(stored.body["evidenceRequestId"], json!(req_upload));
    let detail = fixture
        .get(&format!(
            "{CONTROLS}/{control}/evidence-requests/{req_upload}"
        ))
        .await;
    assert_eq!(detail["request"]["status"], "submitted");
    assert_eq!(
        detail["request"]["submission"]["submittedByMemberId"],
        "contrib"
    );
    assert_eq!(
        detail["request"]["submission"]["document"]["documentId"],
        stored.body["documentId"]
    );
    assert_eq!(
        detail["request"]["submission"]["document"]["uploadedThrough"],
        "Contributor upload"
    );

    let unknown = unknown_token();
    let unknown_upload = upload(
        &fixture.app,
        &unknown,
        &request_files(&req_reassign),
        &pdf("unknown-contrib"),
    )
    .await;

    // 2. Reassigning a request stops the token on that request with 401 api_token_invalid.
    let (status, reassigned) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/evidence-requests/{req_reassign}/reassign"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "reassign-contrib-268-23",
            "assigneeMemberId": "operator", "reason": "Reassigned to operator."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reassigned}");
    let after_reassign = upload(
        &fixture.app,
        &token,
        &request_files(&req_reassign),
        &pdf("contrib-after-reassign"),
    )
    .await;
    assert_same_as_unknown(
        &after_reassign,
        &unknown_upload,
        "contributor request reassigned",
    );

    // 3. Removing Contributor leaves the remaining assigned request refused with 401 api_token_invalid.
    let (status, changed) = call(
        &fixture.app,
        "/api/members/contrib/role",
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "remove-contrib-268-23",
            "role": "operator", "presets": ["administrator"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    let after_demote = upload(
        &fixture.app,
        &token,
        &request_files(&req_demote),
        &pdf("contrib-after-demote"),
    )
    .await;
    assert_same_as_unknown(&after_demote, &unknown_upload, "contributor preset removed");

    assert_eq!(fixture.count("evidence_documents").await, 1);
    assert_eq!(fixture.object_count(), 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_administrator_control_owner_token_uploads_to_an_owned_control_until_ownership_moves() {
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let owner = fixture
        .member_with_presets("ctrl-owner", &[Preset::Administrator, Preset::ControlOwner])
        .await;
    let control = fixture
        .control_owned_by("Owned control", "ctrl-owner", "ctrl-owner-268-23")
        .await;

    let created = fixture
        .create_token_as(
            &owner,
            "Control owner upload",
            json!({
                "scopes": ["upload_evidence"],
                "controls": [control],
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text);
    let token = created.body["value"].as_str().unwrap().to_owned();

    // 1. Positive upload succeeds (201 Created) and pins the document to the owned control.
    let stored = upload(
        &fixture.app,
        &token,
        &control_files(&control),
        &pdf("owner-first"),
    )
    .await;
    assert_eq!(stored.status, StatusCode::CREATED, "{}", stored.text);
    assert_eq!(stored.body["controlId"], json!(control));
    assert_eq!(stored.body["evidenceRequestId"], Value::Null);
    let pins = fixture
        .get(&format!("{CONTROLS}/{control}/document-pins"))
        .await;
    let pins = pins["pins"].as_array().unwrap();
    assert_eq!(pins.len(), 1);
    assert_eq!(pins[0]["documentId"], stored.body["documentId"]);
    assert_eq!(pins[0]["uploadedThrough"], "Control owner upload");

    let unknown = unknown_token();
    let unknown_upload = upload(
        &fixture.app,
        &unknown,
        &control_files(&control),
        &pdf("unknown-owner"),
    )
    .await;

    // 2. Moving control ownership away stops the token with 401 api_token_invalid.
    let (status, revised) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/revisions"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "reown-owner-268-23",
            "expectedRevision": 1, "title": "Owned control",
            "objective": "Review who can reach production.", "scope": "Production",
            "ownerMemberId": "operator", "applicability": "applicable", "nextReviewOn": "2030-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    let after_reown = upload(
        &fixture.app,
        &token,
        &control_files(&control),
        &pdf("owner-after-reown"),
    )
    .await;
    assert_same_as_unknown(&after_reown, &unknown_upload, "control ownership moved");

    assert_eq!(fixture.count("evidence_documents").await, 1);
    assert_eq!(fixture.object_count(), 1);
}

/// The ids a choice list answered, in its order.
fn choice_ids(body: &Value, key: &str) -> Vec<String> {
    body[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect()
}

/// An evidence request on `control` for `assignee`, asking `prompt`; its ID.
async fn ask(
    fixture: &Fixture,
    control: &str,
    assignee: &str,
    request_id: &str,
    prompt: &str,
) -> String {
    let (status, asked) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/evidence-requests"),
        Some(&fixture.operator),
        Some(
            json!({"workspaceId":fixture.workspace,"memberId":"operator",
            "requestId":request_id,"expectedRevision":1,"assigneeMemberId":assignee,
            "prompt":prompt,"dueOn":"2030-01-02"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{asked}");
    asked["request"]["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn searching_the_upload_choices_narrows_them_and_never_widens_what_a_member_may_upload_to() {
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let admin_owner = fixture
        .member_with_presets(
            "admin-owner",
            &[Preset::Administrator, Preset::ControlOwner],
        )
        .await;
    let backups = fixture
        .control_owned_by("Nightly Backups", "operator", "search-backups")
        .await;
    let access = fixture
        .control_owned_by("Access reviews", "operator", "search-access")
        .await;
    let owned = fixture
        .control_owned_by("Owner backups", "admin-owner", "search-owned")
        .await;
    let restore_log = ask(
        &fixture,
        &backups,
        "operator",
        "search-req-1",
        "Upload the restore test log.",
    )
    .await;
    let quarterly = ask(
        &fixture,
        &access,
        "operator",
        "search-req-2",
        "Upload the quarterly export.",
    )
    .await;
    let owner_restore = ask(
        &fixture,
        &owned,
        "admin-owner",
        "search-req-3",
        "Upload the restore test log.",
    )
    .await;

    const CHOICES: &str = "/api/api-tokens/upload-targets";
    // Controls by their current title, ignoring case; blank text is no search.
    let found = fixture.get(&format!("{CHOICES}/controls?q=BACKUPS")).await;
    assert_eq!(
        choice_ids(&found, "controls"),
        vec![backups.clone(), owned.clone()]
    );
    let blank = fixture.get(&format!("{CHOICES}/controls?q=%20")).await;
    assert_eq!(
        choice_ids(&blank, "controls"),
        vec![backups.clone(), access.clone(), owned.clone()]
    );
    let none = fixture.get(&format!("{CHOICES}/controls?q=payroll")).await;
    assert!(choice_ids(&none, "controls").is_empty());
    assert!(none["nextAfter"].is_null());

    // Requests by their prompt or their control's title, only the reader's own.
    let by_prompt = fixture
        .get(&format!("{CHOICES}/evidence-requests?q=restore%20test"))
        .await;
    assert_eq!(
        choice_ids(&by_prompt, "evidenceRequests"),
        vec![restore_log.clone()]
    );
    let by_control = fixture
        .get(&format!("{CHOICES}/evidence-requests?q=access%20rev"))
        .await;
    assert_eq!(choice_ids(&by_control, "evidenceRequests"), vec![quarterly]);

    // A control owner's search stays inside the controls they own and the requests assigned to them.
    for (path, key, expected) in [
        (
            format!("{CHOICES}/controls?q=backups"),
            "controls",
            vec![owned.clone()],
        ),
        (
            format!("{CHOICES}/evidence-requests?q=restore"),
            "evidenceRequests",
            vec![owner_restore.clone()],
        ),
    ] {
        let answer = send(
            &fixture.app,
            Method::GET,
            &path,
            Credentials::Session(&admin_owner),
            None,
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.text);
        assert_eq!(choice_ids(&answer.body, key), expected, "{path}");
    }

    // Text longer than a title, or holding a NUL, is refused as the registers refuse it.
    let long = "a".repeat(161);
    for route in ["controls", "evidence-requests"] {
        for bad in [long.as_str(), "back%00ups"] {
            let answer = send(
                &fixture.app,
                Method::GET,
                &format!("{CHOICES}/{route}?q={bad}"),
                Credentials::Session(&fixture.operator),
                None,
            )
            .await;
            assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{route}?q={bad}");
        }
        let longest = fixture
            .get(&format!("{CHOICES}/{route}?q={}", "a".repeat(160)))
            .await;
        assert!(longest.is_object());
    }
}
