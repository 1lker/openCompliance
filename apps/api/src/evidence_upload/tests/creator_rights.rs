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
    assert_eq!(refused_other_ctrl.status, StatusCode::FORBIDDEN);
    assert_eq!(refused_other_ctrl.error(), "role_not_allowed");
    let refused_other_req = fixture
        .create_token_as(
            &admin_owner,
            "Owner other req",
            json!({"scopes":["upload_evidence"],"evidenceRequests":[operator_request]}),
        )
        .await;
    assert_eq!(refused_other_req.status, StatusCode::FORBIDDEN);
    assert_eq!(refused_other_req.error(), "role_not_allowed");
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
    assert_eq!(refused_manager_other_req.status, StatusCode::FORBIDDEN);
    assert_eq!(refused_manager_other_req.error(), "role_not_allowed");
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

    // Nothing was uploaded by any refused attempt.
    assert_eq!(fixture.count("evidence_documents").await, 0);
    assert_eq!(fixture.object_count(), 0);
}
