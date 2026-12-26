use super::*;
use utoipa::OpenApi;

const POLICIES: &str = "/api/program/policies";
const MINE: &str = "/api/policy-acknowledgements";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn assigned_policy_participant_has_no_existing_resource_access_or_inherited_grants() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let beta = access::random_token().unwrap();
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
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let participant = sign_in(&pool, &app, &workspace, "recipient", Role::Participant).await;
    let second = sign_in(&pool, &app, &workspace, "second", Role::Participant).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &beta, "recipient", Role::Participant).await;
    let (status, profile) = call(&app, "/api/session", Some(&participant), None).await;
    assert_eq!(status, StatusCode::OK, "{profile}");
    assert_eq!(profile["role"], "participant");
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    let (status, reviewer_empty) = call(&app, MINE, Some(&reviewer), None).await;
    assert_eq!(status, StatusCode::OK, "{reviewer_empty}");
    assert_eq!(reviewer_empty["assignments"], json!([]));
    let (_, empty) = call(&app, MINE, Some(&participant), None).await;
    assert_eq!(empty["assignments"], json!([]));
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'policy-test-check','Private check','Synthetic isolation fixture','fixture/approval','2026-01-10','failed','Private rule')",
    ).bind(&workspace).execute(&pool).await.unwrap();
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_eq!(
        call(
            &app,
            "/api/checks/policy-test-check/review",
            Some(&participant),
            None
        )
        .await,
        wrong_role
    );
    assert_eq!(
        call(
            &app,
            "/api/checks/policy-test-check",
            Some(&participant),
            None
        )
        .await,
        wrong_role
    );

    // Use valid bodies so a validation error cannot mask an unintended grant.
    const LANGUAGES: &str = "/api/language-settings";
    const MY_LANGUAGE: &str = "/api/me/language";
    for (path, member, expected) in [
        (MY_LANGUAGE, "recipient", StatusCode::OK),
        (MY_LANGUAGE, "second", StatusCode::FORBIDDEN),
        (
            "/api/workspace/language",
            "recipient",
            StatusCode::FORBIDDEN,
        ),
    ] {
        let body = json!({"workspaceId":workspace,"memberId":member,"language":"ja"});
        let request = Request::put(path)
            .header(header::COOKIE, &participant)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), expected, "PUT {path} for {member}");
    }
    for (cookie, workspace_id, member_id, language) in [
        (&participant, &workspace, "recipient", "ja"),
        (&second, &workspace, "second", "auto"),
        (&foreign, &beta, "recipient", "auto"),
    ] {
        let (status, settings) = call(&app, LANGUAGES, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{settings}");
        assert_eq!(settings["access"]["workspaceId"], workspace_id.as_str());
        assert_eq!(settings["access"]["memberId"], member_id);
        assert_eq!(settings["language"], language);
        assert_eq!(settings["workspaceDefault"], "en");
    }

    let schema = serde_json::to_value(crate::Api::openapi()).unwrap();
    for (template, path) in schema["paths"].as_object().unwrap() {
        if template == "/api/session"
            || template == "/api/health"
            || template == "/api/health/live"
            || template == "/api/health/ready"
            || template == "/api/authentication"
            || template == "/api/setup"
            || template.starts_with("/api/oidc/")
            // An AI assistant's OAuth discovery, registration and token routes are public; see
            // PUBLIC_ROUTES in route_guard_app/tests.rs.
            || template.starts_with("/api/oauth/")
            // The sign-in page's own routes (password, passkey, reset link, connected provider)
            // answer before any session exists; see PUBLIC_ROUTES in route_guard_app/tests.rs.
            || [
                "/api/sign-in",
                "/api/sign-in/password",
                "/api/sign-in/code",
                "/api/sign-in/reset",
                "/api/sign-in/reset/password",
                "/api/sign-in/passkey",
                "/api/sign-in/passkey/finish",
                "/api/sign-in/provider",
                "/api/sign-in/provider/callback",
            ]
            .contains(&template.as_str())
            || template.starts_with(MINE)
            || template == "/api/my-work"
            // A participant lists the trainings assigned to them and completes their own.
            || template == "/api/trainings/mine"
            // A participant reads the managed devices assigned to their own work email.
            || template == "/api/devices/mine"
        {
            continue;
        }
        let uri = example_path(template);
        for method in ["get", "post", "put", "patch", "delete"] {
            if path.get(method).is_none() {
                continue;
            }
            // IAN-122: participants can list their own change requests and pick active systems.
            if method == "get" && (template == "/api/changes" || template == "/api/changes/systems")
            {
                continue;
            }
            // IAN-930: every member reads the AI assistant switch and their own tokens.
            if method == "get" && template == "/api/ai-assistant" {
                continue;
            }
            // An identity provider reads the service provider metadata without a session; see
            // PUBLIC_ROUTES in route_guard_app/tests.rs.
            if method == "get" && template == "/api/saml/{workspace}/metadata" {
                continue;
            }
            // Every member sees the workspace's website and logo, as they see its name.
            if method == "get"
                && (template == "/api/workspace/brand" || template == "/api/workspace/logo")
            {
                continue;
            }
            // Only the request list is readable without an assignment. Keep probing
            // the document and download routes below for unassigned participants.
            if method == "get" && template == "/api/document-signatures" {
                assert_eq!(
                    call(&app, template, Some(&participant), None).await,
                    (StatusCode::OK, json!([]))
                );
                continue;
            }
            // Every member asks where feedback goes; a participant is only told it is off for them.
            if method == "get" && template == "/api/feedback" {
                assert_eq!(
                    call(&app, template, Some(&participant), None).await,
                    (StatusCode::OK, json!({"destination":"off"}))
                );
                continue;
            }
            // The two self-service operations are exercised above. Keep probing the workspace write.
            if (method == "get" && template == LANGUAGES)
                || (method == "put" && template == MY_LANGUAGE)
            {
                continue;
            }
            // Every member reads when their own session ends, and using the page keeps it.
            if template == "/api/session/activity" {
                continue;
            }
            // Every member reads how they themselves sign in (their password, recovery codes
            // and passkeys). The writes beside it stay probed: an empty body changes nothing.
            if method == "get" && template == "/api/account/sign-in" {
                continue;
            }
            // Every member reads their own notification choices and inbox.
            if method == "get"
                && (template == "/api/me/notifications/preferences"
                    || template == "/api/me/inbox"
                    || template == "/api/me/inbox/unread")
            {
                continue;
            }
            let request = Request::builder()
                .method(method.to_ascii_uppercase().as_str())
                .uri(&uri)
                .header(header::COOKIE, &participant)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(if method == "get" {
                    Body::empty()
                } else {
                    Body::from("{}")
                })
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            // A route a browser submits as a page sends a refused role back to its screen.
            let sent_back = response.status() == StatusCode::SEE_OTHER
                && response
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|location| location.to_str().ok())
                    .is_some_and(|location| location.ends_with("role_not_allowed"));
            // The provider's form reaches this public route without a session. One that holds no
            // answer goes back to the sign-in screen, and signs nobody in.
            if method == "post" && template == "/api/saml/{workspace}/acs" {
                assert_eq!(response.status(), StatusCode::SEE_OTHER);
                assert_eq!(
                    response.headers()[header::LOCATION],
                    "/?signIn=not_finished"
                );
                assert!(!response.headers().contains_key(header::SET_COOKIE));
                continue;
            }
            assert!(!response.headers().contains_key(header::CONTENT_DISPOSITION));
            if method == "get" && template == "/api/v1/openapi.json" {
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(
                    response.headers()[header::CACHE_CONTROL],
                    "public, max-age=86400"
                );
                let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
                assert_eq!(body, crate::openapi::v1::json().unwrap());
                continue;
            }
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            if method == "get" && template == "/api/example/roster" {
                assert_eq!(response.status(), StatusCode::NO_CONTENT);
                let body = to_bytes(response.into_body(), 1).await.unwrap();
                assert!(body.is_empty());
            } else {
                assert!(
                    response.status().is_client_error() || sent_back,
                    "participant got {} at {method} {uri}",
                    response.status()
                );
            }
        }
    }

    let (status, queue) = call(&app, "/api/my-work", Some(&participant), None).await;
    assert_eq!(status, StatusCode::OK, "{queue}");
    assert!(
        ["overdue", "dueToday", "dueSoon", "upcoming", "noDate"]
            .into_iter()
            .all(|group| {
                queue["groups"][group]["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|item| item["kind"] == "policy_acknowledgement")
            }),
        "{queue}"
    );

    let global = json!({"workspaceId":workspace,"memberId":"operator","requestId":"policy"});
    let mut creation = global.clone();
    creation["title"] = json!("Assigned workspace policy");
    creation["content"] = json!("Read the exact approved text.\nThis is a synthetic fixture.");
    let (status, created) = call(&app, POLICIES, Some(&operator), Some(creation)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["revision"]["policyId"].as_str().unwrap();
    let policy = format!("{POLICIES}/{id}");
    let revisions = format!("{policy}/revisions");
    let issuance = format!("{revisions}/1/acknowledgements");
    let mut grant = global.clone();
    grant["requestId"] = json!("grant");
    grant["recipientMemberId"] = json!("recipient");
    assert_eq!(
        call(&app, &issuance, Some(&operator), Some(grant.clone())).await,
        hidden
    );
    let mut review = global.clone();
    review["requestId"] = json!("review");
    review["decision"] = json!("approved");
    review["reason"] = json!("Ready for the workspace.");
    review["singleOperator"] = json!(true);
    assert_eq!(
        call(
            &app,
            &format!("{revisions}/1/review"),
            Some(&operator),
            Some(review.clone())
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let mut publication = global.clone();
    publication["requestId"] = json!("publication");
    assert_eq!(
        call(
            &app,
            &format!("{revisions}/1/publish"),
            Some(&operator),
            Some(publication.clone())
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let mut unknown_recipient = grant.clone();
    unknown_recipient["recipientMemberId"] = json!("nonexistent-member");
    assert_eq!(
        call(&app, &issuance, Some(&operator), Some(unknown_recipient)).await,
        hidden
    );

    let (left, right) = tokio::join!(
        call(&app, &issuance, Some(&operator), Some(grant.clone())),
        call(&app, &issuance, Some(&operator), Some(grant.clone()))
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    let assigned = &left.1["assignment"];
    let assigned_id = assigned["id"].as_str().unwrap();
    let detail_path = format!("{MINE}/{assigned_id}");
    let ack_path = format!("{detail_path}/acknowledge");
    assert_eq!(call(&app, &detail_path, Some(&second), None).await, hidden);
    assert_eq!(call(&app, &detail_path, Some(&foreign), None).await, hidden);
    assert_eq!(
        call(&app, &detail_path, Some(&operator), None).await,
        hidden
    );
    assert_eq!(
        call(&app, &policy, Some(&participant), None).await,
        (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}))
    );
    let (status, detail) = call(&app, &detail_path, Some(&participant), None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(
        detail["assignment"],
        crate::people::without_status(assigned)
    );
    assert_eq!(detail["policy"]["content"], created["revision"]["content"]);
    assert_eq!(detail["policy"]["revision"], 1);
    assert!(detail["policy"].get("review").is_none());
    let revision_digest = detail["policy"]["revisionDigest"].as_str().unwrap();
    let next = json!({"workspaceId":workspace,"memberId":"operator","requestId":"draft-two","expectedRevision":1,
                   "title":"Later policy","content":"Later content","changeClass":"material"});
    assert_eq!(
        call(&app, &revisions, Some(&operator), Some(next)).await.0,
        StatusCode::CREATED
    );
    let second_issuance = format!("{revisions}/2/acknowledgements");
    let mut other_grant = grant.clone();
    other_grant["recipientMemberId"] = json!("second");
    other_grant["requestId"] = json!("grant-two");
    assert_eq!(
        call(
            &app,
            &second_issuance,
            Some(&operator),
            Some(other_grant.clone())
        )
        .await,
        hidden
    );
    review["requestId"] = json!("review-two");
    publication["requestId"] = json!("publish-two");
    let next_month: String =
        sqlx::query_scalar("SELECT ((statement_timestamp() AT TIME ZONE 'UTC')::date + 30)::text")
            .fetch_one(&pool)
            .await
            .unwrap();
    publication["effectiveFrom"] = json!(next_month);
    assert_eq!(
        call(
            &app,
            &format!("{revisions}/2/review"),
            Some(&operator),
            Some(review)
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        call(
            &app,
            &format!("{revisions}/2/publish"),
            Some(&operator),
            Some(publication)
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let (status, other) = call(&app, &second_issuance, Some(&operator), Some(other_grant)).await;
    assert_eq!(status, StatusCode::CREATED, "{other}");
    let (_, mine) = call(&app, MINE, Some(&participant), None).await;
    assert_eq!(
        mine["assignments"],
        crate::people::without_status(&json!([assigned]))
    );
    assert_eq!(
        call(
            &app,
            &format!("{MINE}/{}", other["assignment"]["id"].as_str().unwrap()),
            Some(&participant),
            None
        )
        .await,
        hidden
    );
    assert_eq!(
        call(&app, &detail_path, Some(&participant), None).await,
        (StatusCode::OK, detail.clone())
    );

    let ack = json!({"workspaceId":workspace,"memberId":"recipient","requestId":"acknowledge-one","revisionDigest":revision_digest});
    let mut wrong = ack.clone();
    wrong["revisionDigest"] = json!(format!("sha256:{}", "0".repeat(64)));
    assert_eq!(
        call(&app, &ack_path, Some(&participant), Some(wrong)).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"policy_revision_digest_mismatch"})
        )
    );
    assert_eq!(
        call(&app, &ack_path, Some(&second), Some(ack.clone())).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    let (left, right) = tokio::join!(
        call(&app, &ack_path, Some(&participant), Some(ack.clone())),
        call(&app, &ack_path, Some(&participant), Some(ack.clone()))
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    assert!(left.1["assignment"]["acknowledgedAt"].as_str().is_some());
    crate::members::codes::revoke(&pool, &workspace, "recipient")
        .await
        .unwrap();
    assert_eq!(
        call(&app, &detail_path, Some(&participant), None).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    let reissued = sign_in(&pool, &app, &workspace, "recipient", Role::Participant).await;
    assert_eq!(
        call(&app, &detail_path, Some(&reissued), None).await,
        hidden
    );
    let (_, reissued_list) = call(&app, MINE, Some(&reissued), None).await;
    assert_eq!(reissued_list["assignments"], json!([]));
    let (status, retained) = call(&app, &issuance, Some(&operator), Some(grant.clone())).await;
    assert_eq!(status, StatusCode::OK, "{retained}");
    assert_eq!(retained["assignment"]["active"], false);
    assert_eq!(
        retained["assignment"]["acknowledgedAt"],
        left.1["assignment"]["acknowledgedAt"]
    );
    grant["requestId"] = json!("grant-after-reissue");
    let (status, fresh) = call(&app, &issuance, Some(&operator), Some(grant)).await;
    assert_eq!(status, StatusCode::CREATED, "{fresh}");
    assert_ne!(fresh["assignment"]["id"], assigned_id);
    assert!(fresh["assignment"]["acknowledgedAt"].is_null());
    let (_, history) = call(&app, &issuance, Some(&operator), None).await;
    assert_eq!(
        history["assignments"],
        json!([fresh["assignment"], retained["assignment"]])
    );
    let (_, activity) = call(&app, "/api/workspace/activity", Some(&operator), None).await;
    let events: Vec<_> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "policy_acknowledged")
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["policyId"], id);
    assert_eq!(events[0]["policyRevision"], 1);
    assert_eq!(events[0]["memberId"], "recipient");
    assert!(events[0].get("content").is_none());
}

fn example_path(template: &str) -> String {
    template
        .split('/')
        .enumerate()
        .map(|(index, part)| {
            if !part.starts_with('{') {
                part
            } else if index == 3 && template.starts_with("/api/checks/") {
                "policy-test-check"
            } else {
                "1"
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_SIGNED_POLICY_TEST_DATABASE_URL for a dedicated disposable PostgreSQL DB"]
async fn signed_policy_participant_uses_provisioned_identity_and_current_oidc_policy() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_SIGNED_POLICY_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let issuer = "https://fixture.invalid/realms/workspace";
    let acr = "urn:fixture:mfa";
    let generation = crate::oidc_store::activate_policy(&pool, Some(&[42; 32]), false)
        .await
        .unwrap()
        .unwrap();
    let operator = oidc_session(
        &pool,
        &workspace,
        issuer,
        acr,
        generation,
        "operator",
        Role::Operator,
    )
    .await;
    let participant = oidc_session(
        &pool,
        &workspace,
        issuer,
        acr,
        generation,
        "recipient",
        Role::Participant,
    )
    .await;
    let mut policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    policy.oidc = Some(access::OidcSessionPolicy {
        issuer: issuer.to_owned(),
        acr: acr.to_owned(),
        generation,
    });
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: policy,
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let (_, profile) = call(&app, "/api/session", Some(&participant), None).await;
    assert_eq!(profile["role"], "participant");
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(
        call(&app, POLICIES, Some(&participant), None).await,
        wrong_role
    );
    let (status,created)=call(&app,POLICIES,Some(&operator),Some(json!({"workspaceId":workspace,"memberId":"operator",
        "requestId":"policy","title":"Signed policy example","content":"Exact text published by the operator."}))).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["revision"]["policyId"].as_str().unwrap();
    let revision = format!("{POLICIES}/{id}/revisions/1");
    assert_eq!(
        call(
            &app,
            &format!("{revision}/review"),
            Some(&operator),
            Some(json!({"workspaceId":workspace,"memberId":"operator",
        "requestId":"review","decision":"approved","reason":"Prepared for staff.","singleOperator":true}))
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        call(
            &app,
            &format!("{revision}/publish"),
            Some(&operator),
            Some(json!({"workspaceId":workspace,"memberId":"operator",
        "requestId":"publish"}))
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let (status, assignment) = call(
        &app,
        &format!("{revision}/acknowledgements"),
        Some(&operator),
        Some(json!({"workspaceId":workspace,
        "memberId":"operator","requestId":"grant","recipientMemberId":"recipient"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{assignment}");
    let path = format!(
        "{MINE}/{}",
        assignment["assignment"]["id"].as_str().unwrap()
    );
    let (status, detail) = call(&app, &path, Some(&participant), None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let ack = json!({"workspaceId":workspace,"memberId":"recipient","requestId":"ack",
        "revisionDigest":detail["policy"]["revisionDigest"]});
    assert_eq!(
        call(
            &app,
            &format!("{path}/acknowledge"),
            Some(&participant),
            Some(ack.clone())
        )
        .await
        .0,
        StatusCode::CREATED
    );
    crate::oidc_store::activate_policy(&pool, Some(&[43; 32]), false)
        .await
        .unwrap();
    assert_eq!(
        call(
            &app,
            &format!("{path}/acknowledge"),
            Some(&participant),
            Some(ack)
        )
        .await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
}

async fn oidc_session(
    pool: &PgPool,
    workspace: &str,
    issuer: &str,
    acr: &str,
    generation: i64,
    member: &str,
    role: Role,
) -> String {
    let subject = format!("synthetic-{member}");
    let mut tx = pool.begin().await.unwrap();
    access::grant(&mut tx, workspace, member, role, None)
        .await
        .unwrap();
    crate::oidc_store::link(&mut tx, workspace, member, issuer, &subject)
        .await
        .unwrap();
    let identity = crate::oidc_store::member(&mut tx, workspace, issuer, &subject)
        .await
        .unwrap()
        .unwrap();
    assert!(identity.role == role);
    assert!(
        crate::oidc_store::member(&mut tx, workspace, issuer, "different-subject")
            .await
            .unwrap()
            .is_none()
    );
    let token = access::random_token().unwrap();
    let digest = access::digest_token(&token).unwrap();
    sqlx::query("INSERT INTO sessions (digest,workspace_id,member_id,authentication_method,identity_issuer,identity_subject,identity_acr,oidc_generation)
                VALUES ($1,$2,$3,'oidc',$4,$5,$6,$7)")
        .bind(digest.as_slice()).bind(workspace).bind(member).bind(issuer).bind(subject).bind(acr).bind(generation)
        .execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    policy.cookie(&token, 3600)[0]
        .1
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn any_workspace_member_can_read_and_acknowledge_only_their_own_assignment() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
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
    let admin = sign_in(&pool, &app, &workspace, "admin-op", Role::Operator).await;
    let operator = sign_in(&pool, &app, &workspace, "assigned-op", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "assigned-rev", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "assigned-test", Role::Tester).await;
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));

    // Create, approve and publish a policy.
    let (status, created) = call(
        &app,
        POLICIES,
        Some(&admin),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin-op",
            "requestId": "create-pol",
            "title": "Security Operations Policy",
            "content": "Every workspace member must read and acknowledge this policy."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let policy_id = created["revision"]["policyId"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/revisions/1/review"),
        Some(&admin),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin-op",
            "requestId": "approve-pol",
            "decision": "approved",
            "reason": "Ready for distribution.",
            "singleOperator": true,
            "effectiveFrom": sqlx::query_scalar::<_, String>("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date::text").fetch_one(&pool).await.unwrap()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Issue a distribution round directly to assigned-op by memberId.
    let (status, round) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&admin),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin-op",
            "requestId": "round-op",
            "trigger": "initial",
            "groupIds": [],
            "personIds": [],
            "memberIds": ["assigned-op"],
            "dueDays": 14,
            "saveAsPolicyDefaults": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round}");
    let op_assignment_id = round["recipients"][0]["assignmentId"]
        .as_str()
        .expect("operator recipient receives an assignmentId")
        .to_owned();

    // Directly assign reviewer and tester too.
    let mut direct_ids = Vec::new();
    for (idx, (member_id, cookie)) in [("assigned-rev", &reviewer), ("assigned-test", &tester)]
        .into_iter()
        .enumerate()
    {
        let (status, assigned) = call(
            &app,
            &format!("{POLICIES}/{policy_id}/revisions/1/acknowledgements"),
            Some(&admin),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "admin-op",
                "requestId": format!("assign-{idx}"),
                "recipientMemberId": member_id
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{assigned}");
        let aid = assigned["assignment"]["id"].as_str().unwrap().to_owned();
        direct_ids.push((member_id, cookie, aid));
    }

    // Operator sees their own assignment in /api/my-work and /api/policy-acknowledgements.
    let (status, my_work) = call(&app, "/api/my-work", Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{my_work}");
    let has_ack_in_my_work = [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ]
    .into_iter()
    .any(|group| {
        my_work["groups"][group]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| {
                item["kind"] == "policy_acknowledgement" && item["id"] == op_assignment_id.as_str()
            })
    });
    assert!(
        has_ack_in_my_work,
        "operator must see own policy assignment in /api/my-work: {my_work}"
    );

    // Admin (not the assignee) cannot read or acknowledge the operator's assignment.
    let op_detail_path = format!("{MINE}/{op_assignment_id}");
    assert_eq!(
        call(&app, &op_detail_path, Some(&admin), None).await,
        hidden
    );
    assert_eq!(
        call(
            &app,
            &format!("{op_detail_path}/acknowledge"),
            Some(&admin),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "admin-op",
                "requestId": "admin-steal-ack",
                "revisionDigest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            }))
        )
        .await,
        hidden
    );

    // Operator reads and acknowledges their own assignment; reviewer and tester do the same.
    for (member_id, cookie, aid) in
        std::iter::once(("assigned-op", &operator, op_assignment_id.clone()))
            .chain(direct_ids.into_iter())
    {
        let (status, mine) = call(&app, MINE, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{mine}");
        assert!(
            mine["assignments"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["id"] == aid.as_str()),
            "{member_id} should see own assignment {aid}: {mine}"
        );
        let detail_path = format!("{MINE}/{aid}");
        let (status, detail) = call(&app, &detail_path, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        let digest = detail["policy"]["revisionDigest"].as_str().unwrap();
        let (status, acked) = call(
            &app,
            &format!("{detail_path}/acknowledge"),
            Some(cookie),
            Some(json!({
                "workspaceId": workspace,
                "memberId": member_id,
                "requestId": format!("ack-{member_id}"),
                "revisionDigest": digest
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{acked}");
        assert_eq!(acked["assignment"]["state"], "acknowledged");
    }

    // Admin sees the operator's acknowledgement reflected in the distribution round.
    let round_id = round["round"]["id"].as_str().unwrap();
    let (status, updated_round) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds/{round_id}"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated_round}");
    assert_eq!(updated_round["recipients"][0]["state"], "acknowledged");
    assert_eq!(updated_round["counts"]["acknowledged"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn non_participant_acknowledgement_cross_workspace_deactivated_and_revoked_probes() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();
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
    let admin_a = sign_in(&pool, &app, &ws_a, "admin-a", Role::Operator).await;
    let op_a = sign_in(&pool, &app, &ws_a, "op-a", Role::Operator).await;
    let rev_a = sign_in(&pool, &app, &ws_a, "rev-a", Role::Reviewer).await;
    let test_a = sign_in(&pool, &app, &ws_a, "test-a", Role::Tester).await;
    let op_b = sign_in(&pool, &app, &ws_b, "op-b", Role::Operator).await;
    let rev_b = sign_in(&pool, &app, &ws_b, "rev-b", Role::Reviewer).await;
    let test_b = sign_in(&pool, &app, &ws_b, "test-b", Role::Tester).await;
    let hidden = (StatusCode::NOT_FOUND, json!({"error": "not_found"}));
    let today: String =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date::text")
            .fetch_one(&pool)
            .await
            .unwrap();

    // Publish policy rev 1 in ws_a.
    let (status, created) = call(
        &app,
        POLICIES,
        Some(&admin_a),
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "admin-a",
            "requestId": "probe-create",
            "title": "Workspace Isolation Policy",
            "content": "Revision 1 text."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let policy_id = created["revision"]["policyId"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/revisions/1/review"),
        Some(&admin_a),
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "admin-a",
            "requestId": "probe-approve-1",
            "decision": "approved",
            "reason": "Published.",
            "singleOperator": true,
            "effectiveFrom": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Assign op-a via distribution round, and directly assign rev-a and test-a.
    let (status, round) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/distribution/rounds"),
        Some(&admin_a),
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "admin-a",
            "requestId": "probe-round",
            "trigger": "initial",
            "groupIds": [],
            "personIds": [],
            "memberIds": ["op-a"],
            "dueDays": 14,
            "saveAsPolicyDefaults": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round}");
    let op_aid = round["recipients"][0]["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, rev_assigned) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/revisions/1/acknowledgements"),
        Some(&admin_a),
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "admin-a",
            "requestId": "probe-assign-rev",
            "recipientMemberId": "rev-a"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let rev_aid = rev_assigned["assignment"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, test_assigned) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/revisions/1/acknowledgements"),
        Some(&admin_a),
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "admin-a",
            "requestId": "probe-assign-test",
            "recipientMemberId": "test-a"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let test_aid = test_assigned["assignment"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, op_detail_r1) = call(&app, &format!("{MINE}/{op_aid}"), Some(&op_a), None).await;
    assert_eq!(status, StatusCode::OK, "{op_detail_r1}");
    let rev1_digest = op_detail_r1["policy"]["revisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Cross-workspace probes by non-participant roles (operator, reviewer, tester) get 404.
    for (member_id, cookie) in [("op-b", &op_b), ("rev-b", &rev_b), ("test-b", &test_b)] {
        assert_eq!(
            call(&app, &format!("{MINE}/{op_aid}"), Some(cookie), None).await,
            hidden
        );
        for (idx, target_ws) in [&ws_b, &ws_a].into_iter().enumerate() {
            assert_eq!(
                call(
                    &app,
                    &format!("{MINE}/{op_aid}/acknowledge"),
                    Some(cookie),
                    Some(json!({
                        "workspaceId": target_ws,
                        "memberId": member_id,
                        "requestId": format!("xws-{member_id}-{idx}"),
                        "revisionDigest": rev1_digest
                    }))
                )
                .await,
                hidden
            );
        }
    }

    // 2. Deactivated non-participant member (rev-a removed from workspace_members) receives 401.
    sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND member_id = $2")
        .bind(&ws_a)
        .bind("rev-a")
        .execute(&pool)
        .await
        .unwrap();
    let sign_in_required = (
        StatusCode::UNAUTHORIZED,
        json!({"error": "sign_in_required"}),
    );
    assert_eq!(call(&app, MINE, Some(&rev_a), None).await, sign_in_required);
    assert_eq!(
        call(&app, &format!("{MINE}/{rev_aid}"), Some(&rev_a), None).await,
        sign_in_required
    );
    assert_eq!(
        call(
            &app,
            &format!("{MINE}/{rev_aid}/acknowledge"),
            Some(&rev_a),
            Some(json!({
                "workspaceId": ws_a,
                "memberId": "rev-a",
                "requestId": "deactivated-ack",
                "revisionDigest": rev1_digest
            }))
        )
        .await,
        sign_in_required
    );

    // 3. Revision digest change (minor rev 2 takes effect): stale digest on active round returns 409,
    // and superseded direct assignment on rev 1 returns 404.
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/revisions"),
        Some(&admin_a),
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "admin-a",
            "requestId": "probe-rev2",
            "expectedRevision": 1,
            "title": "Workspace Isolation Policy",
            "content": "Revision 2 minor wording fix.",
            "changeClass": "minor",
            "changeReason": "Clarified phrasing."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/revisions/2/review"),
        Some(&admin_a),
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "admin-a",
            "requestId": "probe-approve-2",
            "decision": "approved",
            "reason": "Publish minor update.",
            "singleOperator": true,
            "effectiveFrom": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, stale_ack) = call(
        &app,
        &format!("{MINE}/{op_aid}/acknowledge"),
        Some(&op_a),
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "stale-digest-ack",
            "revisionDigest": rev1_digest
        })),
    )
    .await;
    assert_eq!(
        (status, stale_ack),
        (
            StatusCode::CONFLICT,
            json!({"error": "policy_revision_digest_mismatch"})
        )
    );
    assert_eq!(
        call(
            &app,
            &format!("{MINE}/{test_aid}/acknowledge"),
            Some(&test_a),
            Some(json!({
                "workspaceId": ws_a,
                "memberId": "test-a",
                "requestId": "superseded-direct-ack",
                "revisionDigest": rev1_digest
            }))
        )
        .await,
        hidden
    );

    // 4. Revoked/retired assignment (retiring policy closes open rounds): op-a gets 404.
    let (status, op_detail_r2) = call(&app, &format!("{MINE}/{op_aid}"), Some(&op_a), None).await;
    assert_eq!(status, StatusCode::OK, "{op_detail_r2}");
    let rev2_digest = op_detail_r2["policy"]["revisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/retire"),
        Some(&admin_a),
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "admin-a",
            "requestId": "probe-retire"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        call(&app, &format!("{MINE}/{op_aid}"), Some(&op_a), None).await,
        hidden
    );
    assert_eq!(
        call(
            &app,
            &format!("{MINE}/{op_aid}/acknowledge"),
            Some(&op_a),
            Some(json!({
                "workspaceId": ws_a,
                "memberId": "op-a",
                "requestId": "retired-ack",
                "revisionDigest": rev2_digest
            }))
        )
        .await,
        hidden
    );
}
