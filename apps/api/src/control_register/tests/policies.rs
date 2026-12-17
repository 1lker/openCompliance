use super::*;

const POLICIES: &str = "/api/program/policies";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn policies_publish_only_reviewed_current_versions_and_retain_the_last_publication() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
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
    let writer = sign_in(&pool, &app, &workspace, "writer", Role::Operator).await;
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "writer", Role::Operator).await;
    let creation = json!({"workspaceId":workspace,"memberId":"writer","requestId":"initial-policy",
        "title":"  Release approval policy  ","content":"Keep [literal text] and <markup>.\r\nRecord the decision."});
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for cookie in [&reviewer, &tester] {
        assert_eq!(call(&app, POLICIES, Some(cookie), None).await, wrong_role);
        assert_eq!(
            call(&app, POLICIES, Some(cookie), Some(creation.clone())).await,
            wrong_role
        );
    }
    let mut invalid = creation.clone();
    invalid["content"] = json!("a".repeat(16001));
    assert_eq!(
        call(&app, POLICIES, Some(&writer), Some(invalid)).await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );
    let mut normalized = creation.clone();
    normalized["title"] = json!("Release approval policy");
    normalized["content"] = json!("Keep [literal text] and <markup>.\nRecord the decision.");
    let (left, right) = tokio::join!(
        call(&app, POLICIES, Some(&writer), Some(creation.clone())),
        call(&app, POLICIES, Some(&writer), Some(normalized.clone()))
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    let first = &left.1["revision"];
    assert_eq!(first["revision"], 1);
    assert_eq!(first["title"], normalized["title"]);
    assert_eq!(first["content"], normalized["content"]);
    assert!(first["review"].is_null() && first["publication"].is_null());
    let id = first["policyId"].as_str().unwrap();
    let path = format!("{POLICIES}/{id}");
    let history = format!("{path}/revisions");
    let revision_path = |revision, action| format!("{history}/{revision}/{action}");
    for (cookie, refused) in [
        (&reviewer, &wrong_role),
        (&tester, &wrong_role),
        (&foreign, &hidden),
    ] {
        assert_eq!(call(&app, &path, Some(cookie), None).await, *refused);
        assert_eq!(call(&app, &history, Some(cookie), None).await, *refused);
    }
    let (status, initial) = call(&app, &path, Some(&writer), None).await;
    assert_eq!(status, StatusCode::OK, "{initial}");
    assert_eq!(initial["policy"]["currentState"], "draft");
    assert!(initial["lastPublishedRevision"].is_null());
    let approval = json!({"workspaceId":workspace,"memberId":"operator","requestId":"approve-one",
        "decision":"approved","reason":"  Ready for the workspace. "});
    let publication =
        json!({"workspaceId":workspace,"memberId":"operator","requestId":"publish-one"});
    assert_eq!(
        call(
            &app,
            &revision_path(1, "publish"),
            Some(&operator),
            Some(publication.clone())
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"revision_not_approved"})
        )
    );
    let origin_denial = Request::post(revision_path(1, "review"))
        .header(header::ORIGIN, "http://127.0.0.1:3009")
        .header(header::COOKIE, &operator)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(approval.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(origin_denial).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &app,
            &revision_path(1, "review"),
            Some(&writer),
            Some(approval.clone())
        )
        .await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    let review_path = revision_path(1, "review");
    let mut canonical = approval.clone();
    canonical["reason"] = json!("Ready for the workspace.");
    let (left, right) = tokio::join!(
        call(&app, &review_path, Some(&operator), Some(approval.clone())),
        call(&app, &review_path, Some(&operator), Some(canonical))
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    assert_eq!(
        left.1["revision"]["review"]["reviewedByMemberId"],
        "operator"
    );
    let publish_path = revision_path(1, "publish");
    let (left, right) = tokio::join!(
        call(
            &app,
            &publish_path,
            Some(&operator),
            Some(publication.clone())
        ),
        call(
            &app,
            &publish_path,
            Some(&operator),
            Some(publication.clone())
        )
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    let mut published = left.1["revision"].clone();
    assert_eq!(published["publication"]["publishedByMemberId"], "operator");

    let second_input = json!({"workspaceId":workspace,"memberId":"writer","requestId":"draft-two","expectedRevision":1,
        "title":"Release policy revision two","content":"Add a second release environment.","changeClass":"material"});
    let (status, second) = call(&app, &history, Some(&writer), Some(second_input.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let (_, detail) = call(&app, &path, Some(&writer), None).await;
    assert_eq!(detail["policy"]["currentRevision"], 2);
    assert_eq!(detail["policy"]["currentState"], "draft");
    assert_eq!(detail["policy"]["latestPublishedRevision"], 1);
    assert_eq!(detail["lastPublishedRevision"], published);
    assert_eq!(detail["currentRevision"], second["revision"]);
    assert!(detail["currentRevision"]["review"].is_null());
    let mut returned = approval.clone();
    returned["requestId"] = json!("review-two");
    returned["decision"] = json!("changes_requested");
    returned["reason"] = json!("Specify the environment owner.");
    let (status, returned) = call(
        &app,
        &revision_path(2, "review"),
        Some(&operator),
        Some(returned),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{returned}");
    assert_eq!(
        returned["revision"]["review"]["decision"],
        "changes_requested"
    );
    let mut publication_two = publication.clone();
    publication_two["requestId"] = json!("publish-two");
    assert_eq!(
        call(
            &app,
            &revision_path(2, "publish"),
            Some(&operator),
            Some(publication_two)
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"revision_not_approved"})
        )
    );
    let database_rejection=sqlx::query("INSERT INTO program_policy_publications (workspace_id,policy_id,revision,published_by_member_id,request_id,effective_from) VALUES ($1,$2,2,'operator','not-approved',(statement_timestamp() AT TIME ZONE 'UTC')::date)")
        .bind(&workspace).bind(id.parse::<i64>().unwrap()).execute(&pool).await.unwrap_err();
    assert!(
        database_rejection
            .as_database_error()
            .unwrap()
            .is_foreign_key_violation()
    );

    let mut third = second_input.clone();
    third["requestId"] = json!("draft-three");
    third["expectedRevision"] = json!(2);
    third["content"] = json!("Specify a responsible production operator.");
    let mut competing = third.clone();
    competing["requestId"] = json!("competing-draft");
    let (left, right) = tokio::join!(
        call(&app, &history, Some(&writer), Some(third)),
        call(&app, &history, Some(&writer), Some(competing))
    );
    let (created, stale) = if left.0 == StatusCode::CREATED {
        (left, right)
    } else {
        (right, left)
    };
    assert_eq!(created.0, StatusCode::CREATED, "{created:?}");
    assert_eq!(
        stale,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    let mut approve_three = approval.clone();
    approve_three["requestId"] = json!("review-three");
    let (status, third_approved) = call(
        &app,
        &revision_path(3, "review"),
        Some(&operator),
        Some(approve_three),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{third_approved}");
    let mut fourth = second_input.clone();
    fourth["requestId"] = json!("draft-four");
    fourth["expectedRevision"] = json!(3);
    fourth["content"] = json!("Specify owner and independent reviewer responsibilities.");
    let (status, fourth) = call(&app, &history, Some(&writer), Some(fourth)).await;
    assert_eq!(status, StatusCode::CREATED, "{fourth}");
    assert!(fourth["revision"]["review"].is_null());
    let mut stale_publish = publication.clone();
    stale_publish["requestId"] = json!("stale-publish-three");
    assert_eq!(
        call(
            &app,
            &revision_path(3, "publish"),
            Some(&operator),
            Some(stale_publish)
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    let mut publish_four = publication.clone();
    publish_four["requestId"] = json!("publish-four");
    assert_eq!(
        call(
            &app,
            &revision_path(4, "publish"),
            Some(&operator),
            Some(publish_four.clone())
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"revision_not_approved"})
        )
    );
    let mut approve_four = approval.clone();
    approve_four["requestId"] = json!("review-four");
    assert_eq!(
        call(
            &app,
            &revision_path(4, "review"),
            Some(&operator),
            Some(approve_four)
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let (status, latest) = call(
        &app,
        &revision_path(4, "publish"),
        Some(&operator),
        Some(publish_four),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{latest}");
    let (_, detail) = call(&app, &path, Some(&writer), None).await;
    assert_eq!(detail["policy"]["currentState"], "in_force");
    assert_eq!(detail["lastPublishedRevision"], latest["revision"]);
    assert_eq!(detail["inForceRevision"], latest["revision"]);
    assert_eq!(latest["revision"]["publication"]["supersedesRevision"], 1);
    published["state"] = json!("superseded");
    let (_, history_rows) = call(&app, &history, Some(&writer), None).await;
    assert_eq!(
        history_rows["revisions"],
        json!([
            latest["revision"],
            third_approved["revision"],
            returned["revision"],
            published.clone()
        ])
    );
    let (status, replay) = call(&app, &publish_path, Some(&operator), Some(publication)).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["revision"], published);
    let (status, root_retry) = call(&app, POLICIES, Some(&writer), Some(creation.clone())).await;
    assert_eq!(status, StatusCode::OK, "{root_retry}");
    assert_eq!(root_retry["revision"], published);
    let (status, prior_retry) = call(&app, &history, Some(&writer), Some(second_input)).await;
    assert_eq!(status, StatusCode::OK, "{prior_retry}");
    assert_eq!(prior_retry["revision"], returned["revision"]);
    let mut beta = creation;
    beta["workspaceId"] = json!(foreign_workspace);
    let (status, beta) = call(&app, POLICIES, Some(&foreign), Some(beta)).await;
    assert_eq!(status, StatusCode::CREATED, "{beta}");
    let (_, foreign_page) = call(&app, POLICIES, Some(&foreign), None).await;
    assert_eq!(foreign_page["policies"].as_array().unwrap().len(), 1);
    assert_eq!(
        foreign_page["policies"][0]["id"],
        beta["revision"]["policyId"]
    );

    sqlx::query(
        "INSERT INTO program_policy_revisions (workspace_id,policy_id,revision,title,content,created_by_member_id,request_id)
         SELECT $1,$2,n,'Historical fixture ' || n,'Fixture content','writer','history-' || n FROM generate_series(5,34) n",
    ).bind(&workspace).bind(id.parse::<i64>().unwrap()).execute(&pool).await.unwrap();
    let (_, page) = call(&app, &history, Some(&writer), None).await;
    assert_eq!(page["revisions"].as_array().unwrap().len(), 30);
    assert_eq!(page["nextBefore"], "5");
    let (_, older) = call(&app, &format!("{history}?before=5"), Some(&writer), None).await;
    assert_eq!(older["revisions"], history_rows["revisions"]);
    assert!(older["nextBefore"].is_null());
    let (_, current) = call(&app, &path, Some(&writer), None).await;
    assert_eq!(current["policy"]["currentRevision"], 34);
    assert_eq!(current["policy"]["currentState"], "draft");
    assert_eq!(current["lastPublishedRevision"], latest["revision"]);
    let (_, activity) = call(&app, "/api/workspace/activity", Some(&writer), None).await;
    let policy_events: Vec<_> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["policyId"] == id)
        .collect();
    assert_eq!(policy_events.len(), 10);
    for event in policy_events {
        assert!(
            event["policyRevision"]
                .as_i64()
                .is_some_and(|revision| (1..=4).contains(&revision))
        );
        assert!(
            event.get("content").is_none()
                && event.get("reason").is_none()
                && event.get("title").is_none()
        );
        assert!(event["controlId"].is_null() && event["checkId"].is_null());
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn named_policy_votes_and_signatures_gate_publication() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let ws = access::random_token().unwrap();
    let root = tempfile::tempdir().unwrap();
    let store = crate::evidence_store::EvidenceStore::create(root.path().join("files")).unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(store.clone()),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let app = app.layer(axum::Extension(std::sync::Arc::new(
        open_compliance_core::server_secret::EncryptionSecret::from_bytes(&[17; 32]),
    )));
    let writer = sign_in(&pool, &app, &ws, "writer", Role::Operator).await;
    let a = sign_in(&pool, &app, &ws, "a", Role::Operator).await;
    let b = sign_in(&pool, &app, &ws, "b", Role::Operator).await;
    let signer = sign_in(&pool, &app, &ws, "signer", Role::Participant).await;
    let foreign = access::random_token().unwrap();
    let other = sign_in(&pool, &app, &foreign, "writer", Role::Operator).await;
    let (_,created)=call(&app,POLICIES,Some(&writer),Some(json!({"workspaceId":ws,"memberId":"writer","requestId":"new","title":"Access","content":"Check every request."}))).await;
    let id = created["revision"]["policyId"].as_str().unwrap();
    let base = format!("{POLICIES}/{id}/revisions/1");
    let participants = format!("{base}/participants");
    for (duty, target, add) in [
        ("approver", "writer", true),
        ("approver", "writer", false),
        ("approver", "writer", false),
        ("approver", "a", true),
        ("approver", "b", true),
        ("signatory", "a", true),
        ("signatory", "a", false),
        ("signatory", "signer", true),
    ] {
        let mut body =
            json!({"workspaceId":ws,"memberId":"writer","duty":duty,"target":target,"add":add});
        let result = call(&app, &participants, Some(&writer), Some(body.clone())).await;
        assert_eq!(result.0, StatusCode::OK, "{result:?}");
        body["workspaceId"] = json!(foreign);
        assert_eq!(
            call(&app, &participants, Some(&other), Some(body)).await,
            (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
        );
    }
    let submit = json!({"workspaceId":ws,"memberId":"writer","requestId":"submit"});
    assert_eq!(
        call(&app, &format!("{base}/submit"), Some(&writer), Some(submit))
            .await
            .0,
        StatusCode::CREATED
    );
    let review = format!("{base}/review");
    let vote = |member: &str| json!({"workspaceId":ws,"memberId":member,"requestId":"vote","reason":"Verified","decision":"approved"});
    let first = call(&app, &review, Some(&a), Some(vote("a"))).await;
    assert_eq!(first.1["revision"]["state"], "in_review", "{first:?}");
    assert_eq!(
        call(&app, &review, Some(&a), Some(vote("a"))).await.0,
        StatusCode::OK
    );
    let mut own = vote("writer");
    own["singleOperator"] = json!(true);
    assert_eq!(
        call(&app, &review, Some(&writer), Some(own)).await.0,
        StatusCode::NOT_FOUND
    );
    let mut early = vote("b");
    let today: chrono::NaiveDate = sqlx::query_scalar("SELECT (now() AT TIME ZONE 'UTC')::date")
        .fetch_one(&pool)
        .await
        .unwrap();
    early["effectiveFrom"] = json!(today);
    assert_eq!(
        call(&app, &review, Some(&b), Some(early)).await.0,
        StatusCode::CONFLICT
    );
    let last = call(&app, &review, Some(&b), Some(vote("b"))).await;
    assert_eq!(last.1["revision"]["state"], "approved", "{last:?}");
    let publish = format!("{base}/publish");
    let publication = json!({"workspaceId":ws,"memberId":"b","requestId":"publish"});
    assert_eq!(
        call(&app, &publish, Some(&b), Some(publication.clone()))
            .await
            .0,
        StatusCode::CONFLICT
    );
    let (_, tasks) = call(&app, "/api/document-signatures", Some(&signer), None).await;
    let path = format!(
        "/api/document-signatures/{}",
        tasks[0]["id"].as_str().unwrap()
    );
    let sign = json!({"workspaceId":ws,"memberId":"signer","fullName":"Morgan Lee","consent":true});
    assert_eq!(
        call(&app, &path, Some(&signer), Some(sign.clone())).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &app,
            &path,
            Some(&a),
            Some(json!({"workspaceId":ws,"memberId":"a"}))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &app,
            &path,
            Some(&signer),
            Some(json!({"workspaceId":ws,"memberId":"signer"}))
        )
        .await
        .1["content"],
        "Check every request."
    );
    let reopen = json!({"workspaceId":ws,"memberId":"signer"});
    assert_eq!(
        call(&app, &path, Some(&signer), Some(reopen)).await.0,
        StatusCode::OK
    );
    let signed = call(&app, &path, Some(&signer), Some(sign.clone())).await;
    assert_eq!(signed.0, StatusCode::OK, "{signed:?}");
    assert_eq!(
        call(&app, &path, Some(&signer), Some(sign)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&app, &publish, Some(&b), Some(publication)).await.0,
        StatusCode::CREATED
    );
    // Retries, refused actions and the rolled-back early publication leave no extra events.
    let (status, activity) = call(
        &app,
        "/api/workspace/activity?reads=include",
        Some(&writer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let events = activity["events"].as_array().unwrap();
    for (kind, member, actor) in [
        ("policy_approver_added", "a", Some("writer")),
        ("policy_approver_added", "b", Some("writer")),
        ("policy_approver_removed", "writer", Some("writer")),
        ("policy_signatory_added", "signer", Some("writer")),
        ("policy_signatory_removed", "a", Some("writer")),
        ("policy_approval_recorded", "a", None),
        ("policy_revision_reviewed", "b", None),
        ("policy_signature_viewed", "signer", None),
        ("policy_revision_signed", "signer", None),
    ] {
        let mut matches = events.iter().filter(|event| {
            event["kind"] == kind && event["memberId"] == member && event["policyId"] == id
        });
        let event = matches.next().unwrap_or_else(|| panic!("missing {kind}"));
        assert_eq!(event["actorMemberId"].as_str(), actor);
        assert_eq!(event["policyRevision"], 1);
        assert!(matches.next().is_none(), "duplicate {kind}");
    }
    let unassigned = sign_in(&pool, &app, &ws, "unassigned", Role::Participant).await;
    for file in ["signed", "certificate"] {
        let download = format!("{path}/{file}");
        for denied in [&other, &unassigned] {
            assert_eq!(
                call(&app, &download, Some(denied), None).await,
                (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
            );
        }
    }
    let (pdf, cert): (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT signed_pdf,certificate FROM document_signatures WHERE workspace_id=$1",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(pdf.starts_with(b"%PDF-") && cert.starts_with(b"%PDF-"));

    let requests = "/api/signature-requests";
    let inbox = "/api/document-signatures?requests=true";
    assert_eq!(
        call(&app, requests, Some(&signer), None).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, inbox, Some(&unassigned), None).await.1["items"],
        json!([])
    );
    let new = json!({"workspaceId":ws,"memberId":"writer","policyId":id,"revision":1,"signers":["signer","b"]});
    for outcome in ["refuse", "cancel", "sign"] {
        let (status, request) = call(
            &app,
            &format!("{requests}/new"),
            Some(&writer),
            Some(new.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{request}");
        let path = format!("{requests}/{}", request.as_str().unwrap());
        let (_, list) = call(&app, inbox, Some(&signer), None).await;
        let hash = &list["items"][0]["sourceHash"];
        assert!(hash.is_string(), "{list}");
        let sign = json!({"workspaceId":ws,"memberId":"signer","action":"sign","fullName":"Ada","consent":true,"sourceHash":hash});
        for denied in [&other, &unassigned, &a] {
            assert_eq!(
                call(&app, &format!("{path}/source"), Some(denied), None).await,
                (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
            );
        }
        for (cookie, mut body) in [(&writer, sign.clone()), (&signer, sign.clone())] {
            if cookie == &signer {
                body["sourceHash"] = json!("changed");
            }
            assert!(
                call(&app, &path, Some(cookie), Some(body))
                    .await
                    .0
                    .is_client_error()
            );
        }
        assert!(
            call(&app, &path, Some(&signer), Some(sign.clone()))
                .await
                .0
                .is_client_error()
        );
        for cookie in [&signer, &b] {
            let source = app
                .clone()
                .oneshot(
                    Request::get(format!("{path}/source"))
                        .header(header::COOKIE, cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(source.status(), StatusCode::OK);
            let body = to_bytes(source.into_body(), usize::MAX).await.unwrap();
            assert_eq!(crate::evidence_store::sha256(&body), hash.as_str().unwrap());
        }
        if outcome != "sign" {
            let (cookie, actor) = if outcome == "cancel" {
                (&writer, "writer")
            } else {
                (&signer, "signer")
            };
            assert_eq!(
                call(
                    &app,
                    &path,
                    Some(cookie),
                    Some(json!({"workspaceId":ws,"memberId":actor,"action":outcome}))
                )
                .await
                .0,
                StatusCode::OK
            );
            assert!(
                call(&app, &path, Some(&signer), Some(sign))
                    .await
                    .0
                    .is_client_error()
            );
            assert_eq!(
                call(&app, &format!("{path}/signed"), Some(&writer), None)
                    .await
                    .0,
                StatusCode::NOT_FOUND
            );
            continue;
        }
        assert_eq!(
            call(&app, &path, Some(&signer), Some(sign.clone())).await,
            (StatusCode::OK, json!("pending"))
        );
        let mut last = sign;
        last["memberId"] = json!("b");
        last["fullName"] = json!("Bob");
        let request_id: i64 = request.as_str().unwrap().parse().unwrap();
        let lock_request =
            "SELECT id FROM signing_requests WHERE workspace_id=$1 AND id=$2 FOR UPDATE NOWAIT";
        // While the renderer is busy neither pass holds its row lock. A timed-out
        // final signature can be retried without leaving a partial confirmation.
        let slots = open_compliance_controls::pdf_process::hold_every_stamp_slot().await;
        let signing = tokio::spawn({
            let (app, path, cookie, input) = (app.clone(), path.clone(), b.clone(), last.clone());
            async move { call(&app, &path, Some(&cookie), Some(input)).await }
        });
        let creating = tokio::spawn({
            let (app, cookie, input) = (app.clone(), writer.clone(), new.clone());
            async move {
                call(
                    &app,
                    "/api/signature-requests/new",
                    Some(&cookie),
                    Some(input),
                )
                .await
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(!signing.is_finished() && !creating.is_finished());
        sqlx::query(lock_request)
            .bind(&ws)
            .bind(request_id)
            .fetch_one(&pool)
            .await
            .expect("request unlocked during sealing");
        sqlx::query(
            "SELECT id FROM program_policies WHERE workspace_id=$1 AND id=$2 FOR UPDATE NOWAIT",
        )
        .bind(&ws)
        .bind(id.parse::<i64>().unwrap())
        .fetch_one(&pool)
        .await
        .expect("policy unlocked during source check");
        assert_eq!(signing.await.unwrap().0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(creating.await.unwrap().0, StatusCode::SERVICE_UNAVAILABLE);
        drop(slots);
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM signing_confirmations WHERE workspace_id=$1 AND request_id=$2"
            )
            .bind(&ws)
            .bind(request_id)
            .fetch_one(&pool)
            .await
            .unwrap(),
            1
        );

        assert_eq!(
            call(&app, &path, Some(&b), Some(last)).await,
            (StatusCode::OK, json!("completed"))
        );
        sqlx::query("DELETE FROM document_seal_keys WHERE workspace_id=$1")
            .bind(&ws)
            .execute(&pool)
            .await
            .unwrap();
        // A completed download must finish even with every PDF worker occupied.
        let slots = open_compliance_controls::pdf_process::hold_every_stamp_slot().await;
        let waiting = tokio::spawn({
            let (app, url, cookie) = (app.clone(), format!("{path}/signed"), signer.clone());
            async move {
                app.oneshot(
                    Request::get(url)
                        .header(header::COOKIE, cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        sqlx::query(lock_request)
            .bind(&ws)
            .bind(request_id)
            .fetch_one(&pool)
            .await
            .expect("no request lock during download");
        let download =
            tokio::time::timeout(open_compliance_controls::pdf_process::STAMP_TIME, waiting)
                .await
                .expect("signed download must not wait for a slot")
                .unwrap();
        assert_eq!(download.status(), StatusCode::OK);
        let downloaded = to_bytes(download.into_body(), usize::MAX).await.unwrap();
        let proof = format!("{path}/proof");
        let (status, receipt) = call(&app, &proof, Some(&signer), None).await;
        assert_eq!(status, StatusCode::OK);
        drop(slots);
        assert_eq!(
            receipt["sha256"],
            crate::evidence_store::sha256(&downloaded)
        );
        // Deleting an unrelated attachment with identical content must preserve
        // both immutable references, even after the signing key is retired.
        for digest in [hash.as_str().unwrap(), receipt["sha256"].as_str().unwrap()] {
            crate::evidence_documents::discard_unreferenced_for_test(&pool, &store, digest).await;
            assert!(
                store.read(digest).await.is_ok(),
                "removed live signature evidence"
            );
        }
        let bytes = store
            .read(receipt["sha256"].as_str().unwrap())
            .await
            .unwrap();
        assert!(lopdf::Document::load_mem(&bytes).unwrap().get_pages().len() >= 2);
        assert_eq!(
            call(&app, &proof, Some(&a), None).await.0,
            StatusCode::NOT_FOUND
        );
    }

    use base64::{Engine, engine::general_purpose::STANDARD};
    // The writer omits ObjStm objects. Save a same-length placeholder, then
    // restore the PDF name without changing the cross-reference offsets.
    let mut compressed = lopdf::Document::load_mem(&pdf).unwrap();
    compressed.add_object(lopdf::Stream::new(
        lopdf::dictionary! {"Type"=>"ObjTmp","N"=>1,"First"=>4},
        b"9 0 null".to_vec(),
    ));
    let mut object_stream = Vec::new();
    compressed.save_to(&mut object_stream).unwrap();
    let marker = object_stream
        .windows(7)
        .position(|w| w == b"/ObjTmp")
        .unwrap();
    object_stream[marker..marker + 7].copy_from_slice(b"/ObjStm");
    assert!(object_stream.windows(7).any(|w| w == b"/ObjStm"));
    let mut active = lopdf::Document::load_mem(&pdf).unwrap();
    active.catalog_mut().unwrap().set(
        "OpenAction",
        lopdf::dictionary! {"S"=>"JavaScript","JS"=>lopdf::Object::string_literal("void(0)")},
    );
    let mut unsafe_bytes = Vec::new();
    active.save_to(&mut unsafe_bytes).unwrap();
    for (bytes, expected) in [
        (b"%PDF-invalid".as_slice(), StatusCode::BAD_REQUEST),
        (&unsafe_bytes, StatusCode::BAD_REQUEST),
        (&object_stream, StatusCode::BAD_REQUEST),
        (&pdf, StatusCode::OK),
    ] {
        let input = json!({"workspaceId":ws,"memberId":"writer","title":"Agreement","agreement":STANDARD.encode(bytes),"signers":["signer"]});
        assert_eq!(
            call(&app, &format!("{requests}/new"), Some(&writer), Some(input))
                .await
                .0,
            expected,
            "PDF length {}",
            bytes.len()
        );
    }

    // A closed cursor never leaks other workspaces or repeats pending requests.
    let (_, mine) = call(
        &app,
        &format!("{inbox}&personal=true&policyId={id}"),
        Some(&signer),
        None,
    )
    .await;
    assert_eq!(mine["items"].as_array().unwrap().len(), 1);
    assert_eq!(mine["items"][0]["state"], "completed");
    let (_, other_page) = call(
        &app,
        &format!("{requests}?before=closed:100"),
        Some(&other),
        None,
    )
    .await;
    assert_eq!(other_page["items"], json!([]));
}
