use super::*;

const POLICIES: &str = "/api/program/policies";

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
    // A draft keeps the language of the template text it came from. One that names none is English,
    // and a retry that names another language is not the same request.
    for (request, language, expected) in [
        ("started", None, StatusCode::CREATED),
        ("started", Some("en"), StatusCode::OK),
        ("started", Some("tr"), StatusCode::CONFLICT),
        ("unknown", Some("xx"), StatusCode::BAD_REQUEST),
        ("started-tr", Some("tr"), StatusCode::CREATED),
    ] {
        let mut body = json!({"workspaceId":ws,"memberId":"writer","requestId":request,"title":"Access","content":"Check every request.","template":{"id":"access-control-policy","version":1}});
        if let Some(language) = language {
            body["template"]["language"] = json!(language);
        }
        let result = call(&app, POLICIES, Some(&writer), Some(body)).await;
        assert_eq!(result.0, expected, "{request} {language:?}: {result:?}");
        if expected == StatusCode::CREATED {
            let id = result.1["revision"]["policyId"].as_str().unwrap();
            let read = call(&app, &format!("{POLICIES}/{id}"), Some(&writer), None)
                .await
                .1;
            assert_eq!(
                read["policy"]["template"]["language"],
                language.unwrap_or("en"),
                "{read}"
            );
        }
    }
    // Two people who finish the first setup together do not each start the same policy.
    let twice = json!({"workspaceId":ws,"memberId":"writer","requestId":"started-twice","title":"Access","content":"Check every request.","template":{"id":"access-control-policy","version":1},"onlyIfNew":true});
    let refused = call(&app, POLICIES, Some(&writer), Some(twice)).await;
    assert_eq!(refused.0, StatusCode::CONFLICT, "{refused:?}");
    assert_eq!(refused.1["error"], "already_on_register");
    // A policy sent back after its submitter left is its owner's to change, or without one every manager's.
    let gone = sign_in(&pool, &app, &ws, "gone", Role::Operator).await;
    let policies: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM program_policies WHERE workspace_id = $1 ORDER BY id OFFSET 1",
    )
    .bind(&ws)
    .fetch_all(&pool)
    .await
    .unwrap();
    for policy in &policies {
        let submit =
            json!({"workspaceId":ws,"memberId":"gone","requestId":format!("submit-{policy}")});
        let path = format!("{POLICIES}/{policy}/revisions/1/submit");
        let submitted = call(&app, &path, Some(&gone), Some(submit)).await;
        assert_eq!(submitted.0, StatusCode::CREATED, "{submitted:?}");
    }
    sqlx::query("UPDATE program_policies SET owner_member_id = 'gone' WHERE id = $1")
        .bind(policies[1])
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND member_id = 'gone'")
        .bind(&ws)
        .execute(&pool)
        .await
        .unwrap();
    for (policy, expected) in policies.iter().zip([
        json!({"kind": "members", "ids": ["writer"]}),
        json!({"kind": "capability", "name": "program_management"}),
    ]) {
        let review = json!({"workspaceId":ws,"memberId":"a","requestId":format!("back-{policy}"),"reason":"Name the owner.","decision":"changes_requested"});
        let path = format!("{POLICIES}/{policy}/revisions/1/review");
        let returned = call(&app, &path, Some(&a), Some(review)).await;
        assert_eq!(returned.0, StatusCode::CREATED, "{returned:?}");
        let told: Value = sqlx::query_scalar(
            "SELECT recipient_scope FROM notification_events
             WHERE workspace_id = $1 AND target_id = $2 AND event_kind = 'returned_for_changes'",
        )
        .bind(&ws)
        .bind(policy.to_string())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(told, expected);
    }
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
    let mut new = json!({"workspaceId":ws,"memberId":"writer","policyId":id,"revision":1,"signers":["signer","b"]});
    for outcome in ["refuse", "cancel", "sign"] {
        if outcome == "sign" {
            new["signers"] = json!(["signer", "b", "writer"]);
        }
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
        // The certificate has to show a name that is typed now.
        let mut unprintable = sign.clone();
        unprintable["fullName"] = json!("Ana லீ");
        assert_eq!(
            call(&app, &path, Some(&signer), Some(unprintable)).await,
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error":"pdf_characters_missing","characters":["ல","ீ"]})
            )
        );
        assert_eq!(
            call(&app, &path, Some(&signer), Some(sign.clone())).await,
            (StatusCode::OK, json!("pending"))
        );
        // An earlier release stored such a name. It must not keep the others from finishing.
        for stored in [
            "INSERT INTO signing_views (workspace_id,request_id,member_id,session_ref)
             VALUES ($1,$2,'writer','earlier')",
            "INSERT INTO signing_confirmations
                 (workspace_id,request_id,member_id,full_name,session_ref,source_hash)
             SELECT $1,$2,'writer','லீலா','earlier',source_hash FROM signing_confirmations
             WHERE workspace_id=$1 AND request_id=$2",
        ] {
            sqlx::query(stored)
                .bind(&ws)
                .bind(request.as_str().unwrap().parse::<i64>().unwrap())
                .execute(&pool)
                .await
                .unwrap();
        }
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
        // Both wait for a worker for seconds. A slow machine may still be reading the policy when
        // that wait begins, so its lock gets as long as they wait, and no longer.
        for (lock, row) in [
            (lock_request, request_id),
            (
                "SELECT id FROM program_policies WHERE workspace_id=$1 AND id=$2 FOR UPDATE NOWAIT",
                id.parse().unwrap(),
            ),
        ] {
            while let Err(error) = sqlx::query(lock).bind(&ws).bind(row).fetch_one(&pool).await {
                assert!(
                    !signing.is_finished() && !creating.is_finished(),
                    "locked while waiting for a worker: {error}"
                );
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
        assert!(!signing.is_finished() && !creating.is_finished());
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
            2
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
        let sealed = lopdf::Document::load_mem(&bytes).unwrap();
        let pages: Vec<u32> = sealed.get_pages().into_keys().collect();
        assert!(pages.len() >= 2);
        let text = sealed.extract_text(&pages[pages.len() - 1..]).unwrap();
        assert!(
            text.contains("Written in characters this file cannot show (writer)"),
            "{text}"
        );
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
