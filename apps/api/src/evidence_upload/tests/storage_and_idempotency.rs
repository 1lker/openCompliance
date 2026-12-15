//! Regression tests for P1 blob-deletion concurrency (268-1), cross-credential idempotency
//! isolation (268-2), 1-connection pool cleanup deadlock (268-3), and normalized fileName replay
//! matching (268-15).

use std::time::Duration;

use axum::body::Bytes;
use sqlx::postgres::PgPoolOptions;

use super::*;
use crate::{
    access::Member,
    evidence_documents::{
        self, Classification, NewDocumentFields, OwnerCheck, Received,
        discard_unreferenced_for_test,
    },
};

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn invalid_or_already_submitted_request_upload_never_deletes_an_unreferenced_concurrent_object()
 {
    // 268-1 Part A: an ineligible evidence-request upload must fail BEFORE staging or touching
    // EvidenceStore, so an object written by a concurrent uncommitted upload is never deleted.
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let control = fixture.control("Concurrent blob safety").await;
    let request = fixture.request(&control, "ask-concurrent").await;
    let token = fixture
        .token(
            "Concurrent script",
            json!({"scopes":["upload_evidence"],"evidenceRequests":[request]}),
        )
        .await;

    // Submit the request first with bytes A.
    let first = upload(
        &fixture.app,
        &token,
        &request_files(&request),
        &pdf("first-submit"),
    )
    .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text);

    // Simulate concurrent Upload A having written fresh PDF bytes D to EvidenceStore before its
    // DB transaction commits (so no committed row references D yet).
    let fresh_bytes = b"%PDF-1.7 fresh concurrent object bytes from upload A";
    let fresh_digest = fixture.store.write(fresh_bytes.to_vec()).await.unwrap();
    let fresh_file = File {
        key: "second-submit",
        content_type: "application/pdf",
        file_name: "fresh.pdf",
        bytes: fresh_bytes,
        sha256: sha256(fresh_bytes),
        extra: "",
    };

    // Upload B hits 409 evidence_request_already_submitted with identical bytes D.
    let refused = upload(&fixture.app, &token, &request_files(&request), &fresh_file).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.text);
    assert_eq!(refused.error(), "evidence_request_already_submitted");

    // Upload A's blob D must STILL exist in EvidenceStore!
    assert_eq!(
        fixture.store.read(&fresh_digest).await.unwrap(),
        fresh_bytes,
        "already-submitted upload deleted a concurrent uncommitted object"
    );

    // Same check for a future evidenceOn (422 evidence_date_after_upload) on an open request.
    let open_request = fixture.request(&control, "ask-future").await;
    let open_token = fixture
        .token(
            "Future script",
            json!({"scopes":["upload_evidence"],"evidenceRequests":[open_request]}),
        )
        .await;
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::post(format!(
                "{}?title=Future&classification=internal&fileName=fresh.pdf&sha256={}&evidenceOn=2099-01-01",
                request_files(&open_request),
                sha256(fresh_bytes)
            ))
            .header(header::AUTHORIZATION, format!("Bearer {open_token}"))
            .header(header::CONTENT_TYPE, "application/pdf")
            .header("Idempotency-Key", "future-key")
            .body(Body::from(fresh_bytes.to_vec()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        fixture.store.read(&fresh_digest).await.unwrap(),
        fresh_bytes,
        "future-dated upload deleted a concurrent uncommitted object"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn discard_unreferenced_waits_for_concurrent_uncommitted_stage_document_on_the_same_digest() {
    // 268-1 Part B: per-digest synchronization between EvidenceStore write+commit and
    // discard_unreferenced prevents a rolling-back upload from deleting an object while another
    // transaction holding the same digest has written the blob and has not committed yet.
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let state = AppState {
        pool: fixture.pool.clone(),
        evidence_store: Some(fixture.store.clone()),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let member = Member::new(
        &fixture.workspace,
        "operator",
        Role::Operator,
        &[Preset::Administrator, Preset::ComplianceManager],
    );

    // 1. Committed writer: discard_unreferenced must wait and keep the object once tx commits.
    let commit_bytes = b"%PDF-1.7 concurrent committed upload object";
    let commit_digest = crate::evidence_store::sha256(commit_bytes);
    let mut tx = fixture.pool.begin().await.unwrap();
    let mut wrote = false;
    let staged = evidence_documents::stage_document(
        &state,
        &mut tx,
        &member,
        NewDocumentFields {
            title: "Concurrent committed doc",
            classification: Classification::Internal,
            owner_member_id: "operator",
            request_id: "concurrent-commit-req",
            evidence_request: None,
            api_token_id: None,
        },
        Received {
            digest: commit_digest.clone(),
            content_type: "application/pdf".to_owned(),
            file_name: "committed.pdf".to_owned(),
            bytes: Bytes::from_static(commit_bytes),
        },
        OwnerCheck::FromRecord,
        &mut wrote,
    )
    .await
    .expect("stage_document succeeds for committed writer");
    assert!(matches!(staged, evidence_documents::Staged::Created(_)));
    assert!(wrote);

    // Launch discard_unreferenced concurrently while tx is STILL uncommitted.
    let pool_clone = fixture.pool.clone();
    let store_clone = fixture.store.clone();
    let digest_clone = commit_digest.clone();
    let cleaner = tokio::spawn(async move {
        discard_unreferenced_for_test(&pool_clone, &store_clone, &digest_clone).await;
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    // The cleaner must still be blocked on the advisory lock and must NOT have deleted the blob.
    assert!(
        !cleaner.is_finished(),
        "discard_unreferenced did not synchronize with uncommitted stage_document"
    );
    assert_eq!(
        fixture.store.read(&commit_digest).await.unwrap(),
        commit_bytes
    );

    // Commit tx; cleaner now wakes up, observes the committed version row, and keeps the blob.
    tx.commit().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), cleaner)
        .await
        .expect("cleaner completes after commit")
        .unwrap();
    assert_eq!(
        fixture.store.read(&commit_digest).await.unwrap(),
        commit_bytes,
        "committed object was removed by concurrent discard_unreferenced"
    );

    // 2. Rolled-back writer: discard_unreferenced waits, sees no committed row, and removes it.
    let rollback_bytes = b"%PDF-1.7 concurrent rolled-back upload object";
    let rollback_digest = crate::evidence_store::sha256(rollback_bytes);
    let mut tx2 = fixture.pool.begin().await.unwrap();
    let mut wrote2 = false;
    evidence_documents::stage_document(
        &state,
        &mut tx2,
        &member,
        NewDocumentFields {
            title: "Concurrent rolled-back doc",
            classification: Classification::Internal,
            owner_member_id: "operator",
            request_id: "concurrent-rollback-req",
            evidence_request: None,
            api_token_id: None,
        },
        Received {
            digest: rollback_digest.clone(),
            content_type: "application/pdf".to_owned(),
            file_name: "rolled-back.pdf".to_owned(),
            bytes: Bytes::from_static(rollback_bytes),
        },
        OwnerCheck::FromRecord,
        &mut wrote2,
    )
    .await
    .expect("stage_document succeeds for rolled-back writer");
    assert!(wrote2);

    let pool_clone = fixture.pool.clone();
    let store_clone = fixture.store.clone();
    let digest_clone = rollback_digest.clone();
    let cleaner2 = tokio::spawn(async move {
        discard_unreferenced_for_test(&pool_clone, &store_clone, &digest_clone).await;
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    tx2.rollback().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), cleaner2)
        .await
        .expect("cleaner completes after rollback")
        .unwrap();
    assert!(
        fixture.store.read(&rollback_digest).await.is_err(),
        "unreferenced object was left behind after rollback"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn stage_document_failure_does_not_deadlock_on_a_single_connection_pool_and_removes_the_blob()
{
    // 268-3: a failure inside store_version after writing to EvidenceStore must roll back tx
    // before discard_unreferenced acquires a connection from the pool.
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let single_pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(2))
        .connect_with(crate::test_support::test_connect_options(&url))
        .await
        .unwrap();
    let state = AppState {
        pool: single_pool.clone(),
        evidence_store: Some(fixture.store.clone()),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let member = Member::new(
        &fixture.workspace,
        "operator",
        Role::Operator,
        &[Preset::Administrator, Preset::ComplianceManager],
    );
    let orphan_bytes = b"%PDF-1.7 single connection pool failure test";
    let orphan_digest = crate::evidence_store::sha256(orphan_bytes);
    let tx = single_pool.begin().await.unwrap();
    // Non-existent api_token_id fails the FK on evidence_document_versions AFTER received.write().
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        evidence_documents::create_document(
            &state,
            tx,
            member,
            NewDocumentFields {
                title: "Fails on FK after blob write",
                classification: Classification::Internal,
                owner_member_id: "operator",
                request_id: "single-conn-fail",
                evidence_request: None,
                api_token_id: Some(999_999_999),
            },
            Received {
                digest: orphan_digest.clone(),
                content_type: "application/pdf".to_owned(),
                file_name: "fail.pdf".to_owned(),
                bytes: Bytes::from_static(orphan_bytes),
            },
            OwnerCheck::FromRecord,
        ),
    )
    .await
    .expect("create_document must not deadlock on a 1-connection pool");
    assert!(result.is_err());
    assert!(
        fixture.store.read(&orphan_digest).await.is_err(),
        "orphan blob was not removed after single-connection failure"
    );
    single_pool.close().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn member_request_ids_and_token_idempotency_keys_never_collide_or_replay_across_credentials()
{
    // 268-2: member session requestId "api-token-{id}-sync" must never collide with or be replayed
    // by token {id} sending Idempotency-Key: sync across documents, pins, or request submissions.
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let control = fixture.control("Idempotency isolation").await;
    let request_for_member = fixture.request(&control, "ask-member-key").await;
    let request_for_token = fixture.request(&control, "ask-token-key").await;
    let created = fixture
        .create_token(
            "Isolation script",
            json!({
                "scopes": ["upload_evidence"],
                "controls": [control],
                "evidenceRequests": [request_for_token],
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text);
    let token_id = created.body["token"]["id"].as_str().unwrap().to_owned();
    let token_value = created.body["value"].as_str().unwrap().to_owned();

    // Creator uses the old colliding format "api-token-{token_id}-sync" in browser session routes.
    let colliding = format!("api-token-{token_id}-sync");
    let member_doc = fixture
        .upload_member_document(&colliding, "Member doc with colliding key", PDF)
        .await;
    let member_doc_id = member_doc["document"]["id"].as_str().unwrap().to_owned();

    // Pin that document with the same colliding requestId.
    let (status, pin) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/document-pins"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": colliding,
            "expectedRevision": 1, "documentId": member_doc_id, "version": 1, "evidenceOn": "2026-03-31"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pin}");

    // Submit an evidence request with the same colliding requestId.
    let (status, submitted) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/evidence-requests/{request_for_member}/submit"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": colliding,
            "submission": {
                "kind": "document", "title": "Member submission",
                "documentId": member_doc_id, "version": 1, "evidenceOn": "2026-03-31"
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");

    // Now the token uploads with Idempotency-Key: sync to the control: must create (201), not
    // collide (500/409) and not replay the member's unlabelled document (200).
    let token_ctrl = upload(
        &fixture.app,
        &token_value,
        &control_files(&control),
        &pdf("sync"),
    )
    .await;
    assert_eq!(
        token_ctrl.status,
        StatusCode::CREATED,
        "{}",
        token_ctrl.text
    );
    assert_ne!(token_ctrl.body["documentId"], json!(member_doc_id));

    // And a second key on the evidence request also stays disjoint from member submissions.
    let colliding_req = format!("api-token-{token_id}-reqsync");
    let (status, _) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/document-pins"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": colliding_req,
            "expectedRevision": 1, "documentId": member_doc_id, "version": 1, "evidenceOn": "2026-03-31"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let token_req = upload(
        &fixture.app,
        &token_value,
        &request_files(&request_for_token),
        &pdf("reqsync"),
    )
    .await;
    assert_eq!(token_req.status, StatusCode::CREATED, "{}", token_req.text);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn trimmed_file_name_retry_replays_cleanly_on_evidence_request_uploads() {
    // 268-15: request_digest must hash normalized received.file_name, not untrimmed input.
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let control = fixture.control("Trimmed filename replay").await;
    let request = fixture.request(&control, "ask-trim").await;
    let token = fixture
        .token(
            "Trim script",
            json!({"scopes":["upload_evidence"],"evidenceRequests":[request]}),
        )
        .await;

    let mut padded = pdf("trim-key");
    padded.file_name = "%20review.pdf%20";
    let first = upload(&fixture.app, &token, &request_files(&request), &padded).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text);
    assert_eq!(first.body["fileName"], "review.pdf");

    let mut trimmed = pdf("trim-key");
    trimmed.file_name = "review.pdf";
    let retry = upload(&fixture.app, &token, &request_files(&request), &trimmed).await;
    assert_eq!(retry.status, StatusCode::OK, "{}", retry.text);
    assert_eq!(retry.body["documentId"], first.body["documentId"]);
}
