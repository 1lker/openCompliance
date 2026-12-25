//! Regression tests for token attribution on Control Evidence items (268-4), Vendor reviews
//! (268-5), and Remediation fix documents (268-17), plus upload 401/mid-upload revocation/cross-
//! scope/secret-hygiene (268-11), cross-workspace/reverse-scope/pagination (268-12), and
//! idempotency/orphan-cleanup/period-date/returned-request re-upload (268-13).

use std::{
    io,
    sync::{Arc, Mutex},
};

use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;

use super::*;
use crate::api_tokens::tests::{revoke, secret, stored};

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl LogBuffer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogBuffer {
    type Writer = LogWriter;
    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(Arc::clone(&self.0))
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn upload_token_401_paths_mid_upload_revocation_cross_scope_refusals_and_secret_hygiene() {
    // 268-11: expired, revoked, malformed, mid-upload-revoked tokens, cross-scope/session route
    // refusals, and 64-hex secret hygiene across tracing logs, responses, Activity and DB rows.
    let logs = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_ansi(false)
        .finish();
    async {
        let fixture = Fixture::new(DocumentLimits::default()).await;
        let control = fixture.control("Token auth coverage").await;
        let request = fixture.request(&control, "ask-auth").await;

        // Define a custom rule so push_results token and cross-scope check have a real rule.
        let (status, defined) = call(
            &fixture.app,
            "/api/custom-rules",
            Some(&fixture.operator),
            Some(json!({
                "requestId": "define-rule-auth",
                "id": "backups.auth-check",
                "title": "Backup auth check",
                "description": "Verifies backup restore.",
                "passesWhen": "Restore succeeds.",
                "failsWhen": "Restore fails.",
                "cadenceHours": 24
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{defined}");

        let upload_created = fixture
            .create_token(
                "Upload only",
                json!({"scopes":["upload_evidence"],"controls":[control],"evidenceRequests":[request]}),
            )
            .await;
        let upload_id = upload_created.body["token"]["id"].as_str().unwrap().to_owned();
        let upload_val = upload_created.body["value"].as_str().unwrap().to_owned();

        let expired_created = fixture
            .create_token(
                "Expired upload",
                json!({"scopes":["upload_evidence"],"controls":[control],"evidenceRequests":[request]}),
            )
            .await;
        let expired_id: i64 = expired_created.body["token"]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let expired_val = expired_created.body["value"].as_str().unwrap().to_owned();
        sqlx::query(
            "UPDATE api_tokens
             SET created_at = statement_timestamp() - interval '2 hours',
                 expires_at = statement_timestamp() - interval '1 hour'
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&fixture.workspace)
        .bind(expired_id)
        .execute(&fixture.pool)
        .await
        .unwrap();

        let revoked_created = fixture
            .create_token(
                "Revoked upload",
                json!({"scopes":["upload_evidence"],"controls":[control],"evidenceRequests":[request]}),
            )
            .await;
        let revoked_id = revoked_created.body["token"]["id"].as_str().unwrap().to_owned();
        let revoked_val = revoked_created.body["value"].as_str().unwrap().to_owned();
        assert_eq!(
            revoke(&fixture.app, &fixture.operator, &revoked_id).await.status,
            StatusCode::OK
        );

        let push_val = fixture
            .token(
                "Push only",
                json!({"scopes":["push_results"],"customRules":["backups.auth-check"]}),
            )
            .await;

        let wrong_secret = format!("{}_{}", upload_val.rsplit_once('_').unwrap().0, "0".repeat(64));
        for path in [control_files(&control), request_files(&request)] {
            // Expired -> 401 api_token_expired + WWW-Authenticate: Bearer
            let exp = upload(&fixture.app, &expired_val, &path, &pdf("exp")).await;
            assert_eq!(exp.status, StatusCode::UNAUTHORIZED, "{path}: {}", exp.text);
            assert_eq!(exp.error(), "api_token_expired", "{path}");
            assert_eq!(
                exp.headers.get(header::WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()),
                Some("Bearer")
            );
            // Revoked -> 401 api_token_revoked + WWW-Authenticate: Bearer
            let rev = upload(&fixture.app, &revoked_val, &path, &pdf("rev")).await;
            assert_eq!(rev.status, StatusCode::UNAUTHORIZED, "{path}: {}", rev.text);
            assert_eq!(rev.error(), "api_token_revoked", "{path}");
            assert_eq!(
                rev.headers.get(header::WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()),
                Some("Bearer")
            );
            // Malformed and wrong secret -> 401 api_token_invalid + WWW-Authenticate: Bearer
            for bad in ["not-a-token", wrong_secret.as_str()] {
                let inv = upload(&fixture.app, bad, &path, &pdf("inv")).await;
                assert_eq!(inv.status, StatusCode::UNAUTHORIZED, "{path}: {}", inv.text);
                assert_eq!(inv.error(), "api_token_invalid", "{path}");
                assert_eq!(
                    inv.headers.get(header::WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()),
                    Some("Bearer")
                );
            }
            // Push-only token on upload routes -> 403 scope_not_granted
            let push_refused = upload(&fixture.app, &push_val, &path, &pdf("push-refused")).await;
            assert_eq!(push_refused.status, StatusCode::FORBIDDEN, "{path}: {}", push_refused.text);
            assert_eq!(push_refused.error(), "scope_not_granted", "{path}");
        }

        // Upload-only token refused on /api/v1/status, /api/v1/custom-rules/{r}/results (403)
        // and on evidence read/download session routes (401).
        let status_refused = send(
            &fixture.app,
            Method::GET,
            "/api/v1/status",
            Credentials::Token(&upload_val),
            None,
        )
        .await;
        assert_eq!(status_refused.status, StatusCode::FORBIDDEN);
        assert_eq!(status_refused.error(), "scope_not_granted");

        let push_route_refused = send(
            &fixture.app,
            Method::POST,
            "/api/v1/custom-rules/backups.auth-check/results",
            Credentials::Token(&upload_val),
            Some(json!({})),
        )
        .await;
        assert_eq!(push_route_refused.status, StatusCode::FORBIDDEN);
        assert_eq!(push_route_refused.error(), "scope_not_granted");

        let member_doc = fixture.upload_member_document("read-guard", "Guarded doc", PDF).await;
        let doc_id = member_doc["document"]["id"].as_str().unwrap();
        for session_path in [
            "/api/documents".to_owned(),
            format!("/api/documents/{doc_id}/versions/1/download"),
            "/api/controls".to_owned(),
        ] {
            let refused = send(
                &fixture.app,
                Method::GET,
                &session_path,
                Credentials::Token(&upload_val),
                None,
            )
            .await;
            assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{session_path}: {}", refused.text);
        }

        // Mid-upload revocation: pass pre-stream admitted(), revoke token while body streams,
        // then finish streaming -> post-stream admitted() must refuse with 401 api_token_revoked
        // and store nothing.
        let (tx_chunks, mut rx_chunks) =
            tokio::sync::mpsc::channel::<Result<axum::body::Bytes, io::Error>>(2);
        let (first_read_tx, first_read_rx) = tokio::sync::oneshot::channel::<()>();
        let mut first_signal = Some(first_read_tx);
        let stream = futures_util::stream::poll_fn(move |cx| {
            let polled = rx_chunks.poll_recv(cx);
            if let std::task::Poll::Ready(Some(_)) = &polled
                && let Some(signal) = first_signal.take()
            {
                let _ = signal.send(());
            }
            polled
        });
        let split = PDF.len() / 2;
        tx_chunks
            .send(Ok(axum::body::Bytes::copy_from_slice(&PDF[..split])))
            .await
            .unwrap();
        let req = Request::post(format!(
            "{}?title=Mid%20revoke&classification=internal&fileName=mid.pdf&sha256={}&evidenceOn=2026-03-31",
            control_files(&control),
            sha256(PDF)
        ))
        .header(header::AUTHORIZATION, format!("Bearer {upload_val}"))
        .header(header::CONTENT_TYPE, "application/pdf")
        .header("Idempotency-Key", "mid-revoke")
        .body(Body::from_stream(stream))
        .unwrap();
        let app_clone = fixture.app.clone();
        let in_flight = tokio::spawn(async move { app_clone.oneshot(req).await.unwrap() });
        // Wait until the server has passed pre-stream admitted() and read the first chunk.
        first_read_rx.await.unwrap();
        assert_eq!(
            revoke(&fixture.app, &fixture.operator, &upload_id).await.status,
            StatusCode::OK
        );
        tx_chunks
            .send(Ok(axum::body::Bytes::copy_from_slice(&PDF[split..])))
            .await
            .unwrap();
        drop(tx_chunks);
        let mid_response = in_flight.await.unwrap();
        assert_eq!(mid_response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            mid_response
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer")
        );
        let mid_body: Value = serde_json::from_slice(
            &to_bytes(mid_response.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap();
        assert_eq!(mid_body["error"], "api_token_revoked");
        // Only the 1 member document from above exists; nothing was stored by the revoked upload.
        assert_eq!(fixture.count("evidence_documents").await, 1);
        assert_eq!(fixture.count("control_document_pins").await, 0);

        // 64-hex secret-part hygiene: appears in no tracing log, response after creation,
        // Activity event, or DB table.
        let register_text = send(
            &fixture.app,
            Method::GET,
            TOKENS,
            Credentials::Session(&fixture.operator),
            None,
        )
        .await
        .text;
        let activity_text = fixture.get(ACTIVITY).await.to_string();
        let log_text = logs.text();
        for token_value in [&upload_val, &expired_val, &revoked_val, &push_val] {
            let sec = secret(token_value);
            assert!(!log_text.contains(sec), "secret leaked to tracing logs");
            assert!(!register_text.contains(sec), "secret leaked to token register");
            assert!(!activity_text.contains(sec), "secret leaked to Activity");
            assert!(
                !stored(&fixture.pool, &fixture.workspace, sec).await,
                "secret leaked to DB tables"
            );
        }
    }
    .with_subscriber(subscriber)
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn cross_workspace_isolation_reverse_target_scope_and_choice_pagination() {
    // 268-12: foreign targets at creation (byte-identical to missing), evidenceRequests without
    // upload_evidence, choice cross-workspace isolation + >30 pagination + revised control title +
    // malformed cursor 400, foreign evidence request upload 403, reverse target isolation 403.
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let foreign = Fixture::new(DocumentLimits::default()).await;
    let foreign_control = foreign.control("Foreign secret control").await;
    let foreign_request = foreign.request(&foreign_control, "foreign-req").await;

    // 1. Foreign control and foreign evidence request at creation return 422 byte-identical to missing.
    let missing_ctrl = fixture
        .create_token(
            "Missing ctrl",
            json!({"scopes":["upload_evidence"],"controls":["999999999"]}),
        )
        .await;
    let foreign_ctrl_create = fixture
        .create_token(
            "Foreign ctrl",
            json!({"scopes":["upload_evidence"],"controls":[foreign_control]}),
        )
        .await;
    assert_eq!(foreign_ctrl_create.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(foreign_ctrl_create.error(), "unknown_evidence_target");
    assert_eq!(foreign_ctrl_create.text, missing_ctrl.text);

    let missing_req = fixture
        .create_token(
            "Missing req",
            json!({"scopes":["upload_evidence"],"evidenceRequests":["999999999"]}),
        )
        .await;
    let foreign_req_create = fixture
        .create_token(
            "Foreign req",
            json!({"scopes":["upload_evidence"],"evidenceRequests":[foreign_request]}),
        )
        .await;
    assert_eq!(foreign_req_create.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(foreign_req_create.error(), "unknown_evidence_target");
    assert_eq!(foreign_req_create.text, missing_req.text);

    // 2. evidenceRequests without upload_evidence returns 400 invalid_evidence_targets.
    let own_control = fixture.control("First control").await;
    let own_request = fixture.request(&own_control, "req-00").await;
    let without_scope = fixture
        .create_token(
            "No upload scope",
            json!({"scopes":["read_status"],"evidenceRequests":[own_request]}),
        )
        .await;
    assert_eq!(without_scope.status, StatusCode::BAD_REQUEST);
    assert_eq!(without_scope.error(), "invalid_evidence_targets");

    // 3. Revise own_control's title; choices must return the revised title, never foreign records,
    //    paginate across >30 controls and >30 waiting requests, and reject malformed cursors.
    let (status, revised) = call(
        &fixture.app,
        &format!("{CONTROLS}/{own_control}/revisions"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "revise-title",
            "expectedRevision": 1, "title": "Revised first control",
            "objective": "Review who can reach production.", "scope": "Production",
            "ownerMemberId": "operator", "applicability": "applicable", "nextReviewOn": "2030-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");

    for i in 1..32 {
        fixture
            .control_owned_by(
                &format!("Paged control {i:02}"),
                "operator",
                &format!("pctrl-{i:02}"),
            )
            .await;
    }
    for i in 1..32 {
        let (status, asked) = call(
            &fixture.app,
            &format!("{CONTROLS}/{own_control}/evidence-requests"),
            Some(&fixture.operator),
            Some(json!({
                "workspaceId": fixture.workspace, "memberId": "operator",
                "requestId": format!("preq-{i:02}"), "expectedRevision": 2,
                "assigneeMemberId": "operator",
                "prompt": format!("Upload evidence {i:02}"), "dueOn": "2030-01-02"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{asked}");
    }

    let c_page1 = fixture.get("/api/api-tokens/upload-targets/controls").await;
    assert_eq!(c_page1["controls"].as_array().unwrap().len(), 30);
    assert_eq!(c_page1["controls"][0]["title"], "Revised first control");
    let c_after = c_page1["nextAfter"].as_str().unwrap();
    let c_page2 = fixture
        .get(&format!(
            "/api/api-tokens/upload-targets/controls?after={c_after}"
        ))
        .await;
    assert_eq!(c_page2["controls"].as_array().unwrap().len(), 2);
    assert!(c_page2["nextAfter"].is_null());
    assert!(!c_page1.to_string().contains("Foreign secret control"));
    assert!(!c_page2.to_string().contains("Foreign secret control"));

    let r_page1 = fixture
        .get("/api/api-tokens/upload-targets/evidence-requests")
        .await;
    assert_eq!(r_page1["evidenceRequests"].as_array().unwrap().len(), 30);
    assert_eq!(
        r_page1["evidenceRequests"][0]["controlTitle"],
        "Revised first control"
    );
    let r_after = r_page1["nextAfter"].as_str().unwrap();
    let r_page2 = fixture
        .get(&format!(
            "/api/api-tokens/upload-targets/evidence-requests?after={r_after}"
        ))
        .await;
    assert_eq!(r_page2["evidenceRequests"].as_array().unwrap().len(), 2);
    assert!(r_page2["nextAfter"].is_null());
    assert!(
        !r_page1["evidenceRequests"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == foreign_request)
    );
    assert!(
        !r_page2["evidenceRequests"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == foreign_request)
    );

    for route in [
        "/api/api-tokens/upload-targets/controls",
        "/api/api-tokens/upload-targets/evidence-requests",
    ] {
        for bad in ["abc", "0", "-1"] {
            let answer = send(
                &fixture.app,
                Method::GET,
                &format!("{route}?after={bad}"),
                Credentials::Session(&fixture.operator),
                None,
            )
            .await;
            assert_eq!(
                answer.status,
                StatusCode::BAD_REQUEST,
                "{route}?after={bad}"
            );
        }
    }

    // 4. Request-only token gets 403 on foreign evidence request AND on its own parent control.
    let req_only = fixture
        .token(
            "Request only",
            json!({"scopes":["upload_evidence"],"evidenceRequests":[own_request]}),
        )
        .await;
    let foreign_upload = upload(
        &fixture.app,
        &req_only,
        &request_files(&foreign_request),
        &pdf("foreign-req"),
    )
    .await;
    assert_eq!(foreign_upload.status, StatusCode::FORBIDDEN);
    assert_eq!(foreign_upload.error(), "scope_not_granted");

    let parent_ctrl_upload = upload(
        &fixture.app,
        &req_only,
        &control_files(&own_control),
        &pdf("reverse-ctrl"),
    )
    .await;
    assert_eq!(parent_ctrl_upload.status, StatusCode::FORBIDDEN);
    assert_eq!(parent_ctrl_upload.error(), "scope_not_granted");
    assert_eq!(fixture.count("evidence_documents").await, 0);
    assert_eq!(foreign.count("evidence_documents").await, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn idempotency_per_token_header_validation_orphan_cleanup_dates_and_returned_reupload() {
    // 268-13: per-token idempotency keys, replay mismatches (request/control evidenceOn/second
    // control), missing & duplicate Idempotency-Key headers, fresh-bytes post-stage orphan
    // cleanup, coversFrom/coversTo, evidence_date_outside_period, evidence_date_after_upload, and
    // returned-request re-upload (attempt = 2).
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let control_a = fixture.control("Control A").await;
    let control_b = fixture.control("Control B").await;
    let request = fixture.request(&control_a, "ask-dates").await;

    let token_1 = fixture
        .token(
            "Token one",
            json!({"scopes":["upload_evidence"],"controls":[control_a, control_b],"evidenceRequests":[request]}),
        )
        .await;
    let token_2 = fixture
        .token(
            "Token two",
            json!({"scopes":["upload_evidence"],"controls":[control_a]}),
        )
        .await;

    // 1. Two tokens of the same creator reusing the same Idempotency-Key both succeed (201).
    let t1 = upload(
        &fixture.app,
        &token_1,
        &control_files(&control_a),
        &pdf("shared-key"),
    )
    .await;
    assert_eq!(t1.status, StatusCode::CREATED, "{}", t1.text);
    let t2 = upload(
        &fixture.app,
        &token_2,
        &control_files(&control_a),
        &pdf("shared-key"),
    )
    .await;
    assert_eq!(t2.status, StatusCode::CREATED, "{}", t2.text);
    assert_ne!(t1.body["documentId"], t2.body["documentId"]);

    // 2. Control replay mismatches: changed evidenceOn AND second granted control both answer 409.
    let diff_date_res = fixture
        .app
        .clone()
        .oneshot(
            Request::post(format!(
                "{}?title=March%20access%20review&classification=internal&fileName=access-review.pdf&sha256={}&evidenceOn=2026-04-01",
                control_files(&control_a),
                sha256(PDF)
            ))
            .header(header::AUTHORIZATION, format!("Bearer {token_1}"))
            .header(header::CONTENT_TYPE, "application/pdf")
            .header("Idempotency-Key", "shared-key")
            .body(Body::from(PDF.to_vec()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(diff_date_res.status(), StatusCode::CONFLICT);
    let diff_date_body: Value = serde_json::from_slice(
        &to_bytes(diff_date_res.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(diff_date_body["error"], "idempotency_key_reused");

    let second_ctrl = upload(
        &fixture.app,
        &token_1,
        &control_files(&control_b),
        &pdf("shared-key"),
    )
    .await;
    assert_eq!(second_ctrl.status, StatusCode::CONFLICT);
    assert_eq!(second_ctrl.error(), "idempotency_key_reused");

    // 3. Missing and duplicate Idempotency-Key headers -> 400 idempotency_key_required.
    let query = format!(
        "title=NoKey&classification=internal&fileName=review.pdf&sha256={}&evidenceOn=2026-03-31",
        sha256(PDF)
    );
    let omitted = fixture
        .app
        .clone()
        .oneshot(
            Request::post(format!("{}?{query}", control_files(&control_a)))
                .header(header::AUTHORIZATION, format!("Bearer {token_1}"))
                .header(header::CONTENT_TYPE, "application/pdf")
                .body(Body::from(PDF.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(omitted.status(), StatusCode::BAD_REQUEST);
    let omitted_body: Value =
        serde_json::from_slice(&to_bytes(omitted.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(omitted_body["error"], "idempotency_key_required");

    let duplicate = fixture
        .app
        .clone()
        .oneshot(
            Request::post(format!("{}?{query}", control_files(&control_a)))
                .header(header::AUTHORIZATION, format!("Bearer {token_1}"))
                .header(header::CONTENT_TYPE, "application/pdf")
                .header("Idempotency-Key", "dup-1")
                .header("Idempotency-Key", "dup-2")
                .body(Body::from(PDF.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);
    let dup_body: Value =
        serde_json::from_slice(&to_bytes(duplicate.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(dup_body["error"], "idempotency_key_required");

    // 4. Evidence-request date rules: outside declared period (400), after upload (422), then
    //    valid coversFrom/coversTo (201) + replay mismatch (409) + fresh-bytes 409 leaves 0
    //    orphan files and 0 extra documents.
    let fresh_bad_period = b"%PDF-1.7 fresh bytes outside period";
    let mut outside = pdf("outside-period");
    outside.bytes = fresh_bad_period;
    outside.sha256 = sha256(fresh_bad_period);
    outside.extra = "&coversFrom=2026-01-01&coversTo=2026-02-28";
    let outside_ans = upload(&fixture.app, &token_1, &request_files(&request), &outside).await;
    assert_eq!(
        outside_ans.status,
        StatusCode::BAD_REQUEST,
        "{}",
        outside_ans.text
    );
    assert_eq!(outside_ans.error(), "evidence_date_outside_period");
    assert_eq!(fixture.object_count(), 1); // only PDF from step 1
    assert_eq!(fixture.count("evidence_documents").await, 2);

    let fresh_future = b"%PDF-1.7 fresh bytes future date";
    let future_res = fixture
        .app
        .clone()
        .oneshot(
            Request::post(format!(
                "{}?title=Future&classification=internal&fileName=future.pdf&sha256={}&evidenceOn=2099-05-01",
                request_files(&request),
                sha256(fresh_future)
            ))
            .header(header::AUTHORIZATION, format!("Bearer {token_1}"))
            .header(header::CONTENT_TYPE, "application/pdf")
            .header("Idempotency-Key", "future-date")
            .body(Body::from(fresh_future.to_vec()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(future_res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let future_body: Value =
        serde_json::from_slice(&to_bytes(future_res.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(future_body["error"], "evidence_date_after_upload");
    assert_eq!(fixture.object_count(), 1);
    assert_eq!(fixture.count("evidence_documents").await, 2);

    let mut with_period = pdf("req-period");
    with_period.extra = "&coversFrom=2026-03-01&coversTo=2026-03-31";
    let submitted = upload(
        &fixture.app,
        &token_1,
        &request_files(&request),
        &with_period,
    )
    .await;
    assert_eq!(submitted.status, StatusCode::CREATED, "{}", submitted.text);
    let detail = fixture
        .get(&format!(
            "{CONTROLS}/{control_a}/evidence-requests/{request}"
        ))
        .await;
    assert_eq!(
        detail["request"]["submission"]["evidence"]["coversFrom"],
        "2026-03-01"
    );
    assert_eq!(
        detail["request"]["submission"]["evidence"]["coversTo"],
        "2026-03-31"
    );

    // Evidence-request replay mismatch (same key, changed coversFrom) -> 409 idempotency_key_reused.
    let mut changed_period = pdf("req-period");
    changed_period.extra = "&coversFrom=2026-03-02&coversTo=2026-03-31";
    let req_mismatch = upload(
        &fixture.app,
        &token_1,
        &request_files(&request),
        &changed_period,
    )
    .await;
    assert_eq!(
        req_mismatch.status,
        StatusCode::CONFLICT,
        "{}",
        req_mismatch.text
    );
    assert_eq!(req_mismatch.error(), "idempotency_key_reused");

    // Failing upload on already-submitted request with FRESH unreferenced bytes leaves zero orphan
    // files in EvidenceStore and zero extra evidence_documents rows.
    let fresh_orphan = b"%PDF-1.7 fresh bytes that must not stay on disk";
    let mut already = pdf("already-fresh");
    already.bytes = fresh_orphan;
    already.sha256 = sha256(fresh_orphan);
    let already_ans = upload(&fixture.app, &token_1, &request_files(&request), &already).await;
    assert_eq!(already_ans.status, StatusCode::CONFLICT);
    assert_eq!(already_ans.error(), "evidence_request_already_submitted");
    assert!(
        fixture
            .store
            .read(&crate::evidence_store::sha256(fresh_orphan))
            .await
            .is_err()
    );
    assert_eq!(fixture.count("evidence_documents").await, 3);

    // 5. Reviewer returns the submission -> request reappears in choices -> token re-uploads with
    //    a new key -> 201 Created, attempt = 2.
    let reviewer = fixture
        .member_with_presets("reviewer-mgr", &[Preset::ComplianceManager])
        .await;
    let (status, returned) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control_a}/evidence-requests/{request}/review"),
        Some(&reviewer),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "reviewer-mgr", "requestId": "return-1",
            "attempt": 1, "review": {"kind": "returned", "reason": "Include sign-off page."}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{returned}");
    let choices = fixture
        .get("/api/api-tokens/upload-targets/evidence-requests")
        .await;
    assert_eq!(choices["evidenceRequests"][0]["id"], json!(request));

    let attempt2_bytes = b"%PDF-1.7 attempt 2 with sign-off page";
    let mut attempt2 = pdf("req-attempt-2");
    attempt2.bytes = attempt2_bytes;
    attempt2.sha256 = sha256(attempt2_bytes);
    let resubmitted = upload(&fixture.app, &token_1, &request_files(&request), &attempt2).await;
    assert_eq!(
        resubmitted.status,
        StatusCode::CREATED,
        "{}",
        resubmitted.text
    );
    let after = fixture
        .get(&format!(
            "{CONTROLS}/{control_a}/evidence-requests/{request}"
        ))
        .await;
    assert_eq!(after["request"]["submission"]["attempt"], 2);
    assert_eq!(
        after["request"]["submission"]["document"]["uploadedThrough"],
        "Token one"
    );

    // Evidence sent back after its assignee left tells those who manage the program, and opens its record.
    fixture.member_with_presets("leaver", &[]).await;
    for statement in [
        "UPDATE control_evidence_requests SET assignee_member_id = 'leaver' WHERE workspace_id = $1",
        "DELETE FROM workspace_members WHERE workspace_id = $1 AND member_id = 'leaver'",
    ] {
        sqlx::query(statement)
            .bind(&fixture.workspace)
            .execute(&fixture.pool)
            .await
            .unwrap();
    }
    let (status, returned) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control_a}/evidence-requests/{request}/review"),
        Some(&reviewer),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "reviewer-mgr", "requestId": "return-2",
            "attempt": 2, "review": {"kind": "returned", "reason": "Include every page."}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{returned}");
    let told: Value = sqlx::query_scalar(
        "SELECT recipient_scope || payload || jsonb_build_object('link', link_path) FROM notification_events
         WHERE workspace_id = $1 AND event_kind = 'returned_for_changes' ORDER BY id DESC LIMIT 1",
    )
    .bind(&fixture.workspace)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(told["name"], "program_management", "{told}");
    assert_eq!(told["unassigned"], true, "{told}");
    assert_eq!(
        told["link"],
        format!("/controls?control={control_a}&request={request}")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_evidence_items_vendor_reviews_and_remediation_fix_documents_name_the_api_token() {
    // 268-4 (Evidence items), 268-5 (Vendor reviews for operator and external audit reviewer),
    // and 268-17 (Remediation fixDocument).
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let control = fixture.control("Attribution control").await;
    let token = fixture
        .token(
            "Vendor and item sync",
            json!({"scopes":["upload_evidence"],"controls":[control]}),
        )
        .await;
    let token_upload = upload(
        &fixture.app,
        &token,
        &control_files(&control),
        &pdf("token-doc"),
    )
    .await;
    assert_eq!(
        token_upload.status,
        StatusCode::CREATED,
        "{}",
        token_upload.text
    );
    let token_doc_id = token_upload.body["documentId"].as_str().unwrap().to_owned();
    let member_upload = fixture
        .upload_member_document("member-doc", "Member uploaded report", PDF)
        .await;
    let member_doc_id = member_upload["document"]["id"].as_str().unwrap().to_owned();

    // --- 268-4: Control -> Evidence items ---
    let add_item = |req_id: &str, name: &str| {
        json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": req_id,
            "name": name, "description": "Required evidence.", "type": "record",
            "cadence": "when_it_happens", "interval": null, "providingRole": "Security",
            "need": "required", "requiredWhen": null, "rule": null
        })
    };
    let (status, item_token) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/evidence-items"),
        Some(&fixture.operator),
        Some(add_item("item-token", "Token linked item")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{item_token}");
    let item_token_id = item_token["item"]["id"].as_str().unwrap().to_owned();
    let (status, item_member) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/evidence-items"),
        Some(&fixture.operator),
        Some(add_item("item-member", "Member linked item")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{item_member}");
    let item_member_id = item_member["item"]["id"].as_str().unwrap().to_owned();

    let (status, linked_token) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/evidence-items/{item_token_id}/documents"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "link-token",
            "documentId": token_doc_id, "version": 1, "evidenceOn": "2026-03-31"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked_token}");
    assert_eq!(
        linked_token["item"]["latestDocument"]["uploadedThrough"],
        "Vendor and item sync"
    );

    let (status, linked_member) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/evidence-items/{item_member_id}/documents"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "link-member",
            "documentId": member_doc_id, "version": 1, "evidenceOn": "2026-03-31"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked_member}");
    assert!(
        linked_member["item"]["latestDocument"]
            .as_object()
            .unwrap()
            .get("uploadedThrough")
            .is_none(),
        "member upload must omit uploadedThrough: {linked_member}"
    );

    let listed_items = fixture
        .get(&format!("{CONTROLS}/{control}/evidence-items"))
        .await;
    let items = listed_items["items"].as_array().unwrap();
    let found_token = items.iter().find(|i| i["id"] == item_token_id).unwrap();
    let found_member = items.iter().find(|i| i["id"] == item_member_id).unwrap();
    assert_eq!(
        found_token["latestDocument"]["uploadedThrough"],
        "Vendor and item sync"
    );
    assert!(
        found_member["latestDocument"]
            .as_object()
            .unwrap()
            .get("uploadedThrough")
            .is_none()
    );

    // --- 268-5: Vendor reviews (operator and external audit reviewer) ---
    let (status, vendor) = call(
        &fixture.app,
        "/api/vendors",
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "create-vendor",
            "name": "Northwind Cloud", "service": "Managed database hosting",
            "ownerMemberId": "operator", "dataShared": "internal", "processingRole": "processor",
            "country": "Ireland"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{vendor}");
    let vendor_id = vendor["vendor"]["id"].as_str().unwrap().to_owned();
    let (status, tiered) = call(
        &fixture.app,
        &format!("/api/vendors/{vendor_id}/tier"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "tier-vendor",
            "expectedRevision": 1,
            "answers": {"system_access": "no", "service_dependency": "no"}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{tiered}");
    let (status, approved) = call(
        &fixture.app,
        &format!("/api/vendors/{vendor_id}/approval"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "approve-vendor",
            "expectedRevision": 2, "approvedOn": "2026-03-01",
            "conditions": "Annual report on file",
            "dpaExemptionReason": "Covered by the master agreement"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    let (status, in_use) = call(
        &fixture.app,
        &format!("/api/vendors/{vendor_id}/use"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "use-vendor",
            "expectedRevision": 3
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{in_use}");
    let (status, reviewed) = call(
        &fixture.app,
        &format!("/api/vendors/{vendor_id}/reviews"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "review-vendor",
            "expectedRevision": 4, "reviewedOn": "2026-03-31",
            "report": {"documentId": token_doc_id, "version": 1},
            "questionnaire": {"documentId": member_doc_id, "version": 1},
            "certificate": {
                "name": "SOC 2 Type II", "expiresOn": "2027-03-31",
                "document": {"documentId": token_doc_id, "version": 1}
            },
            "decision": "continue", "notes": "Examined token-uploaded SOC 2 report.",
            "findings": []
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    let op_review = &reviewed["review"];
    assert_eq!(
        op_review["report"]["uploadedThrough"],
        "Vendor and item sync"
    );
    assert_eq!(
        op_review["certificate"]["document"]["uploadedThrough"],
        "Vendor and item sync"
    );
    assert!(
        op_review["questionnaire"]
            .as_object()
            .unwrap()
            .get("uploadedThrough")
            .is_none()
    );

    // Share the vendor and both pinned versions (token + member) with an external audit reviewer.
    let (status, member_pin) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/document-pins"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "pin-member-doc",
            "expectedRevision": 1, "documentId": member_doc_id, "version": 1, "evidenceOn": "2026-03-31"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{member_pin}");
    let member_pin_id = member_pin["pin"]["id"].as_str().unwrap().to_owned();
    let pins = fixture
        .get(&format!("{CONTROLS}/{control}/document-pins"))
        .await;
    let token_pin_id = pins["pins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["documentId"] == token_doc_id)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let auditor = sign_in(
        &fixture.pool,
        &fixture.app,
        &fixture.workspace,
        "vendor-auditor",
        Role::Reviewer,
    )
    .await;
    let (status, engagement) = call(
        &fixture.app,
        "/api/audit-engagements",
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator", "requestId": "vendor-eng",
            "title": "Vendor audit", "periodFrom": "2026-03-01", "periodUntil": "2026-04-30",
            "accessStartsOn": "2026-01-01", "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "vendor-auditor", "selections": [],
            "vendorIds": [vendor_id],
            "documentVersionSelections": [
                {"controlId": control, "pinId": token_pin_id},
                {"controlId": control, "pinId": member_pin_id}
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let (status, _) = call(
        &fixture.app,
        &format!(
            "/api/audit-engagements/{}/release",
            engagement["id"].as_str().unwrap()
        ),
        Some(&fixture.operator),
        Some(json!({"workspaceId": fixture.workspace, "memberId": "operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, reviewer_vendor) = call(
        &fixture.app,
        &format!("/api/vendors/{vendor_id}"),
        Some(&auditor),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reviewer_vendor}");
    let rev_review = &reviewer_vendor["reviews"][0];
    assert_eq!(
        rev_review["report"]["uploadedThrough"],
        "Vendor and item sync"
    );
    assert_eq!(
        rev_review["certificate"]["document"]["uploadedThrough"],
        "Vendor and item sync"
    );
    assert!(
        rev_review["questionnaire"]
            .as_object()
            .unwrap()
            .get("uploadedThrough")
            .is_none()
    );

    // --- 268-17: Remediation task FixDocument ---
    sign_in(
        &fixture.pool,
        &fixture.app,
        &fixture.workspace,
        "finding-tester",
        Role::Tester,
    )
    .await;
    let mut task_ids = Vec::new();
    for (req_id, title) in [
        ("f-token", "Token closed finding"),
        ("f-member", "Member closed finding"),
    ] {
        let finding_id: String = sqlx::query_scalar(
            "INSERT INTO external_findings
                 (workspace_id, created_by_member_id, request_id, title, scope,
                  tester_member_id, remediation_owner_member_id)
             VALUES ($1, 'operator', $2, $3, 'Production', 'finding-tester', 'operator')
             RETURNING id",
        )
        .bind(&fixture.workspace)
        .bind(req_id)
        .bind(title)
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
        let (status, task) = call(
            &fixture.app,
            "/api/remediations",
            Some(&fixture.operator),
            Some(json!({
                "workspaceId": fixture.workspace, "memberId": "operator",
                "requestId": format!("open-{req_id}"), "sourceKind": "external_finding",
                "sourceId": finding_id, "ownerMemberId": "operator", "severity": "high",
                "dueOn": "2030-01-02", "dueReason": "Agreed with the owner."
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{task}");
        task_ids.push(task["id"].as_str().unwrap().to_owned());
    }
    let (status, fixed_token) = call(
        &fixture.app,
        &format!("/api/remediations/{}/fix", task_ids[0]),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator",
            "documentId": token_doc_id, "documentVersion": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fixed_token}");
    assert_eq!(
        fixed_token["fixDocument"]["uploadedThrough"],
        "Vendor and item sync"
    );

    let (status, fixed_member) = call(
        &fixture.app,
        &format!("/api/remediations/{}/fix", task_ids[1]),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId": fixture.workspace, "memberId": "operator",
            "documentId": member_doc_id, "documentVersion": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fixed_member}");
    assert!(
        fixed_member["fixDocument"]
            .as_object()
            .unwrap()
            .get("uploadedThrough")
            .is_none(),
        "member fixDocument must omit uploadedThrough: {fixed_member}"
    );
    let listed_remediations = fixture.get("/api/remediations").await;
    let rem_tasks = listed_remediations["tasks"].as_array().unwrap();
    let rem_token = rem_tasks.iter().find(|t| t["id"] == task_ids[0]).unwrap();
    let rem_member = rem_tasks.iter().find(|t| t["id"] == task_ids[1]).unwrap();
    assert_eq!(
        rem_token["fixDocument"]["uploadedThrough"],
        "Vendor and item sync"
    );
    assert!(
        rem_member["fixDocument"]
            .as_object()
            .unwrap()
            .get("uploadedThrough")
            .is_none()
    );
}
