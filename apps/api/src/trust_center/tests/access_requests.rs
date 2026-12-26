//! Trust Center access requests (IAN-76) through the router: request, approve with an NDA,
//! pinned versions, downloads, new links, revocation, expiry, declines, limits and isolation.

use super::*;
use crate::framework_packs::publisher::fixtures::{part, questionnaire_book};

async fn publish(fx: &Fixture, request_id: &str, document_id: &str, access: &str) -> String {
    let (status, body) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": request_id,
            "documentId": document_id,
            "confirmNonPublicDisclosure": true,
            "access": access,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["document"]["access"], access);
    body["document"]["id"].as_str().unwrap().to_owned()
}

async fn ask(fx: &Fixture, slug: &str, email: &str, documents: &[&str]) -> (StatusCode, Value) {
    call_json(
        &fx.app,
        Method::POST,
        &format!("/api/public/trust-center/{slug}/access-requests"),
        None,
        // The team reads both names without the characters that are not shown.
        Some(json!({
            "name": "Ana\u{200b} Lopez\u{202e}",
            "email": email,
            "organisation": "\u{202e}Example Buyer Ltd",
            "purpose": "Vendor security review",
            "documentIds": documents,
        })),
    )
    .await
}

/// Opens the link of the newest confirmation email to `email`. Its token is only in the email, so the
/// row gets a known one.
async fn confirm(fx: &Fixture, slug: &str, email: &str) -> StatusCode {
    let token = access::random_token().unwrap();
    sqlx::query(
        "UPDATE trust_center_unconfirmed_requests SET token_digests = ARRAY[$3::bytea]
         WHERE workspace_id = $1 AND id = (SELECT max(id) FROM trust_center_unconfirmed_requests
             WHERE workspace_id = $1 AND requester_email = $2)",
    )
    .bind(&fx.workspace)
    .bind(email)
    .bind(access::digest_token(&token).unwrap().as_slice())
    .execute(&fx.pool)
    .await
    .unwrap();
    let path = format!("/api/public/trust-center/{slug}/access-requests/unconfirmed");
    let body = Some(json!({ "token": token }));
    let (status, shown) = call_json(&fx.app, Method::POST, &path, None, body).await;
    if slug == fx.workspace {
        assert_eq!(shown["email"], email, "{shown}");
        // The owner of the address sees all the team will read under it.
        let read = json!([shown["name"], shown["organisation"], shown["purpose"]]);
        assert!(
            read == json!(["Ana Lopez", "Example Buyer Ltd", "Vendor security review"])
                || read == json!(["Ece Demir", "Example Ltd", null]),
            "{shown}"
        );
        assert_eq!(shown["documents"].as_array().unwrap().len(), 1);
    } else {
        assert_eq!(status, StatusCode::NOT_FOUND, "{shown}");
    }
    let path = format!("/api/public/trust-center/{slug}/access-requests/confirm");
    let mut answers = Vec::new();
    for _ in 0..2 {
        let body = Some(json!({ "token": token }));
        answers.push(call_json(&fx.app, Method::POST, &path, None, body).await.0);
    }
    assert_eq!(answers[1], StatusCode::NOT_FOUND, "a link works once");
    answers[0]
}

async fn requests(fx: &Fixture) -> Value {
    let (status, body) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center/access-requests",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

async fn decide(fx: &Fixture, id: &str, action: &str, extra: Value) -> (StatusCode, Value) {
    let mut body = json!({ "workspaceId": fx.workspace, "memberId": "priya" });
    if let (Some(target), Some(source)) = (body.as_object_mut(), extra.as_object()) {
        target.extend(source.clone());
    }
    call_json(
        &fx.app,
        Method::POST,
        &format!("/api/trust-center/access-requests/{id}/{action}"),
        Some(&fx.operator),
        Some(body),
    )
    .await
}

fn token_of(path: &str) -> String {
    path.rsplit('/').next().unwrap().to_owned()
}

async fn pending_id(fx: &Fixture, email: &str) -> String {
    requests(fx).await["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["requesterEmail"] == email && r["status"] == "pending")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn request_approve_accept_terms_download_reissue_and_revoke() {
    a_paused_copy_approves_nothing_by_domain().await;
    let fx = fixture().await;
    let actor = UploadActor {
        app: &fx.app,
        workspace: &fx.workspace,
        member: "priya",
        cookie: &fx.operator,
    };
    let overview_bytes = one_page_pdf("security overview");
    let report_v1 = one_page_pdf("SOC 2 report v1");
    let report_v2 = one_page_pdf("SOC 2 report v2");
    let overview = upload_pdf(
        &actor,
        "up-overview",
        "Security overview",
        "overview.pdf",
        &overview_bytes,
    )
    .await;
    let report = upload_pdf(&actor, "up-report", "SOC 2 report", "soc2.pdf", &report_v1).await;
    let overview_doc = overview["document"]["id"].as_str().unwrap().to_owned();
    let report_doc = report["document"]["id"].as_str().unwrap().to_owned();
    let public_id = publish(&fx, "pub-overview", &overview_doc, "public").await;
    let private_id = publish(&fx, "pub-report", &report_doc, "on_request").await;
    let slug = fx.workspace.clone();

    // The public page lists the private document without a download path, and refuses it.
    let (status, page) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{slug}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let private_row = page["documents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == private_id.as_str())
        .unwrap()
        .clone();
    assert_eq!(private_row["access"], "on_request");
    assert_eq!(private_row["downloadPath"], Value::Null);
    assert_eq!(page["ndaRequired"], false);
    let (status, _, _) = send_raw(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{slug}/documents/{private_id}/download"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, bytes) = send_raw(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{slug}/documents/{public_id}/download"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, overview_bytes);

    // Confidentiality terms, a default length and the frameworks switch.
    let (status, body) = call_json(
        &fx.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace, "memberId": "priya", "subprocessorsEnabled": false,
            "ndaText": "Keep these documents confidential.", "accessDays": 7, "frameworksEnabled": true,
            "expectedUpdatedAt": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["settings"]["ndaVersion"], 1);
    assert_eq!(body["settings"]["accessDays"], 7);
    assert_eq!(body["settings"]["frameworksEnabled"], true);
    let (_, page) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{slug}"),
        None,
        None,
    )
    .await;
    assert_eq!(page["ndaRequired"], true);

    // A visitor asks; asking again from the same address adds nothing.
    let (status, body) = ask(&fx, &slug, "ana@buyer.example", &[&private_id]).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let (status, _) = ask(&fx, &slug, "ANA@buyer.example", &[&private_id]).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (status, _) = ask(&fx, &slug, "ana@buyer.example", &[&public_id]).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a public document is not requested"
    );
    let (status, _) = ask(
        &fx,
        "no-such-workspace-xyz",
        "ana@buyer.example",
        &[&private_id],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let list = requests(&fx).await;
    assert_eq!(list["pendingCount"], 1, "{list}");
    let request = &list["requests"][0];
    assert_eq!(request["requesterName"], "Ana Lopez");
    assert_eq!(request["organisation"], "Example Buyer Ltd");
    assert_eq!(request["documents"][0]["id"], private_id.as_str());
    assert_eq!(request["documents"][0]["documentVersion"], Value::Null);
    let id = request["id"].as_str().unwrap().to_owned();
    let (_, overview_body) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(overview_body["pendingRequestCount"], 1);

    // Approve: the version is pinned, the link is returned once, the terms come first.
    let (status, decision) = decide(&fx, &id, "approve", json!({ "days": 3 })).await;
    assert_eq!(status, StatusCode::OK, "{decision}");
    assert_eq!(decision["request"]["status"], "approved");
    assert_eq!(decision["request"]["ndaVersion"], 1);
    assert_eq!(decision["request"]["documents"][0]["documentVersion"], 1);
    let path = decision["accessUrl"].as_str().unwrap().to_owned();
    assert!(
        path.ends_with(&format!("/trust/{slug}/access/{}", token_of(&path)))
            && path.starts_with("http"),
        "{path}"
    );
    let token = token_of(&path);
    let stored_digest: Vec<u8> = sqlx::query_scalar(
        "SELECT token_digest FROM trust_center_access_requests WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&fx.workspace)
    .bind(&id)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    assert_eq!(
        stored_digest,
        Sha256::digest(token.as_bytes()).to_vec(),
        "only the digest is stored"
    );
    let (status, again) = decide(&fx, &id, "approve", json!({})).await;
    assert_eq!(
        (status, again["error"].as_str()),
        (StatusCode::CONFLICT, Some("access_request_decided"))
    );

    let (status, body) = call_json(
        &fx.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace, "memberId": "priya", "subprocessorsEnabled": false,
            "publicVisible": false,
            "expectedUpdatedAt": settings_version(&fx.app, &fx.operator).await
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["settings"]["publicVisible"], false);
    for uri in [
        format!("/api/public/trust-center/{slug}"),
        format!("/api/public/trust-center/{slug}/documents/{public_id}/download"),
    ] {
        let (status, _) = call_json(&fx.app, Method::GET, &uri, None, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let (status, _) = ask(&fx, &slug, "other@buyer.example", &[&private_id]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Hiding the public page must leave the issued grant and its original agreement intact.
    let grant_uri = format!("/api/public/trust-center/{slug}/access/{token}");
    let (status, grant) = call_json(&fx.app, Method::GET, &grant_uri, None, None).await;
    assert_eq!(status, StatusCode::OK, "{grant}");
    assert_eq!(grant["ndaText"], "Keep these documents confidential.");
    assert_eq!(grant["documents"][0]["downloadPath"], Value::Null);
    let download_uri = format!("{grant_uri}/documents/{private_id}/download");
    let (status, body) = call_json(&fx.app, Method::GET, &download_uri, None, None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("nda_acceptance_required"))
    );
    let (status, _) = call_json(
        &fx.app,
        Method::POST,
        &format!("{grant_uri}/accept"),
        None,
        Some(json!({ "name": "Ana Lopez", "ndaVersion": 2 })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    // The PDF record of the acceptance has to show the name it was signed with.
    let (status, refused) = call_json(
        &fx.app,
        Method::POST,
        &format!("{grant_uri}/accept"),
        None,
        Some(json!({ "name": "Ana லீ", "ndaVersion": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        refused,
        json!({"error":"pdf_characters_missing","characters":["ல","ீ"]})
    );
    let (status, accepted) = call_json(
        &fx.app,
        Method::POST,
        &format!("{grant_uri}/accept"),
        None,
        Some(json!({ "name": "Ana Lopez", "ndaVersion": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    assert_eq!(
        accepted["documents"][0]["downloadPath"],
        download_uri.as_str()
    );

    let (status, body) = call_json(
        &fx.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace, "memberId": "priya", "subprocessorsEnabled": false,
            "publicVisible": true,
            "expectedUpdatedAt": settings_version(&fx.app, &fx.operator).await
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["settings"]["publicVisible"], true);
    // A newer version published in place does not change what the grant opens.
    upload_pdf_version(&actor, &report_doc, "up-report-v2", "soc2.pdf", &report_v2).await;
    let (status, body) = call_json(&fx.app, Method::PUT, &format!("/api/trust-center/documents/{private_id}"), Some(&fx.operator),
        Some(json!({ "workspaceId": fx.workspace, "memberId": "priya", "version": 2, "confirmNonPublicDisclosure": true, "expectedUpdatedAt": private_row["publishedAt"] }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, bytes) = send_raw(&fx.app, Method::GET, &download_uri, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(bytes.len() > report_v1.len() && bytes.starts_with(&report_v1));
    let list = requests(&fx).await;
    assert_eq!(list["requests"][0]["downloadCount"], 1);
    assert_eq!(list["requests"][0]["ndaAcceptedName"], "Ana Lopez");

    // A new link replaces the old one. This server has no email, and says so.
    let (status, reissued) = decide(&fx, &id, "link", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{reissued}");
    assert_eq!(reissued["linkEmail"], "not_set_up");
    let new_token = token_of(reissued["accessUrl"].as_str().unwrap());
    assert_ne!(new_token, token);
    let (status, _) = call_json(&fx.app, Method::GET, &grant_uri, None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let new_grant_uri = format!("/api/public/trust-center/{slug}/access/{new_token}");
    let (status, grant) = call_json(&fx.app, Method::GET, &new_grant_uri, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        grant["ndaAcceptedAt"].is_string(),
        "the acceptance stays with the request"
    );

    // Revocation ends access at once and keeps the record.
    let (status, revoked) = decide(&fx, &id, "revoke", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["request"]["status"], "revoked");
    assert!(revoked["request"]["ndaAcceptedAt"].is_string());
    let (status, body) = call_json(&fx.app, Method::GET, &new_grant_uri, None, None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::GONE, Some("trust_center_access_revoked"))
    );
    let (status, _) = call_json(
        &fx.app,
        Method::GET,
        &format!("{new_grant_uri}/documents/{private_id}/download"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    let (status, _) = decide(&fx, &id, "link", json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let kinds: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM access_events WHERE workspace_id = $1 AND trust_center_access_request_id = $2 ORDER BY id",
    )
    .bind(&fx.workspace).bind(&id).fetch_all(&fx.pool).await.unwrap();
    assert_eq!(
        kinds,
        [
            "trust_center_access_approved",
            "trust_center_access_link_reissued",
            "trust_center_access_revoked"
        ]
    );
    the_requester_is_erased_from_every_request(&fx, &slug, &private_id, &id).await;
}

/// Erasing the requester of the accepted request `accepted` reaches their other requests, whatever
/// the case of the address and in either spelling of its domain: open access ends, a waiting request is declined, and only the
/// acceptance, its version and its time stay. A legal hold on every people record stops it.
async fn the_requester_is_erased_from_every_request(
    fx: &Fixture,
    slug: &str,
    document: &str,
    accepted: &str,
) {
    let before = requests(fx).await["requests"][0].clone();
    assert_eq!(
        ask(fx, slug, "Ana@Buyer.example", &[document]).await.0,
        StatusCode::ACCEPTED
    );
    let open = pending_id(fx, "Ana@Buyer.example").await;
    let (status, decision) = decide(fx, &open, "approve", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{decision}");
    let grant = format!(
        "/api/public/trust-center/{slug}/access/{}",
        token_of(decision["accessUrl"].as_str().unwrap())
    );
    for email in ["ana@buyer.example", "bo@buyer.example"] {
        assert_eq!(
            ask(fx, slug, email, &[document]).await.0,
            StatusCode::ACCEPTED
        );
    }
    let waiting = pending_id(fx, "ana@buyer.example").await;
    let somebody_else = pending_id(fx, "bo@buyer.example").await;

    // An address on the list that skips the terms stands on the request it opened.
    sqlx::query(
        "UPDATE trust_center_access_requests
         SET nda_version = NULL, nda_exempt_match = 'ana@buyer.example'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&fx.workspace)
    .bind(&open)
    .execute(&fx.pool)
    .await
    .unwrap();

    // Older requests keep a domain in its own letters, newer ones in ASCII. The database and Rust
    // disagree on the lower case of the first letter.
    sqlx::query(
        "UPDATE trust_center_access_requests
         SET requester_email = CASE id WHEN $2 THEN '\u{130}lker@xn--mller-kva.example'
             ELSE '\u{130}LKER@m\u{fc}ller.example' END
         WHERE workspace_id = $1 AND id = ANY($3)",
    )
    .bind(&fx.workspace)
    .bind(&open)
    .bind([accepted, &open, &waiting])
    .execute(&fx.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO evidence_legal_holds
             (workspace_id, evidence_class, title, reason, placed_by_member_id, request_id)
         VALUES ($1, 'people_records', 'Hold', 'Investigation', 'priya', 'hold')",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
    let (status, held) = decide(fx, accepted, "erase-requester", json!({})).await;
    assert_eq!(
        (status, held["error"].as_str()),
        (StatusCode::CONFLICT, Some("legal_hold_active"))
    );
    sqlx::query(
        "UPDATE evidence_legal_holds
         SET released_at = statement_timestamp(), released_by_member_id = 'priya',
             release_reason = 'Closed'
         WHERE workspace_id = $1",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();

    let (status, erased) = decide(fx, accepted, "erase-requester", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{erased}");
    let (status, _) = decide(fx, accepted, "erase-requester", json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let list = requests(fx).await;
    let request = |id: &str| {
        list["requests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap()
            .clone()
    };
    for (id, state) in [
        (accepted, "revoked"),
        (&open, "revoked"),
        (&waiting, "declined"),
    ] {
        let request = request(id);
        assert_eq!(request["status"], state);
        assert!(request["requesterErasedAt"].is_string());
        for gone in [
            "requesterName",
            "requesterEmail",
            "purpose",
            "ndaAcceptedName",
        ] {
            assert_eq!(request[gone], Value::Null, "{gone}");
        }
    }
    for kept in [
        "ndaVersion",
        "ndaAcceptedAt",
        "documents",
        "downloadCount",
        "revokedAt",
    ] {
        assert_eq!(request(accepted)[kept], before[kept], "{kept}");
    }
    assert_eq!(request(&open)["ndaExemptMatch"], "—");
    assert_eq!(request(&somebody_else)["requesterName"], "Ana Lopez");
    let (status, body) = call_json(&fx.app, Method::GET, &grant, None, None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::GONE, Some("trust_center_access_revoked"))
    );
    // The record of the acceptance is made again without them.
    let (status, _, record) = send_raw(
        &fx.app,
        Method::GET,
        &format!("/api/trust-center/access-requests/{accepted}/nda-record"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let text = lopdf::Document::load_mem(&record)
        .unwrap()
        .extract_text(&[1])
        .unwrap();
    assert!(
        text.contains("Example Buyer Ltd")
            && !text.contains("Ana")
            && !text.contains("@buyer.example")
    );
    let events: Vec<(String, String)> = sqlx::query_as(
        "SELECT trust_center_access_request_id, kind FROM access_events
         WHERE workspace_id = $1 AND trust_center_access_request_id = ANY($2)
         ORDER BY id DESC LIMIT 5",
    )
    .bind(&fx.workspace)
    .bind([accepted, &open, &waiting])
    .fetch_all(&fx.pool)
    .await
    .unwrap();
    for (id, kind) in [
        (accepted, "trust_center_requester_erased"),
        (&open, "trust_center_access_revoked"),
        (&open, "trust_center_requester_erased"),
        (&waiting, "trust_center_access_declined"),
        (&waiting, "trust_center_requester_erased"),
    ] {
        assert!(events.contains(&(id.to_owned(), kind.to_owned())), "{kind}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn expiry_decline_limits_and_other_workspaces() {
    let fx = fixture().await;
    let actor = UploadActor {
        app: &fx.app,
        workspace: &fx.workspace,
        member: "priya",
        cookie: &fx.operator,
    };
    let report = upload_pdf(
        &actor,
        "up-report",
        "SOC 2 report",
        "soc2.pdf",
        &one_page_pdf("report"),
    )
    .await;
    let private_id = publish(
        &fx,
        "pub-report",
        report["document"]["id"].as_str().unwrap(),
        "on_request",
    )
    .await;
    let slug = fx.workspace.clone();

    // Without terms, an approved link downloads at once; after its end it answers 410.
    assert_eq!(
        ask(&fx, &slug, "buyer@one.example", &[&private_id]).await.0,
        StatusCode::ACCEPTED
    );
    let id = pending_id(&fx, "buyer@one.example").await;
    // An approval covers the request as the manager read it.
    let requested_at = async || {
        requests(&fx).await["requests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id.as_str())
            .unwrap()["requestedAt"]
            .clone()
    };
    let read = requested_at().await;
    let plan = upload_pdf(&actor, "up-plan", "Plan", "plan.pdf", &one_page_pdf("plan")).await;
    let plan_id = plan["document"]["id"].as_str().unwrap();
    let plan_id = publish(&fx, "pub-plan", plan_id, "on_request").await;
    assert_eq!(
        ask(&fx, &slug, "buyer@one.example", &[&plan_id]).await.0,
        StatusCode::ACCEPTED
    );
    let approval = json!({ "expectedRequestedAt": read });
    let (status, body) = decide(&fx, &id, "approve", approval).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("revision_changed"))
    );
    let approval = json!({ "expectedRequestedAt": requested_at().await });
    let (status, decision) = decide(&fx, &id, "approve", approval).await;
    assert_eq!(status, StatusCode::OK, "{decision}");
    assert_eq!(decision["request"]["ndaVersion"], Value::Null);
    let token = token_of(decision["accessUrl"].as_str().unwrap());
    let download =
        format!("/api/public/trust-center/{slug}/access/{token}/documents/{private_id}/download");
    assert_eq!(
        send_raw(&fx.app, Method::GET, &download, None, None)
            .await
            .0,
        StatusCode::OK
    );
    sqlx::query("UPDATE trust_center_access_requests SET expires_at = statement_timestamp() - interval '1 minute' WHERE workspace_id = $1 AND id = $2")
        .bind(&fx.workspace).bind(&id).execute(&fx.pool).await.unwrap();
    let (status, body) = call_json(&fx.app, Method::GET, &download, None, None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::GONE, Some("trust_center_access_expired"))
    );
    let list = requests(&fx).await;
    assert_eq!(
        list["requests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id.as_str())
            .unwrap()["status"],
        "expired"
    );
    let (status, _) = decide(&fx, &id, "link", json!({})).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "an ended grant gets no new link"
    );

    // Decline, then nothing more can be decided.
    assert_eq!(
        ask(&fx, &slug, "buyer@two.example", &[&private_id]).await.0,
        StatusCode::ACCEPTED
    );
    let declined_id = pending_id(&fx, "buyer@two.example").await;
    // Those who decide are told once for each request, without anything the visitor wrote. A request
    // that follows a notice waits an hour for others, and its notice goes when it is decided first.
    sqlx::query(
        "UPDATE notification_events SET processed_at = statement_timestamp()
         WHERE workspace_id = $1 AND target_id = $2",
    )
    .bind(&fx.workspace)
    .bind(&declined_id)
    .execute(&fx.pool)
    .await
    .unwrap();
    for email in ["buyer@two.example", "buyer@later.example"] {
        assert_eq!(
            ask(&fx, &slug, email, &[&private_id]).await.0,
            StatusCode::ACCEPTED
        );
    }
    let later_id = pending_id(&fx, "buyer@later.example").await;
    let notices = || async {
        sqlx::query_as::<_, (String, String, bool)>(
            "SELECT target_id, target_title, next_attempt_at > statement_timestamp()
             FROM notification_events
             WHERE workspace_id = $1 AND target_kind = 'trust_center_access_request' ORDER BY id",
        )
        .bind(&fx.workspace)
        .fetch_all(&fx.pool)
        .await
        .unwrap()
    };
    let title = "Trust Center access request".to_owned();
    let told = (declined_id.clone(), title.clone(), false);
    assert_eq!(
        notices().await,
        [told.clone(), (later_id.clone(), title, true)]
    );
    let (status, body) = decide(&fx, &later_id, "decline", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(notices().await, [told]);
    let (status, declined) = decide(
        &fx,
        &declined_id,
        "decline",
        json!({ "reason": "Not a customer yet" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{declined}");
    assert_eq!(declined["request"]["status"], "declined");
    assert_eq!(declined.get("accessUrl"), None);
    let (status, _) = decide(&fx, &declined_id, "approve", json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = decide(&fx, &declined_id, "approve", json!({ "days": 400 })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Another workspace's operator sees the request exactly like a missing one, and a token does
    // not open under another slug.
    let other_workspace = access::random_token().unwrap();
    let other = sign_in_as(
        &fx.pool,
        &fx.app,
        &other_workspace,
        "omar",
        Role::Operator,
        &[],
    )
    .await;
    let missing = "0123456789abcdef0123456789abcdef";
    let mut bodies = Vec::new();
    for (target, action) in [
        (declined_id.as_str(), "revoke"),
        (declined_id.as_str(), "erase-requester"),
        (missing, "erase-requester"),
        (missing, "revoke"),
    ] {
        let (status, _, bytes) = send_raw(
            &fx.app,
            Method::POST,
            &format!("/api/trust-center/access-requests/{target}/{action}"),
            Some(&other),
            Some(json!({ "workspaceId": other_workspace, "memberId": "omar" })),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        bodies.push(bytes);
    }
    assert!(bodies.iter().all(|body| *body == bodies[0]));
    let (status, _) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{other_workspace}/access/{token}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, list) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center/access-requests",
        Some(&other),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["requests"], json!([]));

    // Declining many at once reaches only this workspace's waiting requests.
    ask(&fx, &slug, "bulk@one.example", &[&private_id]).await;
    let bulk = pending_id(&fx, "bulk@one.example").await;
    for (cookie, workspace, member, declined) in [
        (&other, &other_workspace, "omar", 0),
        (&fx.operator, &fx.workspace, "priya", 1),
        (&fx.operator, &fx.workspace, "priya", 0),
    ] {
        let (status, body) = call_json(
            &fx.app,
            Method::POST,
            "/api/trust-center/access-requests/decline-waiting",
            Some(cookie),
            Some(json!({ "workspaceId": workspace, "memberId": member,
                         "requestIds": [bulk, declined_id, missing] })),
        )
        .await;
        assert_eq!(
            (status, &body["declined"]),
            (StatusCode::OK, &json!(declined))
        );
    }

    // One address has its share of the hour, repeats included, and leaves the rest to others.
    let submissions = async |count: i32| {
        sqlx::query("UPDATE trust_center_intake_limits SET submissions=$2 WHERE workspace_id=$1 AND kind='access_request'")
            .bind(&fx.workspace)
            .bind(count)
            .execute(&fx.pool)
            .await
            .unwrap()
    };
    submissions(0).await;
    let limited = (
        StatusCode::TOO_MANY_REQUESTS,
        Some("rate_limited".to_owned()),
    );
    let from =
        async |address: [u8; 4], email: &str| {
            let peer = std::net::SocketAddr::from((address, 443));
            let (status, body) = call_json(
            &fx.app
                .clone()
                .layer(axum::Extension(axum::extract::ConnectInfo(peer))),
            Method::POST,
            &format!("/api/public/trust-center/{slug}/access-requests"),
            None,
            Some(json!({ "name": "Ana Lopez", "email": email, "organisation": "Example Buyer Ltd",
                         "documentIds": [private_id] })),
        )
        .await;
            (status, body["error"].as_str().map(str::to_owned))
        };
    for _ in 0..15 {
        assert_eq!(
            from([8, 8, 8, 8], "again@three.example").await.0,
            StatusCode::ACCEPTED
        );
    }
    assert_eq!(from([8, 8, 8, 8], "again@three.example").await, limited);
    assert_eq!(
        from([9, 9, 9, 9], "late@three.example").await.0,
        StatusCode::ACCEPTED
    );

    // At most 30 an hour from everyone together, also when one only adds to a waiting request.
    submissions(30).await;
    assert_eq!(from([9, 9, 9, 9], "late@three.example").await, limited);
    questionnaire_intake(&fx, &other, &other_workspace).await;
}

async fn questionnaire_intake(fx: &Fixture, other: &str, other_workspace: &str) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let slug = fx.workspace.as_str();
    let upload = format!("/api/public/trust-center/{slug}/questionnaires");
    let form = json!({"requestId":"first","name":"Ana","email":"ana@example.org",
                      "fileName":"Review.csv","file":STANDARD.encode("Question\nEncrypted?\nBackups?")});
    let settings = |member: &str, visible: bool, version: Value| {
        json!({"workspaceId":slug, "memberId":member, "expectedUpdatedAt":version,
        "subprocessorsEnabled":false, "publicVisible":visible, "questionnaireUploadsEnabled":true})
    };
    let manager = sign_in_as(
        &fx.pool,
        &fx.app,
        slug,
        "manager",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let reviewer = sign_in_as(&fx.pool, &fx.app, slug, "reviewer", Role::Reviewer, &[]).await;
    assert_eq!(
        call_json(
            &fx.app,
            Method::PUT,
            "/api/trust-center/settings",
            Some(&manager),
            Some(settings("manager", true, Value::Null))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    for visible in [false, true] {
        // Disabled and hidden workspaces must reject without even polling a slow request.
        let never_read = Body::from_stream(futures_util::stream::poll_fn(
            |_| -> std::task::Poll<Option<Result<axum::body::Bytes, std::io::Error>>> {
                panic!("disabled upload read its request body");
            },
        ));
        let response = fx
            .app
            .clone()
            .oneshot(
                Request::post(&upload)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(never_read)
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            call_json(&fx.app, Method::POST, &upload, None, Some(form.clone()))
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        let version = settings_version(&fx.app, &fx.operator).await;
        let (status, saved) = call_json(
            &fx.app,
            Method::PUT,
            "/api/trust-center/settings",
            Some(&fx.operator),
            Some(settings("priya", visible, version)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        assert_eq!(saved["settings"]["questionnaireUploadsEnabled"], true);
    }
    for (field, value, expected) in [
        (
            "email",
            json!("ana@example.org,b@example.org"),
            StatusCode::BAD_REQUEST,
        ),
        ("name", json!(" "), StatusCode::BAD_REQUEST),
        ("fileName", json!("../a.csv"), StatusCode::BAD_REQUEST),
        ("fileName", json!("a.pdf"), StatusCode::BAD_REQUEST),
        ("fileName", json!("a.xlsx"), StatusCode::BAD_REQUEST),
        (
            "file",
            json!(STANDARD.encode("<script>")),
            StatusCode::BAD_REQUEST,
        ),
        (
            "file",
            json!(STANDARD.encode(vec![b'a'; 1024 * 1024 + 1])),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            "file",
            json!(STANDARD.encode("Q?\n".repeat(501))),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let mut bad = form.clone();
        bad[field] = value;
        assert_eq!(
            call_json(&fx.app, Method::POST, &upload, None, Some(bad))
                .await
                .0,
            expected,
            "{field}"
        );
    }
    // A blocked sender gets the same answers, and nothing is kept.
    for (blocked, file, expected) in [
        ("{example.org}", "<script>", StatusCode::BAD_REQUEST),
        ("{example.org}", "Question\nBlocked?", StatusCode::ACCEPTED),
        ("{}", "<script>", StatusCode::BAD_REQUEST),
    ] {
        sqlx::query(
            "UPDATE trust_center_settings SET blocked_senders = $2::text[] WHERE workspace_id = $1",
        )
        .bind(slug)
        .bind(blocked)
        .execute(&fx.pool)
        .await
        .unwrap();
        let mut sent = form.clone();
        sent["file"] = json!(STANDARD.encode(file));
        let (status, _) = call_json(&fx.app, Method::POST, &upload, None, Some(sent)).await;
        assert_eq!(status, expected, "{blocked} {file}");
    }
    for _ in 0..2 {
        assert_eq!(
            call_json(&fx.app, Method::POST, &upload, None, Some(form.clone())).await,
            (StatusCode::ACCEPTED, Value::Null)
        );
    }
    // Other content under the same ID is a questionnaire of its own.
    let mut changed = form.clone();
    changed["email"] = json!("elsewhere@example.org");
    assert_eq!(
        call_json(&fx.app, Method::POST, &upload, None, Some(changed)).await,
        (StatusCode::ACCEPTED, Value::Null)
    );
    let (_, list) = call_json(
        &fx.app,
        Method::GET,
        "/api/security-questionnaires",
        Some(&manager),
        None,
    )
    .await;
    let records = list["questionnaires"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    let sent = |record: &&Value| record["requesterEmail"] == "ana@example.org";
    let record = records.iter().find(sent).unwrap();
    assert_eq!(record["requester"], "Ana");
    assert_eq!(record["questionCount"], 2);
    let id = record["id"].as_str().unwrap();
    let path = format!("/api/security-questionnaires/{id}");
    assert_eq!(
        call_json(&fx.app, Method::GET, &path, Some(&reviewer), None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call_json(&fx.app, Method::GET, &path, Some(other), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let recipients: Vec<String> = sqlx::query_scalar("SELECT recipient_member_id FROM in_app_notifications WHERE workspace_id=$1 AND link_path=$2 ORDER BY recipient_member_id")
        .bind(slug).bind(format!("/audits/questionnaires?questionnaire={id}")).fetch_all(&fx.pool).await.unwrap();
    assert_eq!(recipients, ["manager", "priya"]);

    let action = format!("{path}/visitor-action");
    let request = |kind: &str| json!({"workspaceId":slug,"memberId":"manager","action":kind});
    for (cookie, body, expected) in [
        (&reviewer, request("decline"), StatusCode::FORBIDDEN),
        (&manager, request("erase_contact"), StatusCode::CONFLICT),
    ] {
        assert_eq!(
            call_json(&fx.app, Method::POST, &action, Some(cookie), Some(body))
                .await
                .0,
            expected
        );
    }
    let missing = format!("/api/security-questionnaires/{}/visitor-action", i64::MAX);
    let mut refused = Vec::new();
    for target in [&action, &missing] {
        let (status, _, bytes) = send_raw(
            &fx.app,
            Method::POST,
            target,
            Some(other),
            Some(json!({"workspaceId":other_workspace,"memberId":"omar","action":"decline"})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        refused.push(bytes);
    }
    assert_eq!(refused[0], refused[1]);

    // Two genuine submissions plus 198 filler records closes intake until the manager declines one.
    sqlx::query("INSERT INTO security_questionnaires
        (workspace_id,request_id,title,requester,requester_email,file_digest,created_by_member_id)
        SELECT $1, 'extra-' || n, 'Q', 'Sender', 'x@example.org', repeat('a',64), 'system:trust-center'
        FROM generate_series(1,198) n")
        .bind(slug).execute(&fx.pool).await.unwrap();
    let mut next = form.clone();
    next["requestId"] = json!("second");
    next["fileName"] = json!("Review.xlsx");
    // A file no other workspace holds, so erasing the contact details removes it from storage.
    next["file"] = json!(STANDARD.encode(questionnaire_book(&format!("Is {slug} encrypted?"))));
    assert_eq!(
        call_json(&fx.app, Method::POST, &upload, None, Some(next.clone()))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    let (status, result) = call_json(
        &fx.app,
        Method::POST,
        &action,
        Some(&manager),
        Some(request("decline")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(
        call_json(&fx.app, Method::GET, &path, Some(&manager), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let removed: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM security_questionnaires WHERE workspace_id=$1 AND id=$2)
            AND NOT EXISTS (SELECT 1 FROM security_questionnaire_questions WHERE workspace_id=$1 AND questionnaire_id=$2)
            AND NOT EXISTS (SELECT 1 FROM in_app_notifications WHERE workspace_id=$1 AND dedupe_key=$3)")
        .bind(slug).bind(id.parse::<i64>().unwrap()).bind(format!("trust-questionnaire:{id}"))
        .fetch_one(&fx.pool).await.unwrap();
    assert!(removed);
    assert_eq!(
        call_json(&fx.app, Method::POST, &upload, None, Some(next))
            .await
            .0,
        StatusCode::ACCEPTED
    );

    let second: i64 =
        sqlx::query_scalar("SELECT max(id) FROM security_questionnaires WHERE workspace_id=$1")
            .bind(slug)
            .fetch_one(&fx.pool)
            .await
            .unwrap();
    let path = format!("/api/security-questionnaires/{second}");
    let actor = json!({"workspaceId":slug,"memberId":"manager"});
    let mut answer = actor.clone();
    answer["choice"] = json!("Yes");
    answer["approved"] = json!(true);
    answer["revision"] = json!(1);
    assert_eq!(
        call_json(
            &fx.app,
            Method::PUT,
            &format!("{path}/questions/1"),
            Some(&manager),
            Some(answer)
        )
        .await
        .0,
        StatusCode::OK
    );
    let (status, completed) = call_json(
        &fx.app,
        Method::POST,
        &format!("{path}/complete"),
        Some(&manager),
        Some(actor),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{completed}");
    // The visitor's own file comes back with the answer, until their contact details are erased.
    let answered = format!("{path}/answered-file");
    let (status, _, filled) = send_raw(&fx.app, Method::GET, &answered, Some(&manager), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(part(&filled, "xl/worksheets/sheet1.xml").contains(">Yes</t>"));
    let digest: String =
        sqlx::query_scalar("SELECT original_digest FROM security_questionnaires WHERE id=$1")
            .bind(second)
            .fetch_one(&fx.pool)
            .await
            .unwrap();
    let store = EvidenceStore::open(fx._store_dir.path().to_path_buf()).unwrap();
    assert!(store.read(&digest).await.is_ok());
    let action = format!("{path}/visitor-action");
    assert_eq!(
        call_json(
            &fx.app,
            Method::POST,
            &action,
            Some(&manager),
            Some(request("decline"))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    for statement in [
        "UPDATE security_questionnaires SET requester='—', requester_email=NULL, title='changed' WHERE workspace_id=$1 AND id=$2",
        "UPDATE security_questionnaires SET original_name='changed.xlsx' WHERE workspace_id=$1 AND id=$2",
        "DELETE FROM security_questionnaire_questions WHERE workspace_id=$1 AND questionnaire_id=$2",
    ] {
        let err = sqlx::query(statement)
            .bind(slug)
            .bind(second)
            .execute(&fx.pool)
            .await
            .unwrap_err();
        assert_eq!(
            err.as_database_error().unwrap().code().as_deref(),
            Some("55000")
        );
    }
    let (status, erased) = call_json(
        &fx.app,
        Method::POST,
        &action,
        Some(&manager),
        Some(request("erase_contact")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{erased}");
    assert_eq!(
        send_raw(&fx.app, Method::GET, &answered, Some(&manager), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert!(store.read(&digest).await.is_err());
    let (_, detail) = call_json(&fx.app, Method::GET, &path, Some(&manager), None).await;
    assert_eq!(detail["questionnaire"]["requester"], "—");
    assert_eq!(detail["questionnaire"]["requesterEmail"], Value::Null);
    assert_eq!(detail["questions"], completed["questions"]);
    assert_eq!(
        detail["questionnaire"]["completedAt"],
        completed["questionnaire"]["completedAt"]
    );
    sqlx::query("UPDATE trust_center_intake_limits SET submissions=30 WHERE workspace_id=$1 AND kind='questionnaire'")
        .bind(slug)
        .execute(&fx.pool)
        .await
        .unwrap();
    assert_eq!(
        call_json(&fx.app, Method::POST, &upload, None, Some(form))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_granted_pdf_names_its_requester_and_a_public_one_is_served_as_stored() {
    let fx = fixture().await;
    // The line on the copy carries the day, and two downloads are compared.
    open_compliance_core::test_support::utc_today(&fx.pool).await;
    let actor = UploadActor {
        app: &fx.app,
        workspace: &fx.workspace,
        member: "priya",
        cookie: &fx.operator,
    };
    let report_bytes = one_page_pdf("report");
    let overview_bytes = one_page_pdf("overview");
    let report = upload_pdf(
        &actor,
        "up-report",
        "SOC 2 report",
        "soc2.pdf",
        &report_bytes,
    )
    .await;
    let overview = upload_pdf(
        &actor,
        "up-overview",
        "Security overview",
        "overview.pdf",
        &overview_bytes,
    )
    .await;
    let private_id = publish(
        &fx,
        "pub-report",
        report["document"]["id"].as_str().unwrap(),
        "on_request",
    )
    .await;
    let public_id = publish(
        &fx,
        "pub-overview",
        overview["document"]["id"].as_str().unwrap(),
        "public",
    )
    .await;
    let slug = fx.workspace.clone();

    let email = "buyer@stamp.example";
    assert_eq!(
        ask(&fx, &slug, email, &[&private_id]).await.0,
        StatusCode::ACCEPTED
    );
    let id = pending_id(&fx, email).await;
    let (status, decision) = decide(&fx, &id, "approve", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{decision}");
    let token = token_of(decision["accessUrl"].as_str().unwrap());
    let download =
        format!("/api/public/trust-center/{slug}/access/{token}/documents/{private_id}/download");
    let (status, _, stamped) = send_raw(&fx.app, Method::GET, &download, None, None).await;
    assert_eq!(status, StatusCode::OK);
    // The stored file stays whole at the start of the copy, and the line names the requester.
    assert!(stamped.len() > report_bytes.len() && stamped.starts_with(&report_bytes));
    let text = lopdf::Document::load_mem(&stamped)
        .unwrap()
        .extract_text(&[1])
        .unwrap();
    assert!(
        text.contains(&format!("Shared with {email} on ")),
        "{text:?}"
    );
    // A HEAD request answers as the GET did, and is not a download.
    let (status, headers, _) = send_raw(&fx.app, Method::HEAD, &download, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers[header::CONTENT_LENGTH],
        stamped.len().to_string().as_str()
    );
    assert_eq!(requests(&fx).await["requests"][0]["downloadCount"], 1);

    let (status, _, public) = send_raw(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{slug}/documents/{public_id}/download"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(public, overview_bytes);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_pdf_that_cannot_carry_the_line_is_shared_on_request_only_when_accepted() {
    let fx = fixture().await;
    let actor = UploadActor {
        app: &fx.app,
        workspace: &fx.workspace,
        member: "priya",
        cookie: &fx.operator,
    };
    let unreadable = upload_pdf(
        &actor,
        "up-unreadable",
        "SOC 2 report",
        "soc2.pdf",
        b"%PDF-1.7 synthetic, but no PDF inside",
    )
    .await;
    let document = unreadable["document"]["id"].as_str().unwrap();
    let publish_as = |request_id: &'static str, access: &'static str| {
        call_json(
            &fx.app,
            Method::POST,
            "/api/trust-center/documents",
            Some(&fx.operator),
            Some(json!({
                "workspaceId": fx.workspace, "memberId": "priya", "requestId": request_id,
                "documentId": document, "confirmNonPublicDisclosure": true, "access": access,
            })),
        )
    };

    // Publishing it on request is refused with the reason; publishing it to everyone is not.
    let (status, body) = publish_as("pub-on-request", "on_request").await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("pdf_unreadable"))
    );
    let (status, body) = publish_as("pub-public", "public").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let published = body["document"]["id"].as_str().unwrap().to_owned();
    let (status, body) = call_json(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{published}"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace, "memberId": "priya",
            "confirmNonPublicDisclosure": true, "access": "on_request",
        })),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("pdf_unreadable"))
    );

    // One shared on request before the check is refused at download, and not counted.
    sqlx::query(
        "UPDATE trust_center_documents SET access = 'on_request' WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&fx.workspace)
    .bind(&published)
    .execute(&fx.pool)
    .await
    .unwrap();
    let slug = fx.workspace.clone();
    let email = "buyer@unstamped.example";
    assert_eq!(
        ask(&fx, &slug, email, &[&published]).await.0,
        StatusCode::ACCEPTED
    );
    let id = pending_id(&fx, email).await;
    let (status, decision) = decide(&fx, &id, "approve", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{decision}");
    let token = token_of(decision["accessUrl"].as_str().unwrap());
    let download =
        format!("/api/public/trust-center/{slug}/access/{token}/documents/{published}/download");
    let (status, body) = call_json(&fx.app, Method::GET, &download, None, None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("pdf_unreadable"))
    );
    let (status, _, _) = send_raw(&fx.app, Method::HEAD, &download, None, None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let list = requests(&fx).await;
    let request = list["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|request| request["id"] == id.as_str())
        .unwrap();
    assert_eq!(request["downloadCount"], 0);

    // An encrypted one goes out only where the operator accepts that it is sent as stored.
    let locked = locked_pdf();
    let uploaded = upload_pdf(&actor, "up-locked", "Locked report", "locked.pdf", &locked).await;
    let document = uploaded["document"]["id"].as_str().unwrap();
    let publish = |request_id: &'static str, access: &'static str, allow: bool| {
        call_json(
            &fx.app,
            Method::POST,
            "/api/trust-center/documents",
            Some(&fx.operator),
            Some(json!({
                "workspaceId": fx.workspace, "memberId": "priya", "requestId": request_id,
                "documentId": document, "confirmNonPublicDisclosure": true, "access": access,
                "allowUnstamped": allow,
            })),
        )
    };
    let (status, body) = publish("pub-locked", "on_request", false).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("pdf_encrypted"))
    );
    let (status, body) = publish("pub-locked", "on_request", true).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["document"]["unstamped"], true);
    let published = body["document"]["id"].as_str().unwrap().to_owned();
    let (status, _) = publish("pub-locked", "on_request", true).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = publish("pub-locked", "on_request", false).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("request_id_reused"))
    );

    let email = "buyer@locked.example";
    assert_eq!(
        ask(&fx, &slug, email, &[&published]).await.0,
        StatusCode::ACCEPTED
    );
    let id = pending_id(&fx, email).await;
    let (status, decision) = decide(&fx, &id, "approve", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{decision}");
    assert_eq!(decision["request"]["documents"][0]["unstamped"], true);
    let token = token_of(decision["accessUrl"].as_str().unwrap());

    // Accepting it covers that file: another version is checked again, and is stamped if it can be.
    // The approved request keeps the file it pinned, and what was accepted for it.
    let update = |change: Value| {
        let mut body = json!({
            "workspaceId": fx.workspace, "memberId": "priya", "confirmNonPublicDisclosure": true,
        });
        body.as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        let path = format!("/api/trust-center/documents/{published}");
        let (app, operator) = (&fx.app, &fx.operator);
        async move { call_json(app, Method::PUT, &path, Some(operator), Some(body)).await }
    };
    let read = changed_at(&fx, &published).await;
    let (status, body) =
        update(json!({ "publicTitle": "Report", "expectedUpdatedAt": read })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["document"]["unstamped"], true);
    upload_pdf_version(
        &actor,
        document,
        "up-open",
        "open.pdf",
        &one_page_pdf("open"),
    )
    .await;
    let read = changed_at(&fx, &published).await;
    let (status, body) = update(json!({
        "version": 2, "allowUnstamped": true, "expectedUpdatedAt": read,
    }))
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["document"]["unstamped"], false);
    // The publication no longer says who accepted the first file; Activity does.
    let accepted: Vec<(String, i32)> = sqlx::query_as(
        "SELECT member_id, document_version FROM access_events
         WHERE workspace_id = $1 AND trust_center_unstamped",
    )
    .bind(&fx.workspace)
    .fetch_all(&fx.pool)
    .await
    .unwrap();
    assert_eq!(accepted, [("priya".to_owned(), 1)]);

    let download =
        format!("/api/public/trust-center/{slug}/access/{token}/documents/{published}/download");
    let (status, _, sent) = send_raw(&fx.app, Method::GET, &download, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sent, locked);
    let list = requests(&fx).await;
    let request = list["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|request| request["id"] == id.as_str())
        .unwrap();
    assert_eq!(request["downloadCount"], 1);
    assert_eq!(request["documents"][0]["unstamped"], true);
}

/// A synthetic PDF its author locked: it opens without a password, and is encrypted.
fn locked_pdf() -> Vec<u8> {
    let mut document = lopdf::Document::load_mem(&one_page_pdf("locked")).unwrap();
    let id = lopdf::Object::string_literal("synthetic file id");
    document
        .trailer
        .set("ID", lopdf::Object::Array(vec![id.clone(), id]));
    let state = lopdf::EncryptionState::try_from(lopdf::EncryptionVersion::V2 {
        document: &document,
        owner_password: "owner",
        user_password: "",
        key_length: 128,
        permissions: lopdf::Permissions::PRINTABLE,
    })
    .unwrap();
    document.encrypt(&state).unwrap();
    let mut bytes = Vec::new();
    document.save_to(&mut bytes).unwrap();
    bytes
}

/// When the publication last changed, as the operator reads it.
async fn changed_at(fx: &Fixture, id: &str) -> Value {
    let (status, overview) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    let documents = overview["documents"].as_array().unwrap();
    let found = documents
        .iter()
        .find(|document| document["id"] == id)
        .unwrap();
    match &found["updatedAt"] {
        Value::Null => found["publishedAt"].clone(),
        updated_at => updated_at.clone(),
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_pdf_shared_on_request_is_checked_with_no_transaction_open() {
    let fx = fixture().await;
    let actor = UploadActor {
        app: &fx.app,
        workspace: &fx.workspace,
        member: "priya",
        cookie: &fx.operator,
    };
    let uploaded = upload_pdf(
        &actor,
        "up-report",
        "SOC 2 report",
        "soc2.pdf",
        &one_page_pdf("report v1"),
    )
    .await;
    let document = uploaded["document"]["id"].as_str().unwrap().to_owned();
    let document_id: i64 = document.parse().unwrap();
    let publish_call = |request_id: &'static str| {
        let (app, cookie, workspace, document) = (
            fx.app.clone(),
            fx.operator.clone(),
            fx.workspace.clone(),
            document.clone(),
        );
        tokio::spawn(async move {
            call_json(
                &app,
                Method::POST,
                "/api/trust-center/documents",
                Some(&cookie),
                Some(json!({
                    "workspaceId": workspace, "memberId": "priya", "requestId": request_id,
                    "documentId": document, "confirmNonPublicDisclosure": true,
                    "access": "on_request",
                })),
            )
            .await
        })
    };

    // The publish reads the document's row while this holds it, so it is known to have started.
    let mut holder = fx.pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM evidence_documents WHERE workspace_id = $1 AND id = $2 FOR SHARE")
        .bind(&fx.workspace)
        .bind(document_id)
        .execute(&mut *holder)
        .await
        .unwrap();
    let slots = crate::trust_center::access_requests::watermark::hold_every_stamp_slot().await;
    let publishing = publish_call("pub-checked");
    until_waiting(&fx.pool, holder_pid, 1).await;
    holder.commit().await.unwrap();

    // The check waits for a stamp slot, and meanwhile the publish holds no lock on the document:
    // its first pass ended before the check.
    let mut free = false;
    for _ in 0..400 {
        let locked = sqlx::query(
            "SELECT 1 FROM evidence_documents WHERE workspace_id = $1 AND id = $2
             FOR UPDATE NOWAIT",
        )
        .bind(&fx.workspace)
        .bind(document_id)
        .execute(&fx.pool)
        .await;
        if locked.is_ok() {
            free = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        free,
        "the publish held the document while it checked the PDF"
    );

    // A newer version added meanwhile is not what was checked, so it is not published unchecked.
    upload_pdf_version(
        &actor,
        &document,
        "up-report-v2",
        "soc2.pdf",
        &one_page_pdf("report v2"),
    )
    .await;
    drop(slots);
    let (status, body) = publishing.await.unwrap();
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("document_changed"))
    );

    // Asked again, it checks and publishes the newest version.
    let (status, body) = publish_call("pub-again").await.unwrap();
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["document"]["documentVersion"], 2);
}

/// Keeps what would be mailed, as address, language and text, and sends nothing. While `down` it
/// refuses every message.
#[derive(Default)]
struct Outbox {
    sent: std::sync::Mutex<Vec<(String, String, String)>>,
    down: std::sync::atomic::AtomicBool,
}

impl Outbox {
    fn recipients(&self) -> Vec<String> {
        let sent = self.sent.lock().unwrap();
        sent.iter().map(|(to, ..)| to.clone()).collect()
    }
}

impl open_compliance_core::outbound_mail::OutboundMail for Outbox {
    fn send<'a>(
        &'a self,
        to: &'a str,
        language: &'a str,
        email: open_compliance_core::email_page::Email,
    ) -> open_compliance_core::outbound_mail::MailFuture<'a> {
        if self.down.load(std::sync::atomic::Ordering::Relaxed) {
            return Box::pin(async {
                Err(open_compliance_core::outbound_mail::MailFailure::NotSent)
            });
        }
        let message = (to.to_owned(), language.to_owned(), email.text);
        self.sent.lock().unwrap().push(message);
        Box::pin(async { Ok(()) })
    }
}

/// Until its address is confirmed a request is not on the team's list, tells nobody and approves
/// nothing. One address has at most three waiting, another workspace's link is a missing one, and a
/// blocked sender is answered like anyone.
async fn an_unconfirmed_request_reaches_nobody(fx: &Fixture, outbox: &Outbox, shared: &str) {
    let kept = async |email: &'static str| {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM trust_center_unconfirmed_requests
             WHERE workspace_id = $1 AND requester_email = $2",
        )
        .bind(&fx.workspace)
        .bind(email)
        .fetch_one(&fx.pool)
        .await
        .unwrap()
    };
    let listed = async |email: &str| {
        let list = requests(fx).await;
        let list = list["requests"].as_array().unwrap();
        list.iter().any(|item| item["requesterEmail"] == email)
    };
    assert!(!listed("cy@buyer.example").await && !listed("di@elsewhere.example").await);
    assert!(outbox.recipients().is_empty());

    let stranger = "stranger@elsewhere.example";
    let mut answer = Value::Null;
    for typed in [
        stranger,
        stranger,
        stranger,
        stranger,
        "stranger+9@elsewhere.example",
    ] {
        let (status, body) = ask(fx, &fx.workspace, typed, &[shared]).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        answer = body;
    }
    assert_eq!(kept(stranger).await, 3);
    assert_eq!(kept("stranger+9@elsewhere.example").await, 0);
    let other = access::random_token().unwrap();
    sign_in_as(&fx.pool, &fx.app, &other, "omar", Role::Operator, &[]).await;
    open_by_default(&fx.pool, &other).await;
    assert_eq!(confirm(fx, &other, stranger).await, StatusCode::NOT_FOUND);
    assert!(!listed(stranger).await);

    let block = async |senders: &str| {
        sqlx::query(
            "UPDATE trust_center_settings SET blocked_senders = $2::text[] WHERE workspace_id = $1",
        )
        .bind(&fx.workspace)
        .bind(senders)
        .execute(&fx.pool)
        .await
        .unwrap()
    };
    block("{blocked.example}").await;
    for email in ["eve@Blocked.example", "eve@mail.blocked.example"] {
        let blocked = ask(fx, &fx.workspace, email, &[shared]).await;
        assert_eq!(blocked, (StatusCode::ACCEPTED, answer.clone()));
        assert_eq!(kept(email).await, 0);
    }
    assert_eq!(
        ask(fx, &fx.workspace, "ed@notblocked.example", &[shared])
            .await
            .0,
        StatusCode::ACCEPTED
    );
    assert_eq!(kept("ed@notblocked.example").await, 1);
    // Blocked between the request and its confirmation.
    block("{stranger@elsewhere.example}").await;
    let confirmed = confirm(fx, &fx.workspace, stranger).await;
    assert_eq!(confirmed, StatusCode::NO_CONTENT);
    assert!(!listed(stranger).await);
    block("{}").await;

    // Still to be sent, it is nobody's; once the email is given up, the team gets it unconfirmed.
    // Its domain is approved on arrival, but only for an address someone confirmed.
    let unsent = "ed@buyer.example";
    ask(fx, &fx.workspace, unsent, &[shared]).await;
    let state = AppState {
        pool: fx.pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let hand_over = async || {
        crate::trust_center::access_requests::hand_over(&state, &fx.workspace, true)
            .await
            .unwrap()
    };
    let give_up = async |email: &'static str| {
        sqlx::query(
            "UPDATE trust_center_unconfirmed_requests SET attempts = 7
             WHERE workspace_id = $1 AND requester_email = $2",
        )
        .bind(&fx.workspace)
        .bind(email)
        .execute(&fx.pool)
        .await
        .unwrap()
    };
    hand_over().await;
    assert!(!listed(unsent).await);
    give_up(unsent).await;
    // As many unconfirmed ones as may wait neither lose it nor refuse a visitor who confirms.
    sqlx::query(
        "INSERT INTO trust_center_access_requests
             (workspace_id, id, requester_name, requester_email, organisation)
         SELECT $1, md5('full' || n), 'Filler', n || '@full.example', 'Filler'
         FROM generate_series(1, 200) n",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
    hand_over().await;
    assert_eq!(kept(unsent).await, 1);
    assert_eq!(requests(fx).await["keptCount"], 1);
    // They are kept up to a limit, the newest ones.
    sqlx::query(
        "INSERT INTO trust_center_unconfirmed_requests
             (workspace_id, requester_email, request, attempts)
         SELECT $1, n || '@flood.example', '{}', 7 FROM generate_series(1, 1000) n",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
    hand_over().await;
    assert_eq!(kept(unsent).await, 0);
    assert_eq!(requests(fx).await["keptCount"], 1000);
    sqlx::query(
        "DELETE FROM trust_center_unconfirmed_requests
         WHERE workspace_id = $1 AND requester_email LIKE '%@flood.example'",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
    ask(fx, &fx.workspace, unsent, &[shared]).await;
    give_up(unsent).await;
    ask(fx, &fx.workspace, "flo@elsewhere.example", &[shared]).await;
    let confirmed = confirm(fx, &fx.workspace, "flo@elsewhere.example").await;
    assert_eq!(confirmed, StatusCode::NO_CONTENT);
    assert!(listed("flo@elsewhere.example").await);
    // Someone else typing a confirmed address changes nothing in its request.
    let confirmed_one = async || {
        let list = requests(fx).await;
        let mut items = list["requests"].as_array().unwrap().iter();
        let found = items.find(|item| item["requesterEmail"] == "flo@elsewhere.example");
        found.unwrap().clone()
    };
    let before = confirmed_one().await;
    ask(fx, &fx.workspace, "flo@elsewhere.example", &[shared]).await;
    give_up("flo@elsewhere.example").await;
    sqlx::query(
        "DELETE FROM trust_center_access_requests
         WHERE workspace_id = $1 AND requester_email LIKE '%@full.example'",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
    hand_over().await;
    let list = requests(fx).await;
    let handed = list["requests"].as_array().unwrap().iter();
    let handed: Vec<&Value> = handed
        .filter(|item| item["requesterEmail"] == unsent)
        .collect();
    assert_eq!(handed.len(), 1);
    assert_eq!(handed[0]["status"], "pending");
    assert_eq!(handed[0]["emailConfirmedAt"], Value::Null);
    assert_eq!(kept(unsent).await, 0);
    assert_eq!(confirmed_one().await, before);
    assert_eq!(list["keptCount"], 1);
}

/// The requester alone gets the working link, in their language; a mail server that is down undoes
/// nothing, and no link stays in Activity.
async fn a_member_approval_mails_the_link_to_the_requester_only(
    fx: &Fixture,
    outbox: &Outbox,
    shared: &str,
) {
    let (status, body) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/public/trust-center/{}/access-requests", fx.workspace),
        None,
        Some(json!({
            "name": "Ece Demir", "email": "ece@elsewhere.example", "organisation": "Example Ltd",
            "documentIds": [shared], "language": "tr",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    confirm(fx, &fx.workspace, "ece@elsewhere.example").await;
    outbox.sent.lock().unwrap().clear();
    let id = pending_id(fx, "ece@elsewhere.example").await;
    outbox
        .down
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let (status, approved) = decide(fx, &id, "approve", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["linkEmail"], "failed");
    assert_eq!(approved["request"]["status"], "approved");
    let first = token_of(approved["accessUrl"].as_str().unwrap());
    let grant = |token: &str| format!("/api/public/trust-center/{}/access/{token}", fx.workspace);
    let (status, _) = call_json(&fx.app, Method::GET, &grant(&first), None, None).await;
    assert_eq!(status, StatusCode::OK);

    outbox
        .down
        .store(false, std::sync::atomic::Ordering::Relaxed);
    let (status, reissued) = decide(fx, &id, "link", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{reissued}");
    assert_eq!(reissued["linkEmail"], "sent");
    let link = reissued["accessUrl"].as_str().unwrap();
    {
        let sent = outbox.sent.lock().unwrap();
        let [(to, language, text)] = sent.as_slice() else {
            panic!("one message, not {}", sent.len());
        };
        assert_eq!(
            (to.as_str(), language.as_str()),
            ("ece@elsewhere.example", "tr")
        );
        assert!(text.contains(link) && !text.contains(&first));
    }
    let (status, _) = call_json(&fx.app, Method::GET, &grant(&token_of(link)), None, None).await;
    assert_eq!(status, StatusCode::OK);
    let kept: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM access_events e WHERE workspace_id = $1
             AND strpos(to_jsonb(e)::text, $2) > 0)",
    )
    .bind(&fx.workspace)
    .bind(token_of(link))
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    assert!(!kept);
}

/// The identity of the installation is one row for the whole database, so this has its own.
async fn a_paused_copy_approves_nothing_by_domain() {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    open_compliance_core::scratch_database::ScratchDatabase::run_scratch_pool(
        open_compliance_core::scratch_database::ScratchDatabase::migrated(&url, &open_compliance_migrations::MIGRATOR),
        "trust_paused",
        5,
        |scratch| async move {
            let pool = scratch.pool();
            let mut fx = fixture_on(pool.clone()).await;
            let outbox = std::sync::Arc::new(Outbox::default());
            let mailer: open_compliance_core::outbound_mail::Mailer = outbox.clone();
            fx.app = fx.app.clone().layer(axum::Extension(mailer));
            let actor = UploadActor {
                app: &fx.app,
                workspace: &fx.workspace,
                member: "priya",
                cookie: &fx.operator,
            };
            let report = upload_pdf(
                &actor,
                "up-paused",
                "SOC 2 report",
                "soc2.pdf",
                &one_page_pdf("SOC 2 report"),
            )
            .await;
            let document = report["document"]["id"].as_str().unwrap();
            let shared = publish(&fx, "pub-paused", document, "on_request").await;
            for statement in [
                "INSERT INTO trust_center_settings
                     (workspace_id, title, updated_by_member_id, public_visible, auto_approve_domains)
                 VALUES ($1, 'Northwind', 'priya', true, '{buyer.example}')
                 ON CONFLICT (workspace_id) DO UPDATE
                     SET public_visible = true, auto_approve_domains = '{buyer.example}'",
                "INSERT INTO installation_identity (id, mode, restored_from_backup_at)
                 SELECT true, 'unconfirmed', now() WHERE $1 <> ''",
            ] {
                sqlx::query(statement)
                    .bind(&fx.workspace)
                    .execute(pool)
                    .await
                    .unwrap();
            }
            for email in ["ana@buyer.example", "bo@buyer.example"] {
                let (status, body) = ask(&fx, &fx.workspace, email, &[&shared]).await;
                assert_eq!(status, StatusCode::ACCEPTED, "{body}");
                pending_id(&fx, email).await;
            }
            // A member's approval stands on the copy, and mails nobody either.
            let id = pending_id(&fx, "bo@buyer.example").await;
            let (status, approved) = decide(&fx, &id, "approve", json!({})).await;
            assert_eq!(status, StatusCode::OK, "{approved}");
            assert_eq!(approved["linkEmail"], "paused");
            assert!(approved["accessUrl"].is_string());
            assert!(outbox.recipients().is_empty());
            sqlx::query("DELETE FROM installation_identity")
                .execute(pool)
                .await
                .unwrap();
            for email in ["cy@buyer.example", "di@elsewhere.example"] {
                let (status, body) = ask(&fx, &fx.workspace, email, &[&shared]).await;
                assert_eq!(status, StatusCode::ACCEPTED, "{body}");
                assert_eq!(body["confirmByEmail"], true);
            }
            an_unconfirmed_request_reaches_nobody(&fx, &outbox, &shared).await;
            for email in ["cy@buyer.example", "di@elsewhere.example"] {
                assert_eq!(confirm(&fx, &fx.workspace, email).await, StatusCode::NO_CONTENT);
            }
            pending_id(&fx, "di@elsewhere.example").await;
            assert_eq!(outbox.recipients(), ["cy@buyer.example"]);
            a_member_approval_mails_the_link_to_the_requester_only(&fx, &outbox, &shared).await;
            let mailed = outbox.recipients().len() + 1;
            // Turning off one of an address's links keeps its next request waiting, also while a
            // newer link stays open.
            ask(&fx, &fx.workspace, "cy@buyer.example", &[&shared]).await;
            confirm(&fx, &fx.workspace, "cy@buyer.example").await;
            let list = requests(&fx).await;
            let older = list["requests"]
                .as_array()
                .unwrap()
                .iter()
                .rfind(|item| item["requesterEmail"] == "cy@buyer.example")
                .unwrap()["id"]
                .as_str()
                .unwrap()
                .to_owned();
            let (status, body) = decide(&fx, &older, "revoke", json!({})).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            ask(&fx, &fx.workspace, "cy@buyer.example", &[&shared]).await;
            confirm(&fx, &fx.workspace, "cy@buyer.example").await;
            pending_id(&fx, "cy@buyer.example").await;
            assert_eq!(outbox.recipients().len(), mailed);
        },
    )
    .await;
}
