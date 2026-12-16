//! Trust Center extras through the router: contact address, privacy notice and links, a status
//! and certificate per framework, and access requests approved by work domain.

use std::sync::{Arc, Mutex};

use axum::Extension;
use open_compliance_core::outbound_mail::{MailFailure, MailFuture, Mailer, OutboundMail};

use super::*;

/// Records every email instead of sending it; fails every send when `fail` is set.
#[derive(Default)]
pub(super) struct RecordingMailer {
    pub(super) sent: Mutex<Vec<(String, String, String)>>,
    pub(super) fail: bool,
}

impl OutboundMail for RecordingMailer {
    fn send<'a>(
        &'a self,
        to: &'a str,
        subject: String,
        body: String,
        _logo: Option<open_compliance_core::workspace_logo::PrintLogo>,
    ) -> MailFuture<'a> {
        Box::pin(async move {
            if self.fail {
                return Err(MailFailure::NotSent);
            }
            self.sent
                .lock()
                .unwrap()
                .push((to.to_owned(), subject, body));
            Ok(())
        })
    }
}

async fn settings(fx: &Fixture, app: &Router, extra: Value) -> (StatusCode, Value) {
    let mut body = json!({
        "workspaceId": fx.workspace, "memberId": "priya", "subprocessorsEnabled": false
    });
    if let (Some(target), Some(source)) = (body.as_object_mut(), extra.as_object()) {
        target.extend(source.clone());
    }
    call_json(
        app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&fx.operator),
        Some(body),
    )
    .await
}

async fn publish(fx: &Fixture, request_id: &str, title: &str, access: &str) -> String {
    let actor = UploadActor {
        app: &fx.app,
        workspace: &fx.workspace,
        member: "priya",
        cookie: &fx.operator,
    };
    let uploaded = upload_pdf(
        &actor,
        &format!("up-{request_id}"),
        title,
        "file.pdf",
        &one_page_pdf(title),
    )
    .await;
    let (status, body) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace, "memberId": "priya", "requestId": request_id,
            "documentId": uploaded["document"]["id"], "confirmNonPublicDisclosure": true,
            "access": access,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["document"]["id"].as_str().unwrap().to_owned()
}

/// An active synthetic framework pack named `name`; returns its ID.
async fn active_pack(fx: &Fixture, framework: &str, name: &str) -> String {
    let pack: i64 = sqlx::query_scalar(
        "INSERT INTO framework_packs (workspace_id, origin, framework, edition, name, source_note,
             licence_note, content_digest, recorded_by_member_id, request_id)
         VALUES ($1, 'custom', $2, '2026', $3, 'Synthetic test pack', 'Synthetic test pack',
             repeat('a', 64), 'priya', 'pack-' || $2)
         RETURNING id",
    )
    .bind(&fx.workspace)
    .bind(framework)
    .bind(name)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO framework_pack_activations
             (workspace_id, pack_id, active, recorded_by_member_id, request_id)
         VALUES ($1, $2, true, 'priya', 'activate-' || $2)",
    )
    .bind(&fx.workspace)
    .bind(pack)
    .execute(&fx.pool)
    .await
    .unwrap();
    pack.to_string()
}

async fn public_page(fx: &Fixture) -> Value {
    let (status, page) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{}", fx.workspace),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    page
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn contact_privacy_and_links_are_saved_in_order_and_shown_publicly() {
    let fx = fixture().await;
    let (status, body) = settings(
        &fx,
        &fx.app,
        json!({
            "contactEmail": " security@acme.example ",
            "privacyUrl": "https://acme.example/privacy",
            "links": [
                { "label": "Status page", "url": "https://status.acme.example" },
                { "label": "Security policy", "url": "https://acme.example/security" }
            ]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["settings"]["contactEmail"], "security@acme.example");
    assert_eq!(body["settings"]["links"][1]["label"], "Security policy");

    // Omitted fields keep their values; an update that sends the links replaces them.
    let (status, body) = settings(
        &fx,
        &fx.app,
        json!({ "links": [{ "label": "Status page", "url": "https://status.acme.example" }] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["settings"]["privacyUrl"],
        "https://acme.example/privacy"
    );
    assert_eq!(body["settings"]["links"].as_array().unwrap().len(), 1);

    let page = public_page(&fx).await;
    assert_eq!(page["contactEmail"], "security@acme.example");
    assert_eq!(page["privacyUrl"], "https://acme.example/privacy");
    assert_eq!(page["links"][0]["url"], "https://status.acme.example");

    // Null clears; a plain-http or embedded-credential address and a two-line label are refused.
    let (status, body) = settings(&fx, &fx.app, json!({ "contactEmail": null })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["settings"]["contactEmail"], Value::Null);
    for bad in [
        json!({ "privacyUrl": "http://acme.example/privacy" }),
        json!({ "privacyUrl": "https://user@acme.example" }),
        json!({ "contactEmail": "not an address" }),
        json!({ "links": [{ "label": "Two\nlines", "url": "https://acme.example" }] }),
        json!({ "links": [{ "label": "No address", "url": "" }] }),
        json!({ "autoApproveDomains": ["localhost"] }),
    ] {
        let (status, _) = settings(&fx, &fx.app, bad.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn framework_status_and_certificate_show_only_while_the_certificate_is_published() {
    let fx = fixture().await;
    let soc2 = active_pack(&fx, "soc2-test", "SOC 2").await;
    let iso = active_pack(&fx, "iso-test", "ISO 27001").await;
    let report = publish(&fx, "pub-report", "SOC 2 report", "on_request").await;
    let certificate = publish(&fx, "pub-cert", "ISO certificate", "public").await;

    let (status, body) = settings(
        &fx,
        &fx.app,
        json!({
            "frameworksEnabled": true,
            "frameworks": [
                { "packId": soc2, "status": "compliant", "certificateId": report },
                { "packId": iso, "status": "in_progress", "certificateId": certificate }
            ]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (_, overview) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center",
        Some(&fx.operator),
        None,
    )
    .await;
    let soc2_row = overview["frameworks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["packId"] == soc2.as_str())
        .unwrap()
        .clone();
    assert_eq!(soc2_row["status"], "compliant");
    assert_eq!(soc2_row["certificateId"], report.as_str());

    let page = public_page(&fx).await;
    let named = |name: &str| {
        page["frameworks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(named("SOC 2")["certificate"]["downloadPath"], Value::Null);
    assert_eq!(named("SOC 2")["certificate"]["access"], "on_request");
    assert!(
        named("ISO 27001")["certificate"]["downloadPath"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/documents/{certificate}/download"))
    );

    // A withdrawn certificate leaves the page; the stated status stays.
    let (status, _) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/trust-center/documents/{certificate}/withdraw"),
        Some(&fx.operator),
        Some(json!({ "workspaceId": fx.workspace, "memberId": "priya" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page = public_page(&fx).await;
    let iso_row = page["frameworks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "ISO 27001")
        .unwrap()
        .clone();
    assert_eq!(iso_row["status"], "in_progress");
    assert_eq!(iso_row["certificate"], Value::Null);

    // The operator's overview drops it too, so saving what it shows goes through.
    let (status, overview) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    let shown: Vec<Value> = overview["frameworks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| json!({ "packId": f["packId"], "status": f["status"], "certificateId": f["certificateId"] }))
        .collect();
    let iso_shown = shown.iter().find(|f| f["packId"] == iso).unwrap();
    assert_eq!(iso_shown["certificateId"], Value::Null);
    let (status, body) = settings(&fx, &fx.app, json!({ "frameworks": shown })).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A withdrawn certificate, an unknown pack, a pack named twice and another workspace's pack
    // are refused.
    let other = fixture().await;
    let foreign = active_pack(&other, "soc2-test", "SOC 2").await;
    for bad in [
        json!([{ "packId": iso, "certificateId": certificate }]),
        json!([{ "packId": "999999999", "status": "compliant" }]),
        json!([{ "packId": soc2, "status": "compliant" }, { "packId": soc2 }]),
        json!([{ "packId": foreign, "status": "compliant" }]),
    ] {
        let (status, _) = settings(&fx, &fx.app, json!({ "frameworks": bad })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }

    // Switching the list off hides every framework.
    let (status, _) = settings(&fx, &fx.app, json!({ "frameworksEnabled": false })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(public_page(&fx).await["frameworks"], json!([]));
}

async fn ask(app: &Router, slug: &str, email: &str, document: &str) -> StatusCode {
    let (status, _) = call_json(
        app,
        Method::POST,
        &format!("/api/public/trust-center/{slug}/access-requests"),
        None,
        Some(json!({
            "name": "Ana Lopez", "email": email, "organisation": "Example Buyer Ltd",
            "documentIds": [document],
        })),
    )
    .await;
    status
}

async fn request_of(fx: &Fixture, email: &str) -> Value {
    let (status, body) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center/access-requests",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["requesterEmail"] == email)
        .unwrap()
        .clone()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_request_from_an_approved_domain_is_approved_and_its_link_emailed() {
    let fx = fixture().await;
    let document = publish(&fx, "pub-private", "SOC 2 report", "on_request").await;
    let mailer = Arc::new(RecordingMailer::default());
    let with_mail = fx
        .app
        .clone()
        .layer(Extension(Arc::clone(&mailer) as Mailer));
    let (status, body) = settings(
        &fx,
        &with_mail,
        json!({ "autoApproveDomains": ["Buyer.Example"], "accessDays": 10 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["settings"]["autoApproveDomains"],
        json!(["buyer.example"])
    );
    let (_, overview) = call_json(
        &with_mail,
        Method::GET,
        "/api/trust-center",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(overview["emailAvailable"], true);

    // An address at the domain gets its link by email and opens the document.
    assert_eq!(
        ask(&with_mail, &fx.workspace, "ana@buyer.example", &document).await,
        StatusCode::ACCEPTED
    );
    let request = request_of(&fx, "ana@buyer.example").await;
    assert_eq!(request["status"], "approved");
    assert_eq!(request["autoApprovedDomain"], "buyer.example");
    assert_eq!(request["decidedBy"], Value::Null);
    assert_eq!(request["documents"][0]["documentVersion"], 1);
    let sent = mailer.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, "ana@buyer.example");
    let link = sent[0]
        .2
        .lines()
        .find(|line| line.starts_with("http"))
        .unwrap()
        .to_owned();
    let token = link.rsplit('/').next().unwrap();
    let (status, grant) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{}/access/{token}", fx.workspace),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grant}");

    // A subdomain, another domain and a server without email wait for a member.
    assert_eq!(
        ask(&with_mail, &fx.workspace, "bo@sub.buyer.example", &document).await,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        request_of(&fx, "bo@sub.buyer.example").await["status"],
        "pending"
    );
    assert_eq!(
        ask(&fx.app, &fx.workspace, "cy@buyer.example", &document).await,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        request_of(&fx, "cy@buyer.example").await["status"],
        "pending"
    );
    let (_, overview) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(overview["emailAvailable"], false);
    assert_eq!(mailer.sent.lock().unwrap().len(), 1);

    // When the email cannot be sent, the request waits for a member and opens nothing.
    let failing = fx.app.clone().layer(Extension(Arc::new(RecordingMailer {
        fail: true,
        ..RecordingMailer::default()
    }) as Mailer));
    assert_eq!(
        ask(&failing, &fx.workspace, "di@buyer.example", &document).await,
        StatusCode::ACCEPTED
    );
    let request = request_of(&fx, "di@buyer.example").await;
    assert_eq!(request["status"], "pending");
    assert_eq!(request["autoApprovedDomain"], Value::Null);
    assert_eq!(request["documents"][0]["documentVersion"], Value::Null);

    check_subscription_boundary(&fx, &with_mail).await;
}

/// Exercise tokens for this fixture only. The background mailer is off in router tests.
async fn check_subscription_boundary(fx: &Fixture, app: &Router) {
    let path = format!("/api/public/trust-center/{}/subscriptions", fx.workspace);
    for email in ["reader@example.invalid", "READER@example.invalid"] {
        let (status, _, bytes) = send_raw(
            app,
            Method::POST,
            &path,
            None,
            Some(json!({"email":email, "language":"en"})),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert!(bytes.is_empty());
    }

    let post = |request_id: &str| {
        json!({
            "workspaceId": fx.workspace, "memberId":"priya", "requestId":request_id,
            "title":"Updated notice", "body":"The privacy notice has changed."
        })
    };
    let publish_path = "/api/trust-center/updates";
    let (status, _) = call_json(
        app,
        Method::POST,
        publish_path,
        Some(&fx.operator),
        Some(post("before")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let issue = |digest: [u8; 32]| async move {
        sqlx::query(
            "UPDATE trust_center_mail SET token_digests = ARRAY[$2::bytea] WHERE workspace_id = $1",
        )
        .bind(&fx.workspace)
        .bind(digest.as_slice())
        .execute(&fx.pool)
        .await
        .unwrap()
        .rows_affected()
    };
    // One confirmation despite casing and retries. No update goes to an unverified address.
    let token = access::random_token().unwrap();
    assert_eq!(issue(access::digest_token(&token).unwrap()).await, 1);
    for (url, expected) in [
        (
            "/api/public/trust-center/other/subscriptions/confirm".to_owned(),
            StatusCode::NOT_FOUND,
        ),
        (format!("{path}/unsubscribe"), StatusCode::NOT_FOUND),
        (format!("{path}/confirm"), StatusCode::NO_CONTENT),
        (format!("{path}/confirm"), StatusCode::NOT_FOUND),
    ] {
        let (status, _) =
            call_json(app, Method::POST, &url, None, Some(json!({"token":token}))).await;
        assert_eq!(status, expected);
    }
    for expected in [StatusCode::CREATED, StatusCode::OK] {
        let (status, _) = call_json(
            app,
            Method::POST,
            publish_path,
            Some(&fx.operator),
            Some(post("after")),
        )
        .await;
        assert_eq!(status, expected);
    }
    let token = access::random_token().unwrap();
    assert_eq!(issue(access::digest_token(&token).unwrap()).await, 1);
    let public = public_page(fx).await;
    assert_eq!(public["updates"].as_array().unwrap().len(), 2);
    assert!(!public.to_string().contains("example.invalid"));
    assert!(!public.to_string().contains(&token));

    // A post is public even without SMTP. Replays and blocked posts leave no extra event.
    let (status, _) = call_json(
        &fx.app,
        Method::POST,
        publish_path,
        Some(&fx.operator),
        Some(post("without-mail")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = settings(fx, app, json!({"publicVisible":false})).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call_json(
        app,
        Method::POST,
        publish_path,
        Some(&fx.operator),
        Some(post("hidden")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, activity) = call_json(
        app,
        Method::GET,
        "/api/workspace/activity?kind=trust_center_update_published",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let events = activity["events"].as_array().unwrap();
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|event| event["memberId"] == "priya"));

    let (status, _) = call_json(
        app,
        Method::POST,
        &format!("{path}/unsubscribe"),
        None,
        Some(json!({"token":token})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, feed) = call_json(app, Method::GET, publish_path, Some(&fx.operator), None).await;
    assert_eq!(feed["subscriberCount"], 0);
    assert_eq!(issue(access::digest_token(&token).unwrap()).await, 0);
}
