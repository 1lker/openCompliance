//! Trust Center branding, questions and answers, and the confidentiality terms on the grant,
//! through the router: an accent and a favicon, the questions the page answers, grants that skip
//! the terms by address or work domain, and the PDF record of an acceptance.

use base64::{Engine, engine::general_purpose::STANDARD};

use super::*;

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR synthetic favicon";
/// A real picture, two pixels wide and one tall: the server decodes a logo to make its tab icon.
const LOGO: &[u8] = b"\x89\x50\x4e\x47\x0d\x0a\x1a\x0a\x00\x00\x00\x0d\x49\x48\x44\x52\x00\x00\x00\x02\x00\x00\x00\x01\x08\x06\x00\x00\x00\xf4\x22\x7f\x8a\x00\x00\x00\x0e\x49\x44\x41\x54\x78\xda\x63\x08\x0f\x3e\xf9\x1f\x84\x01\x13\x9d\x04\xe5\xfd\xce\x59\x9b\x00\x00\x00\x00\x49\x45\x4e\x44\xae\x42\x60\x82";

async fn settings(fx: &Fixture, extra: Value) -> (StatusCode, Value) {
    let mut body = json!({
        "workspaceId": fx.workspace, "memberId": "priya", "subprocessorsEnabled": false
    });
    if let (Some(target), Some(source)) = (body.as_object_mut(), extra.as_object()) {
        target.extend(source.clone());
    }
    call_json(
        &fx.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&fx.operator),
        Some(body),
    )
    .await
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
async fn accent_favicon_and_questions_are_saved_and_shown_publicly() {
    let fx = fixture().await;
    let (status, body) = settings(
        &fx,
        json!({
            "brandAccent": "teal",
            "favicon": STANDARD.encode(PNG),
            "faqs": [
                { "question": " Do you encrypt data at rest? ", "answer": "Yes.\nAES-256." },
                { "question": "Where is data hosted?", "answer": "In the EU." },
            ],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let saved = &body["settings"];
    assert_eq!(saved["brandAccent"], "teal");
    assert_eq!(saved["faqs"][0]["question"], "Do you encrypt data at rest?");
    assert_eq!(saved["faqs"][1]["answer"], "In the EU.");
    let favicon_url = saved["faviconUrl"].as_str().unwrap().to_owned();
    assert!(favicon_url.starts_with(&format!(
        "/api/public/trust-center/{}/favicon?v=",
        fx.workspace
    )));

    let page = public_page(&fx).await;
    assert_eq!(page["brandAccent"], "teal");
    assert_eq!(page["faviconUrl"], favicon_url.as_str());
    assert_eq!(page["faqs"].as_array().unwrap().len(), 2);
    let (status, headers, bytes) = send_raw(&fx.app, Method::GET, &favicon_url, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "image/png");
    assert_eq!(bytes, PNG);

    // Omitted fields keep their values; the server page carries the favicon and the answers.
    let (status, body) = settings(&fx, json!({ "title": "Northwind Trust Center" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["settings"]["brandAccent"], "teal");
    assert_eq!(body["settings"]["faviconUrl"], favicon_url.as_str());
    assert_eq!(body["settings"]["faqs"].as_array().unwrap().len(), 2);

    // A file that is not a PNG or ICO, an unknown accent, or a multi-line question is refused
    // and changes nothing.
    for refused in [
        json!({ "favicon": STANDARD.encode(b"<svg onload=\"alert(1)\"/>") }),
        json!({ "brandAccent": "#ff0000" }),
        json!({ "faqs": [{ "question": "Two\nlines?", "answer": "No." }] }),
    ] {
        let (status, body) = settings(&fx, refused.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused} {body}");
    }
    assert_eq!(public_page(&fx).await["brandAccent"], "teal");

    // Null removes the accent and the favicon; an empty list removes the questions.
    let (status, body) = settings(
        &fx,
        json!({ "brandAccent": null, "favicon": null, "faqs": [] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page = public_page(&fx).await;
    assert_eq!(page["brandAccent"], Value::Null);
    assert_eq!(page["faviconUrl"], Value::Null);
    assert_eq!(page["faqs"], json!([]));
    let (status, _, _) = send_raw(&fx.app, Method::GET, &favicon_url, None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The workspace's logo is public only with its Trust Center page: another workspace's address
    // and a Trust Center that is switched off both answer exactly like a workspace with no logo.
    assert_eq!(page["logoUrl"], Value::Null);
    let logo_of = |workspace: &str| format!("/api/public/trust-center/{workspace}/logo");
    let favicon_of = |workspace: &str| format!("/api/public/trust-center/{workspace}/favicon");
    let (status, _, missing) =
        send_raw(&fx.app, Method::GET, &logo_of(&fx.workspace), None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    sqlx::query(
        "UPDATE workspaces SET logo = $2, logo_media_type = 'image/png', logo_updated_at = now()
         WHERE id = $1",
    )
    .bind(&fx.workspace)
    .bind(LOGO)
    .execute(&fx.pool)
    .await
    .unwrap();
    let page = public_page(&fx).await;
    let logo_url = page["logoUrl"].as_str().unwrap().to_owned();
    assert!(logo_url.starts_with(&format!("{}?v=", logo_of(&fx.workspace))));
    let (status, headers, bytes) = send_raw(&fx.app, Method::GET, &logo_url, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "image/png");
    assert_eq!(bytes, LOGO);
    // With no favicon of its own, the page's tab icon is made from the logo: a square PNG the
    // server wrote, under the same rule as the logo.
    let logo_icon_url = page["faviconUrl"].as_str().unwrap().to_owned();
    assert!(logo_icon_url.starts_with(&format!(
        "/api/public/trust-center/{}/favicon?v=logo-",
        fx.workspace
    )));
    let (status, headers, icon) = send_raw(&fx.app, Method::GET, &logo_icon_url, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "image/png");
    assert_eq!(&icon[16..24], [0, 0, 0, 64, 0, 0, 0, 64], "64 px square");
    let other = access::random_token().unwrap();
    for address in [logo_of(&other), favicon_of(&other)] {
        let (status, _, body) = send_raw(&fx.app, Method::GET, &address, None, None).await;
        assert_eq!((status, &body), (StatusCode::NOT_FOUND, &missing));
    }
    // A logo the server cannot decode makes no icon, so the page keeps the product's own.
    sqlx::query("UPDATE workspaces SET logo = $2, logo_updated_at = now() WHERE id = $1")
        .bind(&fx.workspace)
        .bind(&LOGO[..20])
        .execute(&fx.pool)
        .await
        .unwrap();
    let page = public_page(&fx).await;
    assert!(page["logoUrl"].is_string());
    assert!(page["faviconUrl"].is_null(), "{page}");
    let (status, body) = settings(&fx, json!({ "publicVisible": false })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for address in [&logo_url, &logo_icon_url] {
        let (status, _, body) = send_raw(&fx.app, Method::GET, address, None, None).await;
        assert_eq!((status, &body), (StatusCode::NOT_FOUND, &missing));
    }
}

async fn publish_on_request(fx: &Fixture) -> String {
    let actor = UploadActor {
        app: &fx.app,
        workspace: &fx.workspace,
        member: "priya",
        cookie: &fx.operator,
    };
    let uploaded = upload_pdf(
        &actor,
        "up-soc2",
        "SOC 2 report",
        "soc2.pdf",
        &one_page_pdf("SOC 2 report"),
    )
    .await;
    let (status, body) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace, "memberId": "priya", "requestId": "pub-soc2",
            "documentId": uploaded["document"]["id"], "confirmNonPublicDisclosure": true,
            "access": "on_request",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["document"]["id"].as_str().unwrap().to_owned()
}

/// Asks for `document` from `email`, approves the request and returns its ID and link token.
async fn approved(fx: &Fixture, email: &str, document: &str) -> (String, String, Value) {
    let (status, body) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/public/trust-center/{}/access-requests", fx.workspace),
        None,
        Some(json!({
            "name": "Ana Lopez", "email": email, "organisation": "Example (Buyer) Ltd",
            "documentIds": [document],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let (_, list) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center/access-requests",
        Some(&fx.operator),
        None,
    )
    .await;
    let id = list["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["requesterEmail"] == email)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, decision) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/trust-center/access-requests/{id}/approve"),
        Some(&fx.operator),
        Some(json!({ "workspaceId": fx.workspace, "memberId": "priya" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decision}");
    let token = decision["accessUrl"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_owned();
    (id, token, decision["request"].clone())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn exempt_grants_skip_the_terms_and_an_acceptance_keeps_its_pdf_record() {
    let fx = fixture().await;
    let document = publish_on_request(&fx).await;
    let (status, body) = settings(
        &fx,
        json!({
            "ndaText": "Keep these documents confidential.",
            "ndaExempt": ["@Auditor.example", "Legal@Partner.example"],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["settings"]["ndaExempt"],
        json!(["auditor.example", "legal@partner.example"])
    );
    let slug = fx.workspace.clone();

    // An address at an exempt domain gets a grant without terms and downloads at once.
    let (exempt_id, exempt_token, request) = approved(&fx, "kim@auditor.example", &document).await;
    assert_eq!(request["ndaVersion"], Value::Null);
    assert_eq!(request["ndaExemptMatch"], "auditor.example");
    assert_eq!(request["ndaRecordAvailable"], false);
    let (status, grant) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{slug}/access/{exempt_token}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grant}");
    assert_eq!(grant["ndaText"], Value::Null);
    assert!(grant["documents"][0]["downloadPath"].is_string(), "{grant}");
    let (status, _, _) = send_raw(
        &fx.app,
        Method::GET,
        &format!("/api/trust-center/access-requests/{exempt_id}/nda-record"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an exempt grant has no record"
    );

    // Another address at a partner whose only one address is exempt accepts the terms first.
    let (id, token, request) = approved(&fx, "ana@partner.example", &document).await;
    assert_eq!(request["ndaVersion"], 1);
    assert_eq!(request["ndaExemptMatch"], Value::Null);
    let record_path = format!("/api/public/trust-center/{slug}/access/{token}/nda-record");
    let (status, _, _) = send_raw(&fx.app, Method::GET, &record_path, None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "no record before acceptance");
    let (status, grant) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/public/trust-center/{slug}/access/{token}/accept"),
        None,
        Some(json!({ "name": "Ana Lopez", "ndaVersion": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grant}");
    assert_eq!(grant["ndaRecordPath"], record_path.as_str());

    // The visitor and the operator download the same stored record.
    let (status, headers, visitor_copy) =
        send_raw(&fx.app, Method::GET, &record_path, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/pdf");
    assert!(visitor_copy.starts_with(b"%PDF-1.4"));
    let text = String::from_utf8_lossy(&visitor_copy);
    assert!(text.contains("(Accepted by: Ana Lopez) Tj"), "{text}");
    assert!(text.contains("(Organisation: Example \\(Buyer\\) Ltd) Tj"));
    assert!(text.contains("(Keep these documents confidential.) Tj"));
    let (status, _, operator_copy) = send_raw(
        &fx.app,
        Method::GET,
        &format!("/api/trust-center/access-requests/{id}/nda-record"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(operator_copy, visitor_copy);
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT nda_pdf FROM trust_center_access_requests WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&fx.workspace)
    .bind(&id)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    assert_eq!(stored, visitor_copy);
    let (_, list) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center/access-requests",
        Some(&fx.operator),
        None,
    )
    .await;
    let row = list["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id.as_str())
        .unwrap()
        .clone();
    assert_eq!(row["ndaRecordAvailable"], true);

    // Changing the exemptions later does not change a decided grant.
    let (status, _) = settings(&fx, json!({ "ndaExempt": [] })).await;
    assert_eq!(status, StatusCode::OK);
    let (status, grant) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{slug}/access/{exempt_token}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(grant["ndaText"], Value::Null);

    // Another workspace reads the record exactly like a missing request.
    let other = fixture().await;
    let missing = format!(
        "/api/trust-center/access-requests/{}/nda-record",
        "0".repeat(32)
    );
    let (status_other, _, body_other) = send_raw(
        &other.app,
        Method::GET,
        &format!("/api/trust-center/access-requests/{id}/nda-record"),
        Some(&other.operator),
        None,
    )
    .await;
    let (status_missing, _, body_missing) = send_raw(
        &other.app,
        Method::GET,
        &missing,
        Some(&other.operator),
        None,
    )
    .await;
    assert_eq!(status_other, StatusCode::NOT_FOUND);
    assert_eq!(status_missing, StatusCode::NOT_FOUND);
    assert_eq!(body_other, body_missing);
}

/// Answers every TXT read with what the test recorded for that name.
/// A name, the texts it holds and the alias it points at.
type DnsRecord = (String, Vec<String>, Option<String>);

struct RecordedDns(std::sync::Mutex<Vec<DnsRecord>>);

impl open_compliance_email_domain::email_domain::resolver::DnsResolver for RecordedDns {
    fn txt<'a>(
        &'a self,
        name: &'a str,
    ) -> futures_util::future::BoxFuture<
        'a,
        open_compliance_email_domain::email_domain::resolver::Read,
    > {
        let mut answer = open_compliance_email_domain::email_domain::resolver::Answer::none();
        if let Some((_, texts, alias)) = self
            .0
            .lock()
            .unwrap()
            .iter()
            .find(|(recorded, _, _)| recorded == name)
        {
            answer.texts.clone_from(texts);
            answer.alias.clone_from(alias);
        }
        Box::pin(async move { Ok(answer) })
    }

    fn dnssec<'a>(
        &'a self,
        _: &'a str,
    ) -> futures_util::future::BoxFuture<
        'a,
        open_compliance_email_domain::email_domain::resolver::Dnssec,
    > {
        Box::pin(async {
            open_compliance_email_domain::email_domain::resolver::Dnssec::NotDeterminable
        })
    }

    fn describe(&self) -> &str {
        "recorded"
    }
}

async fn check(fx: &Fixture) -> (StatusCode, Value) {
    call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/custom-domain/check",
        Some(&fx.operator),
        Some(json!({ "workspaceId": fx.workspace, "memberId": "priya" })),
    )
    .await
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_custom_domain_is_proved_by_its_txt_record_and_belongs_to_one_workspace() {
    let mut fx = fixture().await;
    let dns = std::sync::Arc::new(RecordedDns(std::sync::Mutex::new(Vec::new())));
    let resolver: std::sync::Arc<
        dyn open_compliance_email_domain::email_domain::resolver::DnsResolver,
    > = dns.clone();
    fx.app = fx.app.clone().layer(axum::Extension(resolver.clone()));
    let domain = format!("trust-{}.example.test", &fx.workspace[..12]);
    let (status, body) = check(&fx).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    let (status, body) = settings(
        &fx,
        json!({ "customDomain": format!(" {} ", domain.to_uppercase()) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let saved = body["settings"]["customDomain"].clone();
    assert_eq!(saved["domain"], domain.as_str());
    assert_eq!(
        saved["verificationName"],
        format!("_open-compliance-challenge.{domain}").as_str()
    );
    let proof = saved["verificationValue"].as_str().unwrap().to_owned();
    assert!(proof.starts_with("open-compliance-verification="));
    assert!(saved["verifiedAt"].is_null());

    // A record that is not the proof proves nothing.
    dns.0.lock().unwrap().push((
        format!("_open-compliance-challenge.{domain}"),
        vec!["open-compliance-verification=someone-else".to_owned()],
        None,
    ));
    let (status, body) = check(&fx).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["settings"]["customDomain"]["verifiedAt"].is_null());
    assert!(body["settings"]["customDomain"]["checkedAt"].is_string());

    dns.0.lock().unwrap().extend([
        (
            format!("_open-compliance-challenge.{domain}"),
            vec![proof.clone()],
            None,
        ),
        (
            domain.clone(),
            Vec::new(),
            Some("site.example.test.".to_owned()),
        ),
    ]);
    dns.0.lock().unwrap().remove(0);
    let (status, body) = check(&fx).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let verified = body["settings"]["customDomain"].clone();
    assert!(verified["verifiedAt"].is_string(), "{verified}");
    assert_eq!(verified["alias"], "site.example.test");

    // Saving the same domain keeps its proof; another domain starts over.
    let (status, body) = settings(&fx, json!({ "customDomain": domain })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["settings"]["customDomain"]["verifiedAt"],
        verified["verifiedAt"]
    );
    assert_eq!(
        body["settings"]["customDomain"]["verificationValue"],
        proof.as_str()
    );

    // Another workspace may name the domain, but cannot verify it while this one holds it, even
    // when its own proof is published too.
    let mut other = fixture().await;
    other.app = other.app.clone().layer(axum::Extension(resolver.clone()));
    let (status, body) = settings(&other, json!({ "customDomain": domain })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let other_proof = body["settings"]["customDomain"]["verificationValue"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(other_proof, proof);
    dns.0
        .lock()
        .unwrap()
        .iter_mut()
        .find(|(name, _, _)| name.starts_with("_open-compliance-challenge."))
        .unwrap()
        .1
        .push(other_proof);
    let (status, body) = check(&other).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    let other_domain = format!("docs-{}.example.test", &fx.workspace[..12]);
    let (status, body) = settings(&fx, json!({ "customDomain": other_domain })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["settings"]["customDomain"]["verifiedAt"].is_null());
    assert_ne!(
        body["settings"]["customDomain"]["verificationValue"],
        proof.as_str()
    );

    for refused in ["com", "https://trust.example.test", "10.0.0.1"] {
        let (status, body) = settings(&fx, json!({ "customDomain": refused })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}: {body}");
    }

    let (status, body) = settings(&fx, json!({ "customDomain": null })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["settings"]["customDomain"].is_null());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_longest_questions_save_and_a_body_past_the_limit_says_it_is_too_large() {
    use open_compliance_audit::trust_center::{SETTINGS_BODY_LIMIT, branding as limits};
    let fx = fixture().await;
    let faqs: Vec<Value> = (0..limits::FAQ_MAX)
        .map(|index| {
            json!({
                "question": format!("{index} {}", "ü".repeat(limits::FAQ_QUESTION_MAX - 4)),
                "answer": "ü\n".repeat(limits::FAQ_ANSWER_MAX / 2),
            })
        })
        .collect();
    let (status, body) = settings(&fx, json!({ "faqs": faqs })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["settings"]["faqs"].as_array().map(Vec::len),
        Some(limits::FAQ_MAX)
    );

    let (status, body) = settings(&fx, json!({ "summary": "a".repeat(SETTINGS_BODY_LIMIT) })).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(body["error"], "payload_too_large");
}
