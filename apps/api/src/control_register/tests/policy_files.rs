use base64::Engine;

use super::*;

const POLICIES: &str = "/api/program/policies";
const MINE: &str = "/api/policy-acknowledgements";
const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

fn router(pool: &PgPool) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
}

/// A GET answered with a file: its status, content type, `Content-Disposition` and bytes.
async fn download(app: &Router, path: &str, cookie: &str) -> (StatusCode, String, String, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let value = |name: header::HeaderName| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    let content_type = value(header::CONTENT_TYPE);
    let disposition = value(header::CONTENT_DISPOSITION);
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, content_type, disposition, bytes)
}

fn binding(workspace: &str, member: &str, request: &str) -> Value {
    json!({"workspaceId":workspace,"memberId":member,"requestId":request})
}

async fn draft(
    app: &Router,
    operator: &str,
    workspace: &str,
    key: &str,
    title: &str,
    content: &str,
) -> String {
    let mut creation = binding(workspace, "operator", &format!("create-{key}"));
    creation["title"] = json!(title);
    creation["content"] = json!(content);
    let (status, created) = call(app, POLICIES, Some(operator), Some(creation)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["revision"]["policyId"].as_str().unwrap().to_owned()
}

async fn approve(app: &Router, operator: &str, workspace: &str, id: &str) {
    let mut review = binding(workspace, "operator", &format!("review-{id}"));
    review["decision"] = json!("approved");
    review["reason"] = json!("Ready for the workspace.");
    review["singleOperator"] = json!(true);
    let path = format!("{POLICIES}/{id}/revisions/1/review");
    let (status, body) = call(app, &path, Some(operator), Some(review)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

async fn publish(app: &Router, operator: &str, workspace: &str, id: &str) {
    let path = format!("{POLICIES}/{id}/revisions/1/publish");
    let publication = binding(workspace, "operator", &format!("publish-{id}"));
    let (status, body) = call(app, &path, Some(operator), Some(publication)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

/// Assigns revision 1 of policy `id` to `recipient` and answers the assignment ID.
async fn assign(
    app: &Router,
    operator: &str,
    workspace: &str,
    id: &str,
    recipient: &str,
) -> String {
    let mut grant = binding(workspace, "operator", &format!("grant-{id}-{recipient}"));
    grant["recipientMemberId"] = json!(recipient);
    let path = format!("{POLICIES}/{id}/revisions/1/acknowledgements");
    let (status, body) = call(app, &path, Some(operator), Some(grant)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["assignment"]["id"].as_str().unwrap().to_owned()
}

/// A PNG picture of 4 by 2 red pixels.
const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAQAAAACCAIAAADwyuo0AAAAEklEQVR4nGM8ISfHAANMDEgAABlYAQijcLdOAAAAAElFTkSuQmCC";

/// A Word document with a heading, a picture it holds and a picture it only links to.
fn word_with_pictures(text: &str) -> Vec<u8> {
    use std::io::Write;
    const OFFICE: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let drawing = |blip: &str| {
        format!(
            r#"<w:p><w:r><w:drawing><wp:inline><wp:extent cx="1905000" cy="952500"/><wp:docPr id="1" name="p" descr="Access flow"/><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:blipFill><a:blip {blip}/></pic:blipFill><pic:spPr><a:prstGeom prst="rect"/></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"#
        )
    };
    let document = format!(
        r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="{OFFICE}" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p>{}{}</w:body></w:document>"#,
        drawing(r#"r:embed="rId1""#),
        drawing(r#"r:link="rId2""#),
    );
    let relationships = format!(
        r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{OFFICE}/image" Target="media/image1.png"/><Relationship Id="rId2" Type="{OFFICE}/image" Target="https://pictures.example/2.png" TargetMode="External"/></Relationships>"#
    );
    let picture = base64::engine::general_purpose::STANDARD
        .decode(PNG)
        .unwrap();
    let mut package = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, bytes) in [
        ("word/document.xml", document.as_bytes()),
        ("word/_rels/document.xml.rels", relationships.as_bytes()),
        ("word/media/image1.png", &picture),
    ] {
        package
            .start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        package.write_all(bytes).unwrap();
    }
    package.finish().unwrap().into_inner()
}

fn is_pdf(content_type: &str, bytes: &[u8]) -> bool {
    content_type == "application/pdf" && bytes.starts_with(b"%PDF-")
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn policy_pdfs_and_pictures_reach_only_the_members_who_may_read_the_text() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let beta = access::random_token().unwrap();
    let app = router(&pool);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let participant = sign_in(&pool, &app, &workspace, "recipient", Role::Participant).await;
    let second = sign_in(&pool, &app, &workspace, "second", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &beta, "operator", Role::Operator).await;
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    let in_force = format!("{POLICIES}/in-force/pdf");

    let id = draft(
        &app,
        &operator,
        &workspace,
        "access",
        "Erişim ve parola politikası",
        "# Erişim\n\nアクセス権を管理します。\n\n- Größe\n- ไทย தமி",
    )
    .await;
    let revision_pdf = format!("{POLICIES}/{id}/revisions/1/pdf");
    assert_eq!(
        call(&app, &revision_pdf, Some(&operator), None).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"revision_not_approved"})
        )
    );
    assert_eq!(
        call(&app, &in_force, Some(&operator), None).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"policy_revision_not_in_force"})
        )
    );

    approve(&app, &operator, &workspace, &id).await;
    // The file is not written with marks in place of its text until the member says so.
    assert_eq!(
        call(&app, &revision_pdf, Some(&operator), None).await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error":"pdf_characters_missing","characters":["த","ம","ி"]})
        )
    );
    let as_it_is = |path: &str| format!("{path}?allowMissingCharacters=true");
    let (status, content_type, disposition, bytes) =
        download(&app, &as_it_is(&revision_pdf), &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert!(is_pdf(&content_type, &bytes), "{content_type}");
    let text = lopdf::Document::load_mem(&bytes)
        .unwrap()
        .extract_text(&[1])
        .unwrap();
    assert!(
        text.contains("アクセス権を管理します。")
            && text.contains("ไทย")
            && text.contains("\u{FFFD}"),
        "{text}"
    );
    assert!(
        disposition.starts_with("attachment")
            && disposition.contains(&format!("policy-{id}-revision-1.pdf")),
        "{disposition}"
    );
    assert_eq!(
        call(&app, &revision_pdf, Some(&participant), None).await,
        wrong_role
    );
    assert_eq!(
        call(&app, &in_force, Some(&participant), None).await,
        wrong_role
    );
    let (status, hidden) = call(&app, &revision_pdf, Some(&foreign), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{hidden}");
    assert_eq!(
        call(
            &app,
            &format!("{POLICIES}/{}/revisions/1/pdf", i64::MAX),
            Some(&foreign),
            None
        )
        .await,
        (status, hidden.clone())
    );
    assert_eq!(
        call(&app, &in_force, Some(&foreign), None).await.0,
        StatusCode::CONFLICT,
        "another workspace's policy is not in this workspace's bundle"
    );

    publish(&app, &operator, &workspace, &id).await;
    let (status, content_type, disposition, bytes) =
        download(&app, &as_it_is(&in_force), &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert!(is_pdf(&content_type, &bytes), "{content_type}");
    assert!(disposition.contains("policies-in-force-"), "{disposition}");

    let assignment = assign(&app, &operator, &workspace, &id, "recipient").await;
    let assigned_pdf = format!("{MINE}/{assignment}/pdf");
    let (status, content_type, _, bytes) =
        download(&app, &as_it_is(&assigned_pdf), &participant).await;
    assert_eq!(status, StatusCode::OK);
    assert!(is_pdf(&content_type, &bytes), "{content_type}");
    let missing = call(
        &app,
        &format!("{MINE}/{}/pdf", i64::MAX),
        Some(&second),
        None,
    )
    .await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert_eq!(
        call(&app, &assigned_pdf, Some(&second), None).await,
        missing
    );
    assert_eq!(
        call(&app, &assigned_pdf, Some(&operator), None).await,
        missing
    );
    let foreign_missing = download(&app, &format!("{MINE}/{}/pdf", i64::MAX), &foreign).await;
    assert_eq!(foreign_missing.0, StatusCode::NOT_FOUND);
    assert_eq!(
        download(&app, &assigned_pdf, &foreign).await,
        foreign_missing,
        "another workspace's assignment reads byte for byte like a missing one"
    );

    // A picture of an imported file reaches those who may read the text, and nobody else.
    let mut import = binding(&workspace, "operator", "import-pictures");
    import["fileName"] = json!("Access.docx");
    import["fileContent"] = json!(
        base64::engine::general_purpose::STANDARD.encode(word_with_pictures("Access is reviewed."))
    );
    let (status, imported) = call(
        &app,
        &format!("{POLICIES}/import"),
        Some(&operator),
        Some(import),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    assert_eq!(imported["picturesLeftOut"], 1, "the linked picture");
    // A text that leaves no room for the names of its pictures is kept whole without them.
    let long = "Reviewed. ".repeat(1_599);
    let mut import = binding(&workspace, "operator", "import-long");
    import["fileName"] = json!("Long.docx");
    import["fileContent"] =
        json!(base64::engine::general_purpose::STANDARD.encode(word_with_pictures(&long)));
    let path = format!("{POLICIES}/import");
    let (status, without) = call(&app, &path, Some(&operator), Some(import)).await;
    assert_eq!(status, StatusCode::CREATED, "{without}");
    assert_eq!(without["picturesLeftOut"], 2);
    assert_eq!(without["revision"]["content"], long.trim());
    let content = imported["revision"]["content"].as_str().unwrap();
    let (_, address) = content.split_once("![Access flow](picture:").unwrap();
    let (digest, size) = address.split_once('/').unwrap();
    assert!(size.starts_with("200x100)"), "{content}");
    assert!(!content.contains("pictures.example"), "{content}");
    let id = imported["revision"]["policyId"].as_str().unwrap();
    let picture = format!("/api/program/policy-pictures/{digest}");
    let (status, content_type, _, stored) = download(&app, &picture, &operator).await;
    assert_eq!(
        (status, content_type.as_str()),
        (StatusCode::OK, "image/png")
    );
    assert_eq!(
        call(&app, &picture, Some(&participant), None).await,
        wrong_role
    );
    let missing = format!("/api/program/policy-pictures/{}", "0".repeat(64));
    let missing = download(&app, &missing, &foreign).await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert_eq!(download(&app, &picture, &foreign).await, missing);

    approve(&app, &operator, &workspace, id).await;
    publish(&app, &operator, &workspace, id).await;
    let (_, _, _, pdf) =
        download(&app, &format!("{POLICIES}/{id}/revisions/1/pdf"), &operator).await;
    let pdf = lopdf::Document::load_mem(&pdf).unwrap();
    assert!(pdf.objects.values().any(|object| {
        object.as_stream().is_ok_and(|stream| {
            stream
                .dict
                .get(b"Subtype")
                .and_then(lopdf::Object::as_name)
                .is_ok_and(|name| name == b"Image")
        })
    }));
    let assignment = assign(&app, &operator, &workspace, id, "recipient").await;
    let assigned = format!("{MINE}/{assignment}");
    let (status, read) = call(&app, &assigned, Some(&participant), None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(
        read["policy"]["pictures"],
        json!([{
            "digest": digest,
            "mediaType": "image/png",
            "fileContent": base64::engine::general_purpose::STANDARD.encode(stored),
        }])
    );
    assert_eq!(
        call(&app, &assigned, Some(&second), None).await.0,
        StatusCode::NOT_FOUND
    );
}
