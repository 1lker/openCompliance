//! The public Trust Center site (`OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN`) and the crawlable pages:
//! the site answers only its workspace's public Trust Center, and both surfaces tell crawlers
//! what to index.

use open_compliance_core::trust_center_site::TrustCenterSite;

use super::*;

const SITE: &str = "https://trust.example.test";
const TEMPLATE: &str = "<!doctype html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"UTF-8\" />\n    <title>Open Compliance</title>\n    <script type=\"module\" crossorigin src=\"/assets/app.js\"></script>\n  </head>\n  <body>\n    <div id=\"root\"></div>\n  </body>\n</html>\n";

struct SiteFixture {
    pool: PgPool,
    app: Router,
    site: Router,
    workspace: String,
    operator: String,
    _store_dir: TempDir,
    _dist: TempDir,
}

async fn site_fixture() -> SiteFixture {
    // A test binary has no stamp command, so a grant download stamps its PDF on a thread.
    crate::trust_center::access_requests::watermark::stamp_on_this_process();
    let pool = pool().await;
    let store_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(store_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let dist = tempfile::tempdir().unwrap();
    std::fs::write(dist.path().join("index.html"), TEMPLATE).unwrap();
    std::fs::create_dir(dist.path().join("assets")).unwrap();
    std::fs::write(dist.path().join("assets/app.js"), "export {};").unwrap();
    let workspace = access::random_token().unwrap();
    let mut policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    policy.trust_center = Some(TrustCenterSite::new(SITE, &workspace, ORIGIN).unwrap());
    let state = AppState {
        pool: pool.clone(),
        evidence_store: Some(EvidenceStore::open(store_dir.path().to_path_buf()).unwrap()),
        access: policy,
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), dist.path());
    let site = crate::route_guard_app::trust_center_site(state, dist.path()).unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    SiteFixture {
        pool,
        app,
        site,
        workspace,
        operator,
        _store_dir: store_dir,
        _dist: dist,
    }
}

async fn publish(fx: &SiteFixture, title: &str) -> String {
    publish_document(&fx.app, &fx.workspace, &fx.operator, title).await
}

async fn publish_document(app: &Router, workspace: &str, cookie: &str, title: &str) -> String {
    let actor = UploadActor {
        app,
        workspace,
        member: "priya",
        cookie,
    };
    let uploaded = upload_pdf(
        &actor,
        "upload-soc2",
        "SOC 2",
        "soc2.pdf",
        b"%PDF-1.7 synthetic",
    )
    .await;
    let (status, published) = call_json(
        app,
        Method::POST,
        "/api/trust-center/documents",
        Some(cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "publish-soc2",
            "documentId": uploaded["document"]["id"],
            "publicTitle": title,
            "confirmNonPublicDisclosure": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{published}");
    published["document"]["id"].as_str().unwrap().to_owned()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn robots_header(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-robots-tag")
        .and_then(|value| value.to_str().ok())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_site_answers_only_its_workspaces_public_trust_center() {
    let fx = site_fixture().await;
    let id = publish(&fx, "SOC 2 <Type II> attestation").await;

    let (status, headers, body) = send_raw(&fx.site, Method::GET, "/", None, None).await;
    let page = text(&body);
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
    assert!(
        page.contains("<link rel=\"canonical\" href=\"https://trust.example.test/\" />"),
        "{page}"
    );
    assert!(page.contains("<meta name=\"robots\" content=\"index, follow\" />"));
    assert!(page.contains(&format!(
        "<meta name=\"oc-trust-center-site\" content=\"{}\" />",
        fx.workspace
    )));
    assert!(
        page.contains("SOC 2 &lt;Type II&gt; attestation"),
        "the content is in the page"
    );
    assert!(page.contains("<script type=\"module\" crossorigin src=\"/assets/app.js\"></script>"));
    assert_eq!(robots_header(&headers), None, "the page may be indexed");

    let public = format!("/api/public/trust-center/{}", fx.workspace);
    let (status, headers, body) = send_raw(&fx.site, Method::GET, &public, None, None).await;
    assert_eq!(status, StatusCode::OK, "{}", text(&body));
    assert_eq!(robots_header(&headers), Some("noindex, nofollow"));
    let (status, headers, body) = send_raw(
        &fx.site,
        Method::GET,
        &format!("{public}/documents/{id}/download"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"%PDF-1.7 synthetic");
    assert_eq!(robots_header(&headers), Some("noindex, nofollow"));
    let (status, _, _) = send_raw(&fx.site, Method::GET, "/assets/app.js", None, None).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, body) = send_raw(&fx.site, Method::GET, "/robots.txt", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        text(&body),
        "User-agent: *\nAllow: /\n\nSitemap: https://trust.example.test/sitemap.xml\n"
    );
    let (status, _, body) = send_raw(&fx.site, Method::GET, "/sitemap.xml", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let sitemap = text(&body);
    assert_eq!(sitemap.matches("<url>").count(), 1, "{sitemap}");
    assert!(
        sitemap.contains("<loc>https://trust.example.test/</loc><lastmod>"),
        "{sitemap}"
    );

    // Another workspace, sign-in, sessions, the workspace app and its API do not exist here,
    // signed in or not.
    let other = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&other)
        .execute(&fx.pool)
        .await
        .unwrap();
    for (method, path) in [
        (Method::GET, format!("/api/public/trust-center/{other}")),
        (Method::GET, format!("{public}x")),
        (Method::GET, "/api/session".to_owned()),
        (Method::POST, "/api/session".to_owned()),
        (Method::GET, "/api/trust-center".to_owned()),
        (Method::GET, "/api/oidc/start".to_owned()),
        (Method::GET, "/trust-center".to_owned()),
        (Method::GET, format!("/trust/{}", fx.workspace)),
        (Method::GET, "/controls".to_owned()),
    ] {
        for cookie in [None, Some(fx.operator.as_str())] {
            let (status, headers, body) =
                send_raw(&fx.site, method.clone(), &path, cookie, None).await;
            assert_eq!(
                status,
                StatusCode::NOT_FOUND,
                "{method} {path}: {}",
                text(&body)
            );
            assert!(headers.get(header::SET_COOKIE).is_none(), "{method} {path}");
            assert_eq!(
                robots_header(&headers),
                Some("noindex, nofollow"),
                "{method} {path}"
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn before_anyone_signs_in_the_site_shows_its_own_not_found_page_not_the_workspace_app() {
    let pool = pool().await;
    let dist = tempfile::tempdir().unwrap();
    std::fs::write(dist.path().join("index.html"), TEMPLATE).unwrap();
    let workspace = access::random_token().unwrap();
    let mut policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    policy.trust_center = Some(TrustCenterSite::new(SITE, &workspace, ORIGIN).unwrap());
    let state = AppState {
        pool,
        evidence_store: None,
        access: policy,
        oidc: None,
        github: None,
    };
    let site = crate::route_guard_app::trust_center_site(state, dist.path()).unwrap();

    let (status, headers, body) = send_raw(&site, Method::GET, "/", None, None).await;
    let page = text(&body);
    assert_eq!(status, StatusCode::NOT_FOUND, "{page}");
    assert_eq!(headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
    assert!(
        page.contains(&format!(
            "<meta name=\"oc-trust-center-site\" content=\"{workspace}\" />"
        )),
        "the web app renders the site's Trust Center, not the workspace app: {page}"
    );
    assert!(page.contains("<meta name=\"robots\" content=\"noindex, nofollow\" />"));
}
