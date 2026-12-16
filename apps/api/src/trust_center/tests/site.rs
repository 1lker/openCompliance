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

const INDEXED: &str = "<meta name=\"robots\" content=\"index, follow\" />";
const NOT_INDEXED: &str = "<meta name=\"robots\" content=\"noindex, nofollow\" />";

async fn save_settings(app: &Router, workspace: &str, cookie: &str, subprocessors_enabled: bool) {
    let (status, saved) = call_json(
        app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "subprocessorsEnabled": subprocessors_enabled,
            "title": "Contoso Trust Center",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
}

/// A subprocessor in the workspace's vendor register. A new vendor is only proposed, so the public
/// subprocessor list does not show it until [`put_in_use`].
async fn create_subprocessor(app: &Router, workspace: &str, cookie: &str) -> String {
    let (status, created) = call_json(
        app,
        Method::POST,
        "/api/vendors",
        Some(cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "subprocessor-create",
            "name": "CloudHost EU",
            "service": "Managed database hosting",
            "ownerMemberId": "priya",
            "dataShared": "none",
            "processingRole": "subprocessor",
            "country": "Ireland",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["vendor"]["id"].as_str().unwrap().to_owned()
}

/// Approves the vendor and puts it in use.
async fn put_in_use(pool: &PgPool, app: &Router, workspace: &str, cookie: &str, vendor: &str) {
    let today: chrono::NaiveDate =
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
            .fetch_one(pool)
            .await
            .unwrap();
    let (status, approved) = call_json(
        app,
        Method::POST,
        &format!("/api/vendors/{vendor}/approval"),
        Some(cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "subprocessor-approve",
            "expectedRevision": 1,
            "approvedOn": today.to_string(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    let (status, in_use) = call_json(
        app,
        Method::POST,
        &format!("/api/vendors/{vendor}/use"),
        Some(cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "subprocessor-use",
            "expectedRevision": 2,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{in_use}");
}

/// The page at `path` and the sitemap of `router` agree: the page asks to be indexed and the
/// sitemap lists `location` when `indexed`, and neither does when not.
async fn assert_indexing(router: &Router, path: &str, location: &str, indexed: bool, case: &str) {
    let (status, _, body) = send_raw(router, Method::GET, path, None, None).await;
    let page = text(&body);
    assert_eq!(status, StatusCode::OK, "{case}: {page}");
    let (asked, not_asked) = if indexed {
        (INDEXED, NOT_INDEXED)
    } else {
        (NOT_INDEXED, INDEXED)
    };
    assert!(page.contains(asked), "{case}: {page}");
    assert!(!page.contains(not_asked), "{case}: {page}");
    let (_, _, body) = send_raw(router, Method::GET, "/sitemap.xml", None, None).await;
    let sitemap = text(&body);
    assert_eq!(
        sitemap.contains(&format!("<loc>{location}</loc>")),
        indexed,
        "{case}: {sitemap}"
    );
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
async fn the_app_points_crawlers_at_the_site_and_keeps_its_own_pages_out_of_search() {
    let fx = site_fixture().await;
    publish(&fx, "SOC 2 attestation").await;

    // The app's copy of the page names the site as its canonical address.
    let (status, headers, body) = send_raw(
        &fx.app,
        Method::GET,
        &format!("/trust/{}", fx.workspace),
        None,
        None,
    )
    .await;
    let page = text(&body);
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(page.contains("<link rel=\"canonical\" href=\"https://trust.example.test/\" />"));
    assert!(
        !page.contains("oc-trust-center-site"),
        "the app keeps its router"
    );
    assert_eq!(robots_header(&headers), None);

    // The workspace app is behind sign-in: it asks not to be indexed.
    for path in ["/", "/controls", "/trust-center", "/trust/", "/trust/a/b"] {
        let (status, headers, _) = send_raw(&fx.app, Method::GET, path, None, None).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(robots_header(&headers), Some("noindex, nofollow"), "{path}");
    }

    // A copied link that ends in a slash goes to the page's one address.
    let (status, headers, _) = send_raw(
        &fx.app,
        Method::GET,
        &format!("/trust/{}/", fx.workspace),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        headers[header::LOCATION],
        format!("/trust/{}", fx.workspace)
    );

    // An unknown Trust Center is a real 404 the web app still renders.
    let (status, _, body) =
        send_raw(&fx.app, Method::GET, "/trust/no-such-workspace", None, None).await;
    let page = text(&body);
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        page.contains("<meta name=\"robots\" content=\"noindex, nofollow\" />"),
        "{page}"
    );
    assert!(page.contains("<div id=\"root\"></div>"));

    // A Trust Center nobody set up answers, but is not offered to crawlers or listed.
    let untouched = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&untouched)
        .execute(&fx.pool)
        .await
        .unwrap();
    let (status, _, body) = send_raw(
        &fx.app,
        Method::GET,
        &format!("/trust/{untouched}"),
        None,
        None,
    )
    .await;
    let page = text(&body);
    assert_eq!(status, StatusCode::OK);
    assert!(
        page.contains("<meta name=\"robots\" content=\"noindex, nofollow\" />"),
        "{page}"
    );
    assert!(page.contains(&format!(
        "<link rel=\"canonical\" href=\"{ORIGIN}/trust/{untouched}\" />"
    )));

    let (_, _, body) = send_raw(&fx.app, Method::GET, "/robots.txt", None, None).await;
    assert_eq!(
        text(&body),
        format!(
            "User-agent: *\nDisallow: /\nAllow: /trust/\nAllow: /assets/\nAllow: /api/public/trust-center/\n\nSitemap: {ORIGIN}/sitemap.xml\n"
        )
    );
    let (_, _, body) = send_raw(&fx.app, Method::GET, "/sitemap.xml", None, None).await;
    let sitemap = text(&body);
    assert!(
        !sitemap.contains(&fx.workspace),
        "the site lists its own page: {sitemap}"
    );
    assert!(!sitemap.contains(&untouched), "{sitemap}");

    // Operators see where the page is published.
    let (status, overview) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    assert_eq!(
        overview["settings"]["publicUrl"],
        "https://trust.example.test/"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_app_indexes_and_lists_a_trust_center_exactly_when_it_has_public_content() {
    let fx = site_fixture().await;
    let other = access::random_token().unwrap();
    let operator = sign_in_as(&fx.pool, &fx.app, &other, "priya", Role::Operator, &[]).await;
    let (path, location) = (format!("/trust/{other}"), format!("{ORIGIN}/trust/{other}"));
    let check = |indexed: bool, case: &'static str| {
        assert_indexing(&fx.app, &path, &location, indexed, case)
    };

    check(false, "nothing saved").await;
    save_settings(&fx.app, &other, &operator, false).await;
    check(false, "saved settings alone").await;
    save_settings(&fx.app, &other, &operator, true).await;
    check(false, "the list switched on, no subprocessor in use").await;
    let vendor = create_subprocessor(&fx.app, &other, &operator).await;
    check(false, "the list switched on, a subprocessor not yet in use").await;
    put_in_use(&fx.pool, &fx.app, &other, &operator, &vendor).await;
    check(true, "only the subprocessor list is public").await;
    save_settings(&fx.app, &other, &operator, false).await;
    check(false, "the subprocessor list switched off again").await;
    let id = publish_document(&fx.app, &other, &operator, "SOC 2").await;
    check(true, "a published document").await;
    let (status, withdrawn) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/trust-center/documents/{id}/withdraw"),
        Some(&operator),
        Some(json!({ "workspaceId": other, "memberId": "priya" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    check(false, "the only document withdrawn").await;
    save_settings(&fx.app, &other, &operator, true).await;
    check(true, "the list switched on after the withdrawal").await;

    let (status, saved) = call_json(
        &fx.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&operator),
        Some(json!({
            "workspaceId": other, "memberId": "priya", "subprocessorsEnabled": true,
            "indexingEnabled": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["settings"]["indexingEnabled"], false);
    save_settings(&fx.app, &other, &operator, true).await;
    check(false, "an unrelated edit preserves the indexing opt-out").await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_site_indexes_and_lists_its_page_exactly_when_it_has_public_content() {
    let fx = site_fixture().await;
    let check = |indexed: bool, case: &'static str| {
        assert_indexing(&fx.site, "/", "https://trust.example.test/", indexed, case)
    };

    check(false, "nothing saved").await;
    save_settings(&fx.app, &fx.workspace, &fx.operator, false).await;
    check(false, "saved settings alone").await;
    save_settings(&fx.app, &fx.workspace, &fx.operator, true).await;
    check(false, "the list switched on, no subprocessor in use").await;
    let vendor = create_subprocessor(&fx.app, &fx.workspace, &fx.operator).await;
    check(false, "the list switched on, a subprocessor not yet in use").await;
    put_in_use(&fx.pool, &fx.app, &fx.workspace, &fx.operator, &vendor).await;
    check(true, "only the subprocessor list is public").await;
    save_settings(&fx.app, &fx.workspace, &fx.operator, false).await;
    check(false, "the subprocessor list switched off again").await;
    publish(&fx, "SOC 2 attestation").await;
    check(true, "a published document").await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn without_a_site_the_app_page_is_canonical_and_listed() {
    let fx = fixture().await;
    let (status, overview) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    let own = format!("{ORIGIN}/trust/{}", fx.workspace);
    assert_eq!(overview["settings"]["publicUrl"], own);

    let (status, _) = call_json(
        &fx.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "subprocessorsEnabled": false,
            "title": "Northwind Trust Center",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, _, body) = send_raw(&fx.app, Method::GET, "/sitemap.xml", None, None).await;
    assert!(
        !text(&body).contains(&own),
        "settings alone do not publish a Trust Center: {}",
        text(&body)
    );
    publish_document(&fx.app, &fx.workspace, &fx.operator, "SOC 2 attestation").await;
    let (_, _, body) = send_raw(&fx.app, Method::GET, "/sitemap.xml", None, None).await;
    assert!(text(&body).contains(&format!("<loc>{own}</loc>")));
    assert!(
        crate::route_guard_app::trust_center_site(
            AppState {
                pool: fx.pool.clone(),
                evidence_store: None,
                access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
                oidc: None,
                github: None,
            },
            Path::new("unused"),
        )
        .is_none()
    );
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

#[tokio::test]
async fn while_the_database_is_down_the_site_answers_503_with_its_own_page_not_the_workspace_app() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:9/unused")
        .unwrap();
    pool.close().await;
    let dist = tempfile::tempdir().unwrap();
    std::fs::write(dist.path().join("index.html"), TEMPLATE).unwrap();
    let mut policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    policy.trust_center = Some(TrustCenterSite::new(SITE, "acme", ORIGIN).unwrap());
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
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{page}");
    assert_eq!(headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
    assert!(
        page.contains("<meta name=\"oc-trust-center-site\" content=\"acme\" />"),
        "the web app stays on the site's Trust Center: {page}"
    );
    assert!(page.contains("<meta name=\"robots\" content=\"noindex, nofollow\" />"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_site_approves_a_request_from_an_approved_domain_and_emails_its_link() {
    use std::sync::Arc;

    use open_compliance_core::outbound_mail::Mailer;

    let fx = site_fixture().await;
    let mailer = Arc::new(super::extras::RecordingMailer::default());
    let site = crate::route_guard_app::with_mailer(
        fx.site.clone(),
        Some(&(Arc::clone(&mailer) as Mailer)),
    );
    let uploaded = upload_pdf(
        &UploadActor {
            app: &fx.app,
            workspace: &fx.workspace,
            member: "priya",
            cookie: &fx.operator,
        },
        "upload-report",
        "SOC 2",
        "soc2.pdf",
        &one_page_pdf("SOC 2"),
    )
    .await;
    let (status, published) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace, "memberId": "priya", "requestId": "publish-report",
            "documentId": uploaded["document"]["id"], "publicTitle": "SOC 2 report",
            "confirmNonPublicDisclosure": true, "access": "on_request",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{published}");
    let document = published["document"]["id"].as_str().unwrap().to_owned();
    let (status, saved) = call_json(
        &fx.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace, "memberId": "priya", "subprocessorsEnabled": false,
            "autoApproveDomains": ["buyer.example"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    let (status, body) = call_json(
        &site,
        Method::POST,
        &format!("/api/public/trust-center/{}/access-requests", fx.workspace),
        None,
        Some(json!({
            "name": "Ana Lopez", "email": "ana@buyer.example", "organisation": "Example Buyer Ltd",
            "documentIds": [document],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let sent = mailer.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, "ana@buyer.example");
    let status: String = sqlx::query_scalar(
        "SELECT status FROM trust_center_access_requests
         WHERE workspace_id = $1 AND requester_email = $2",
    )
    .bind(&fx.workspace)
    .bind("ana@buyer.example")
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    assert_eq!(status, "approved");
}
