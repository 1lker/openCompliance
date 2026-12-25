//! The public Trust Center site (`OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN`) and the crawlable pages:
//! the site answers only its workspace's public Trust Center, and both surfaces tell crawlers
//! what to index. On a shared installation several workspaces have such a site on one listener.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use futures_util::future::BoxFuture;
use open_compliance_core::{signin_throttle::SignInThrottle, trust_center_site::TrustCenterSite};
use open_compliance_email_domain::email_domain::resolver::{Answer, DnsResolver, Dnssec, Read};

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
    policy.fix_trust_center(TrustCenterSite::new(SITE, &workspace, ORIGIN).unwrap());
    let state = AppState {
        pool: pool.clone(),
        evidence_store: Some(EvidenceStore::open(store_dir.path().to_path_buf()).unwrap()),
        access: policy,
        oidc: None,
        github: None,
    };
    let throttle = SignInThrottle::default();
    let app = crate::app(state.clone(), dist.path()).layer(axum::Extension(throttle.clone()));
    let site = crate::route_guard_app::trust_center_site(state, dist.path(), throttle);
    let operator = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    open_by_default(&pool, &workspace).await;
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

    // A visitor has one share of a form, whichever of the two addresses it is sent to. This server
    // sends no mail, so a subscription within the share is answered 503.
    let subscribe = async |router: &Router, visitor: &str, email: &str| {
        let proxy = std::net::SocketAddr::from(([172, 18, 0, 3], 443));
        let request = Request::post(format!("{public}/subscriptions"))
            .extension(axum::extract::ConnectInfo(proxy))
            .header("x-forwarded-for", visitor)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "email": email, "language": "en" }).to_string(),
            ))
            .unwrap();
        router.clone().oneshot(request).await.unwrap().status()
    };
    let ana = "ana@buyer.example";
    for _ in 0..25 {
        for router in [&fx.app, &fx.site] {
            assert_eq!(
                subscribe(router, "8.8.8.8", ana).await,
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
    }
    for router in [&fx.app, &fx.site] {
        assert_eq!(
            subscribe(router, "8.8.8.8", ana).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            subscribe(router, "9.9.9.9", ana).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    // The forms take an address only when all of it is shown, and keep a domain in other letters in
    // its ASCII form.
    for unlike in [
        "ana\u{200b}@buyer.example",
        "ana@\u{202e}elpmaxe.reyub",
        "ana\u{e0061}@buyer.example",
    ] {
        assert_eq!(
            subscribe(&fx.site, "9.9.9.9", unlike).await,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        open_compliance_core::validation::valid_mailbox("ana@ex\u{430}mple.org").as_deref(),
        Some("ana@xn--exmple-4nf.org")
    );

    // The two icon addresses a client tries without reading the page lead to this workspace's
    // public icon routes and nowhere else. It has no logo, so the picture made from one answers
    // like any missing record.
    for (path, route) in [
        ("/favicon.ico", "favicon"),
        ("/apple-touch-icon.png", "share-image"),
    ] {
        let (status, headers, _) = send_raw(&fx.site, Method::GET, path, None, None).await;
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT, "{path}");
        assert_eq!(headers[header::LOCATION], format!("{public}/{route}"));
    }
    let (status, _, no_logo) = send_raw(
        &fx.site,
        Method::GET,
        &format!("{public}/share-image"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, missing) = send_raw(
        &fx.app,
        Method::GET,
        "/api/public/trust-center/does-not-exist/share-image",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(no_logo, missing);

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
        (
            Method::GET,
            format!("/api/public/trust-center/{other}/share-image"),
        ),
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

    workspaces_share_the_listener_by_host_name(&fx).await;
}

/// The TXT records organisations published, by name.
#[derive(Default)]
struct PublishedDns(Mutex<HashMap<String, String>>);

impl DnsResolver for PublishedDns {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Read> {
        let text = self.0.lock().unwrap().get(name).cloned();
        Box::pin(async move {
            Ok(text.map_or_else(Answer::none, |text| Answer::texts(&[text.as_str()])))
        })
    }

    fn dnssec<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Dnssec> {
        Box::pin(async { Dnssec::NotDeterminable })
    }

    fn describe(&self) -> &str {
        "published"
    }
}

async fn at(router: &Router, host: Option<&str>, path: &str) -> (StatusCode, String) {
    let mut request = Request::get(path);
    if let Some(host) = host {
        request = request.header(header::HOST, host);
    }
    let request = request.body(Body::empty()).unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// One workspace of a shared installation, with a published document and an address of its own.
struct Tenant {
    workspace: String,
    cookie: String,
    title: &'static str,
    document: String,
    host: String,
}

impl Tenant {
    fn api(&self) -> String {
        format!("/api/public/trust-center/{}", self.workspace)
    }

    fn download(&self) -> String {
        format!("{}/documents/{}/download", self.api(), self.document)
    }

    async fn set_domain(&self, app: &Router, domain: Option<&str>) -> Value {
        let (status, saved) = call_json(
            app,
            Method::PUT,
            "/api/trust-center/settings",
            Some(&self.cookie),
            Some(json!({
                "workspaceId": self.workspace, "memberId": "priya",
                "expectedUpdatedAt": settings_version(app, &self.cookie).await,
                "subprocessorsEnabled": false, "customDomain": domain,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        saved["settings"].clone()
    }
}

/// Two workspaces prove an address each. The host name a request names decides whose Trust Center
/// answers, and nothing of the other one can be reached there.
async fn workspaces_share_the_listener_by_host_name(fx: &SiteFixture) {
    let mut policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    policy.multi_workspace = true;
    policy.trust_center_from_settings();
    let state = AppState {
        pool: fx.pool.clone(),
        evidence_store: Some(EvidenceStore::open(fx._store_dir.path().to_path_buf()).unwrap()),
        access: policy,
        oidc: None,
        github: None,
    };
    let dns = Arc::new(PublishedDns::default());
    let resolver: Arc<dyn DnsResolver> = dns.clone();
    let app = crate::app(state.clone(), fx._dist.path()).layer(axum::Extension(resolver));
    let site = crate::route_guard_app::trust_center_site(
        state,
        fx._dist.path(),
        SignInThrottle::default(),
    );

    let mut tenants = Vec::new();
    for title in ["Northwind SOC 2", "Southwind SOC 2"] {
        let workspace = access::random_token().unwrap();
        let cookie = sign_in_as(&fx.pool, &fx.app, &workspace, "priya", Role::Operator, &[]).await;
        open_by_default(&fx.pool, &workspace).await;
        let tenant = Tenant {
            document: publish_document(&app, &workspace, &cookie, title).await,
            host: format!("trust-{}.example.test", &workspace[..12]),
            workspace,
            cookie,
            title,
        };
        let saved = tenant.set_domain(&app, Some(&tenant.host)).await;
        let on_the_app = format!("{ORIGIN}/trust/{}", tenant.workspace);
        assert_eq!(saved["publicUrl"], on_the_app);
        let (status, _) = at(&site, Some(&tenant.host), "/").await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "an address is served once proved"
        );

        let proof = |field: &str| saved["customDomain"][field].as_str().unwrap().to_owned();
        dns.0
            .lock()
            .unwrap()
            .insert(proof("verificationName"), proof("verificationValue"));
        let (status, checked) = call_json(
            &app,
            Method::POST,
            "/api/trust-center/custom-domain/check",
            Some(&tenant.cookie),
            Some(json!({ "workspaceId": tenant.workspace, "memberId": "priya" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{checked}");
        let settings = &checked["settings"];
        assert_eq!(settings["customDomain"]["serving"], true, "{checked}");
        assert_eq!(settings["publicUrl"], format!("https://{}/", tenant.host));
        tenants.push(tenant);
    }
    let [north, south] = &tenants[..] else {
        unreachable!()
    };

    for (own, other) in [(north, south), (south, north)] {
        let host = own.host.as_str();
        for spelling in [
            host.to_owned(),
            format!("{}:443", host.to_uppercase()),
            format!("{host}."),
        ] {
            let (status, page) = at(&site, Some(&spelling), "/").await;
            assert_eq!(status, StatusCode::OK, "{spelling}: {page}");
            for expected in [
                format!("<link rel=\"canonical\" href=\"https://{host}/\" />"),
                format!(
                    "<meta name=\"oc-trust-center-site\" content=\"{}\" />",
                    own.workspace
                ),
                own.title.to_owned(),
            ] {
                assert!(page.contains(&expected), "{spelling}: {page}");
            }
            assert!(!page.contains(other.title) && !page.contains(&other.workspace));
        }
        let (_, robots) = at(&site, Some(host), "/robots.txt").await;
        assert!(robots.contains(&format!("Sitemap: https://{host}/sitemap.xml")));
        let (_, sitemap) = at(&site, Some(host), "/sitemap.xml").await;
        assert_eq!(sitemap.matches("<url>").count(), 1, "{sitemap}");
        assert!(sitemap.contains(&format!("<loc>https://{host}/</loc>")));
        for (path, expected) in [
            (own.api(), StatusCode::OK),
            (own.download(), StatusCode::OK),
            (other.api(), StatusCode::NOT_FOUND),
            (other.download(), StatusCode::NOT_FOUND),
            ("/api/session".to_owned(), StatusCode::NOT_FOUND),
        ] {
            assert_eq!(
                at(&site, Some(host), &path).await.0,
                expected,
                "{host} {path}"
            );
        }
        // On the app the page names its site, and only the site lists it.
        let (_, page) = at(&app, None, &format!("/trust/{}", own.workspace)).await;
        assert!(
            page.contains(&format!("href=\"https://{host}/\"")),
            "{page}"
        );
        let (_, sitemap) = at(&app, None, "/sitemap.xml").await;
        assert!(!sitemap.contains(&own.workspace) && !sitemap.contains(host));
    }

    // A host nobody proved, and a request that names none, reach nothing at all.
    for host in [
        None,
        Some(""),
        Some("trust.example.test"),
        Some("127.0.0.1"),
    ] {
        for path in [
            "/",
            "/robots.txt",
            "/sitemap.xml",
            "/favicon.ico",
            "/apple-touch-icon.png",
            "/assets/app.js",
            "/access/token",
            &north.api(),
            &north.download(),
        ] {
            let (status, body) = at(&site, host, path).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{host:?} {path}: {body}");
        }
    }

    // Removing an address takes that site down and leaves the other one up.
    north.set_domain(&app, None).await;
    for (tenant, expected) in [(north, StatusCode::NOT_FOUND), (south, StatusCode::OK)] {
        assert_eq!(at(&site, Some(&tenant.host), "/").await.0, expected);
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
    policy.fix_trust_center(TrustCenterSite::new(SITE, &workspace, ORIGIN).unwrap());
    let state = AppState {
        pool,
        evidence_store: None,
        access: policy,
        oidc: None,
        github: None,
    };
    let site =
        crate::route_guard_app::trust_center_site(state, dist.path(), SignInThrottle::default());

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
