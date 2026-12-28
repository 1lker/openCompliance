//! Drive real browser bindings through the router and a migrated database.
use super::*;
use axum::response::Response;
use nornir_auth_saml::test_support::{
    ResponseParams, Sign, encode, idp_metadata_xml, response_xml, sign_response,
};

struct Fixture {
    app: Router,
    db: PgPool,
    w: String,
    owner: String,
    user: String,
}

fn cookie(response: &Response, name: &str) -> String {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(name))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

/// A refusal leads back to the sign-in screen and opens no session.
fn refused(response: &Response) -> bool {
    let sets_session = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|v| v.to_str().unwrap().starts_with("oc_loopback_session="));
    response.status() == StatusCode::SEE_OTHER
        && response.headers()[header::LOCATION] == "/?signIn=not_finished"
        && !sets_session
}

impl Fixture {
    async fn new() -> Self {
        let db = capture_pool().await;
        let app = crate::app(state(db.clone()), Path::new("unused"));
        let w = access::random_token().unwrap();
        let owner = sign_in_as(&db, &app, &w, "owner", Role::Operator, &[]).await;
        let user = sign_in_as(&db, &app, &w, "user", Role::Operator, &[]).await;
        sqlx::query(
            "INSERT INTO workspace_member_profiles (workspace_id,member_id,contact_email)
            VALUES ($1,'owner','owner@example.org'),($1,'user','user@example.org')
            ON CONFLICT(workspace_id,member_id) DO UPDATE SET contact_email=excluded.contact_email",
        )
        .bind(&w)
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO workspace_saml (workspace_id,revision,metadata_xml,email_attribute,name_attribute,domains,enforced,tested_at,recovery_member)
            VALUES ($1,'r',$2,'email','name',ARRAY['example.org'],false,now(),'owner')")
            .bind(&w).bind(idp_metadata_xml("issuer","https://idp.example.org/sso")).execute(&db).await.unwrap();
        Self {
            app,
            db,
            w,
            owner,
            user,
        }
    }

    async fn session(&self, cookie: &str) -> StatusCode {
        self.app
            .clone()
            .oneshot(
                Request::get("/api/session")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    async fn start(&self, test: bool) -> (String, String) {
        let (path, session) = if test {
            ("/api/workspace/saml/test", &self.owner)
        } else {
            ("/api/saml/start", &self.user)
        };
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post(path)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, session)
                    .body(Body::from(json!({"workspaceId":self.w}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let flow = cookie(&response, "oc_loopback_saml=");
        let data: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap();
        let id = url::Url::parse(data["location"].as_str().unwrap())
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "RelayState")
            .unwrap()
            .1
            .into_owned();
        (id, flow)
    }

    fn signed(&self, id: Option<&str>, person: &str) -> String {
        let base = format!("{ORIGIN}/api/saml/{}", self.w);
        let mut p = ResponseParams::new(
            "issuer",
            person,
            &format!("{base}/metadata"),
            &format!("{base}/acs"),
            chrono::Utc::now().timestamp(),
        );
        p.assertion_id = format!("_{}", access::random_token().unwrap());
        p.in_response_to = id.map(str::to_owned);
        p.attributes = vec![
            ("email".into(), vec![format!("{person}@example.org")]),
            ("name".into(), vec![person.into()]),
        ];
        encode(&sign_response(&response_xml(&p), Sign::Assertion))
    }

    async fn post(&self, signed: &str, relay: &str, flow: &str) -> Response {
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLResponse", signed)
            .append_pair("RelayState", relay)
            .append_pair("confirm", "yes")
            .finish();
        self.app
            .clone()
            .oneshot(
                Request::post(format!("/api/saml/{}/acs", self.w))
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, flow)
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap()
    }
}

pub(super) async fn check_saml_routes() {
    request_cookie_relay_and_workspace_must_all_match_and_the_old_session_ends().await;
    idp_requires_opt_in_unique_mapping_and_an_unclaimed_assertion().await;
    a_test_must_return_as_the_initiating_admin_and_never_replaces_their_session().await;
    a_revision_change_during_verification_refuses_the_old_assertion().await;
    enforcement_withdraws_preview_access_including_missing_email_and_deletion_revokes_trust().await;
    repeated_starts_stop_before_writing_another_request().await;
}

async fn request_cookie_relay_and_workspace_must_all_match_and_the_old_session_ends() {
    let a = Fixture::new().await;
    let b = Fixture::new().await;
    let (id, flow) = a.start(false).await;
    let signed = a.signed(Some(&id), "user");
    let wrong = format!("oc_loopback_saml={}", access::random_token().unwrap());
    for (relay, cookie) in [("other", flow.as_str()), (&id, ""), (&id, wrong.as_str())] {
        assert!(refused(&a.post(&signed, relay, cookie).await));
    }
    assert!(refused(&b.post(&signed, &id, &flow).await));
    let unknown = a.signed(Some("_unknown"), "user");
    assert!(refused(&a.post(&unknown, "_unknown", &flow).await));
    let (expired, old_flow) = a.start(false).await;
    sqlx::query("UPDATE saml_requests SET expires_at=now() WHERE request_id=$1")
        .bind(&expired)
        .execute(&a.db)
        .await
        .unwrap();
    assert!(refused(
        &a.post(&a.signed(Some(&expired), "user"), &expired, &old_flow)
            .await
    ));
    assert_eq!(a.session(&a.user).await, StatusCode::OK);
    // Cross-site POST carries only the flow cookie, not the Strict session cookie.
    let res = a.post(&signed, &id, &flow).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(res.headers().get_all(header::SET_COOKIE).iter().any(|v| {
        let c = v.to_str().unwrap();
        c.starts_with("oc_loopback_saml=;") && c.contains("Max-Age=0")
    }));
    assert_eq!(a.session(&a.user).await, StatusCode::UNAUTHORIZED);
    let session = cookie(&res, "oc_loopback_session=");
    assert_eq!(a.session(&session).await, StatusCode::OK);
    assert!(refused(
        &a.post(&a.signed(Some(&id), "user"), &id, &flow).await
    ));
    sqlx::query("UPDATE workspace_saml SET revision='changed' WHERE workspace_id=$1")
        .bind(&a.w)
        .execute(&a.db)
        .await
        .unwrap();
    assert_eq!(a.session(&session).await, StatusCode::UNAUTHORIZED);
}

async fn idp_requires_opt_in_unique_mapping_and_an_unclaimed_assertion() {
    let a = Fixture::new().await;
    let signed = a.signed(None, "user");
    assert!(refused(&a.post(&signed, "", "").await));
    sqlx::query("UPDATE workspace_saml SET allow_idp_initiated=true WHERE workspace_id=$1")
        .bind(&a.w)
        .execute(&a.db)
        .await
        .unwrap();
    sqlx::query("UPDATE workspace_member_profiles SET contact_email='USER@example.org' WHERE workspace_id=$1 AND member_id='owner'").bind(&a.w).execute(&a.db).await.unwrap();
    assert!(refused(&a.post(&signed, "", "").await));
    sqlx::query("UPDATE workspace_member_profiles SET contact_email='owner@example.org' WHERE workspace_id=$1 AND member_id='owner'").bind(&a.w).execute(&a.db).await.unwrap();
    cookie(&a.post(&signed, "", "").await, "oc_loopback_session=");
    assert!(refused(&a.post(&signed, "", "").await));
    cookie(
        &a.post(&a.signed(None, "user"), "", "").await,
        "oc_loopback_session=",
    );
    // The company vouches for someone who is no member: no session, and the screen says why.
    sqlx::query("UPDATE workspace_member_profiles SET contact_email='gone@example.org' WHERE workspace_id=$1 AND member_id='user'").bind(&a.w).execute(&a.db).await.unwrap();
    let unknown = a.post(&a.signed(None, "user"), "", "").await;
    assert_eq!(
        unknown.headers()[header::LOCATION],
        "/?signIn=provider_no_member"
    );
    let cookies = unknown.headers().get_all(header::SET_COOKIE);
    assert!(
        !cookies
            .iter()
            .any(|v| v.to_str().unwrap().starts_with("oc_loopback_session="))
    );
}

async fn a_test_must_return_as_the_initiating_admin_and_never_replaces_their_session() {
    let a = Fixture::new().await;
    sqlx::query("UPDATE workspace_saml SET tested_at=NULL WHERE workspace_id=$1")
        .bind(&a.w)
        .execute(&a.db)
        .await
        .unwrap();
    let (id, flow) = a.start(true).await;
    // An answer PostgreSQL cannot store as text names no attempt and leaves this one open.
    assert!(refused(
        &a.post(&a.signed(Some(&id), "user"), "\0", &flow).await
    ));
    let other = a.post(&a.signed(Some(&id), "user"), &id, &flow).await;
    assert_eq!(
        other.headers()[header::LOCATION],
        "/settings/workspace#saml-test=not_finished"
    );
    assert_eq!(cookie(&other, "oc_loopback_saml="), "oc_loopback_saml=");
    let tested = || {
        sqlx::query_scalar::<_, bool>(
            "SELECT tested_at IS NOT NULL FROM workspace_saml WHERE workspace_id=$1",
        )
        .bind(&a.w)
    };
    assert!(!tested().fetch_one(&a.db).await.unwrap());
    // The refused attempt is used up, also for the administrator who started it.
    assert!(refused(
        &a.post(&a.signed(Some(&id), "owner"), &id, &flow).await
    ));
    assert!(!tested().fetch_one(&a.db).await.unwrap());
    let (id, flow) = a.start(true).await;
    let response = a.post(&a.signed(Some(&id), "owner"), &id, &flow).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/settings/workspace");
    assert_eq!(cookie(&response, "oc_loopback_saml="), "oc_loopback_saml=");
    assert_eq!(a.session(&a.owner).await, StatusCode::OK);
    assert!(tested().fetch_one(&a.db).await.unwrap());
}

async fn a_revision_change_during_verification_refuses_the_old_assertion() {
    let a = Fixture::new().await;
    sqlx::query("UPDATE workspace_saml SET allow_idp_initiated=true WHERE workspace_id=$1")
        .bind(&a.w)
        .execute(&a.db)
        .await
        .unwrap();
    let signed = a.signed(None, "user");
    let db = a.db.clone();
    let w = a.w.clone();
    let mut change = db.begin().await.unwrap();
    access::lock_workspace(&mut change, &w).await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *change)
        .await
        .unwrap();
    let request = tokio::spawn(async move { a.post(&signed, "", "").await });
    // Wait for the ACS to finish verification and block at its workspace lock.
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))",
        )
        .bind(pid)
        .fetch_one(&db)
        .await
        .unwrap()
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    sqlx::query("UPDATE workspace_saml SET revision='new' WHERE workspace_id=$1")
        .bind(&w)
        .execute(&mut *change)
        .await
        .unwrap();
    change.commit().await.unwrap();
    assert!(refused(&request.await.unwrap()));
}

async fn enforcement_withdraws_preview_access_including_missing_email_and_deletion_revokes_trust() {
    let a = Fixture::new().await;
    let (id, flow) = a.start(false).await;
    let pending = a.signed(Some(&id), "user");
    sqlx::query("UPDATE workspace_saml SET enforced=true WHERE workspace_id=$1")
        .bind(&a.w)
        .execute(&a.db)
        .await
        .unwrap();
    assert_eq!(a.session(&a.user).await, StatusCode::UNAUTHORIZED);
    sqlx::query("UPDATE workspace_member_profiles SET contact_email=NULL WHERE workspace_id=$1 AND member_id='user'")
        .bind(&a.w).execute(&a.db).await.unwrap();
    assert_eq!(a.session(&a.user).await, StatusCode::UNAUTHORIZED);
    assert_eq!(a.session(&a.owner).await, StatusCode::OK);
    let (login, secret) = a.start(false).await;
    let res = a
        .post(&a.signed(Some(&login), "owner"), &login, &secret)
        .await;
    let session = cookie(&res, "oc_loopback_session=");
    let delete = |revision: &str| {
        a.app.clone().oneshot(
            Request::delete("/api/workspace/saml")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &a.owner)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"revision":revision}).to_string()))
                .unwrap(),
        )
    };
    assert_eq!(
        delete("stale").await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(a.session(&session).await, StatusCode::OK);
    assert_eq!(delete("r").await.unwrap().status(), StatusCode::OK);
    assert_eq!(a.session(&session).await, StatusCode::UNAUTHORIZED);
    assert!(refused(&a.post(&pending, &id, &flow).await));
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM saml_requests WHERE workspace_id=$1")
        .bind(&a.w)
        .fetch_one(&a.db)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

async fn repeated_starts_stop_before_writing_another_request() {
    use crate::signin_throttle::{Settings, SignInThrottle};
    let a = Fixture::new().await;
    let throttle = SignInThrottle::new(Settings {
        source_max_attempts: 1,
        ..Default::default()
    });
    for status in [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS] {
        let response = a
            .app
            .clone()
            .oneshot(
                Request::post("/api/saml/start")
                    .extension(throttle.clone())
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"workspaceId":a.w}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status);
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM saml_requests WHERE workspace_id=$1")
        .bind(&a.w)
        .fetch_one(&a.db)
        .await
        .unwrap();
    assert_eq!(count, 1);

    // ACS traffic has its own budget. Rejected posts count before parsing, and a
    // spoofed forwarding header from an untrusted peer cannot change its bucket.
    let callback = |source: &str, forwarded: &str, flow: &str, data: String| {
        a.app.clone().oneshot(
            Request::post(format!("/api/saml/{}/acs", a.w))
                .extension(throttle.clone())
                .extension(axum::extract::ConnectInfo(
                    source.parse::<std::net::SocketAddr>().unwrap(),
                ))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("x-forwarded-for", forwarded)
                .header(header::COOKIE, flow)
                .body(Body::from(data))
                .unwrap(),
        )
    };
    let oversized = || "x".repeat(crate::limits::BODY_LIMIT_256K + 1);
    assert!(refused(
        &callback("192.0.2.1:8000", "198.51.100.1", "", oversized())
            .await
            .unwrap()
    ));
    let limited = callback("192.0.2.1:8001", "198.51.100.2", "", oversized())
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        limited.headers()[header::LOCATION],
        "/?signIn=too_many_attempts"
    );
    assert!(limited.headers().contains_key(header::RETRY_AFTER));
    // An administrator's connection test ends where it began.
    let (_, test) = a.start(true).await;
    let limited = callback("192.0.2.1:8002", "198.51.100.2", &test, oversized())
        .await
        .unwrap();
    assert_eq!(
        limited.headers()[header::LOCATION],
        "/settings/workspace#saml-test=too_many_attempts"
    );
    assert!(refused(
        &callback(
            "192.0.2.2:8000",
            "198.51.100.1",
            "",
            "SAMLResponse=invalid".into()
        )
        .await
        .unwrap()
    ));
}
