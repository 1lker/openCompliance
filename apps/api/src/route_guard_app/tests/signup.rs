use super::*;
use axum::http::StatusCode as S;
use open_compliance_core::{
    outbound_mail::Mailer,
    signin_throttle::{Settings, SignInThrottle},
};
use open_compliance_identity::platform::{delivery::deliver_due, signup::process_pending};

const START: &str = "/api/signup";
const CONFIRM: &str = "/api/signup/confirm";

async fn post(
    app: &Router,
    path: &str,
    input: &Value,
    source: u8,
) -> (StatusCode, axum::body::Bytes) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::HOST, "wrong.example")
                .header(header::ORIGIN, ORIGIN)
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [192, 0, 2, source],
                    443,
                ))))
                .body(Body::from(input.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    (
        response.status(),
        to_bytes(response.into_body(), 4096).await.unwrap(),
    )
}

async fn members(pool: &PgPool, email: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM workspace_member_profiles WHERE contact_email=$1")
        .bind(email)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Makes the installation an unconfirmed copy, or the confirmed one again.
async fn pause(pool: &PgPool, paused: bool) {
    sqlx::query(if paused {
        "INSERT INTO installation_identity (id, mode, restored_from_backup_at)
         VALUES (true, 'unconfirmed', now())"
    } else {
        "DELETE FROM installation_identity"
    })
    .execute(pool)
    .await
    .unwrap();
}

pub(super) async fn exercise(pool: &PgPool) {
    let mut deployment = state(pool.clone());
    deployment.access.approval_example = false;
    deployment.access.signup_open = false;
    for shared in [false, true] {
        deployment.access.multi_workspace = shared;
        let disabled = crate::app(deployment.clone(), Path::new("unused"));
        let missing = post(&disabled, "/api/missing", &json!({}), 1).await;
        assert_eq!(missing.0, S::NOT_FOUND);
        for path in [START, CONFIRM] {
            assert_eq!(post(&disabled, path, &json!({}), 1).await, missing);
        }
        for path in ["/signup", "/signup/", START] {
            let response = disabled
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), S::NOT_FOUND);
            assert_eq!(
                to_bytes(response.into_body(), 4096).await.unwrap(),
                missing.1
            );
        }
    }
    let mailbox = std::sync::Arc::new(platform::Mailbox::default());
    let mailer: Mailer = mailbox.clone();
    let latest = || {
        let messages = mailbox.0.lock().unwrap();
        let (_, subject, body) = messages.last().unwrap();
        assert!(!subject.contains('<'));
        assert!(!body.contains("wrong.example"));
        let code = body
            .split_once(&format!("{ORIGIN}/signup#confirm="))
            .unwrap()
            .1
            .split_whitespace()
            .next()
            .unwrap();
        assert!(access::digest_token(code).is_some());
        code.to_owned()
    };
    let fresh = access::random_token().unwrap();
    let email = format!("{}@example.org", &fresh[..20]);
    let input = json!({"company":format!("Company <&> {fresh}"),"name":"Owner","email":email,"language":"tr"});
    deployment.access.signup_approval = true;
    let build = |deployment: &AppState| {
        crate::app(deployment.clone(), Path::new("unused"))
            .layer(axum::Extension(mailer.clone()))
            .layer(axum::Extension(SignInThrottle::new(Settings::default())))
    };
    let key = access::random_token().unwrap();
    deployment.access.platform = Some(open_compliance_core::platform::Platform::new(
        &key,
        Settings::default(),
    ));
    let approval = build(&deployment);
    for (key, value) in [
        ("id", "default"),
        ("company", "x\u{202e}y"),
        ("name", "x\ny"),
        ("company", &"x".repeat(161)),
        ("email", "x@a.org\r\nBcc:x@a.org"),
    ] {
        let mut invalid = input.clone();
        invalid[key] = json!(value);
        assert_eq!(post(&approval, START, &invalid, 1).await.0, S::BAD_REQUEST);
    }
    assert!(mailbox.0.lock().unwrap().is_empty());
    let accepted = post(&approval, START, &input, 2).await;
    assert_eq!(accepted.0, S::ACCEPTED);
    assert_eq!(members(pool, &email).await, 0);
    let token = latest();
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT confirmation_digest FROM company_signup_requests WHERE email=$1",
    )
    .bind(&email)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(stored, access::digest_token(&token).unwrap());
    let proof = json!({"token":token});
    let (left, right) = tokio::join!(
        post(&approval, CONFIRM, &proof, 2),
        post(&approval, CONFIRM, &proof, 2)
    );
    assert!(matches!(
        (left.0, right.0),
        (S::ACCEPTED, S::BAD_REQUEST) | (S::BAD_REQUEST, S::ACCEPTED)
    ));
    // Nothing is mailed here, so a paused copy still shows the request to its operator.
    pause(pool, true).await;
    process_pending(&deployment, &mailer).await;
    assert_eq!(members(pool, &email).await, 0);
    let queued:bool=sqlx::query_scalar("SELECT confirmed_at IS NOT NULL AND confirmation_digest IS NULL FROM company_signup_requests WHERE email=$1")
        .bind(&email).fetch_one(pool).await.unwrap();
    assert!(queued);
    pause(pool, false).await;
    sqlx::query(
        "UPDATE company_signup_requests SET expires_at=now()-interval '1 minute' WHERE email=$1",
    )
    .bind(&email)
    .execute(pool)
    .await
    .unwrap();
    process_pending(&deployment, &mailer).await;
    assert_eq!(members(pool, &email).await, 0);

    // Matching names do not collide. A second application from the same
    // verified mailbox is flagged, kept and still actionable by the operator.
    for address in [
        "same@example.test",
        "second@example.test",
        "same@example.test",
    ] {
        let candidate = json!({"company":"Northwind","name":"Ada","email":address});
        assert_eq!(post(&approval, START, &candidate, 5).await, accepted);
        assert_eq!(
            post(&approval, CONFIRM, &json!({"token":latest()}), 5).await,
            accepted
        );
        process_pending(&deployment, &mailer).await;
    }
    let queue = "/api/platform/v1/signup-requests";
    let operator = |method: Method, path: String| {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {key}"))
            .body(Body::empty())
            .unwrap();
        approval.clone().oneshot(req)
    };
    let response = operator(Method::GET, queue.into()).await.unwrap();
    let rows: Vec<Value> =
        serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["possibleDuplicate"], false);
    assert_eq!(rows[1]["possibleDuplicate"], false);
    assert_eq!(rows[2]["possibleDuplicate"], true);
    let choice = rows[2]["id"].as_str().unwrap();
    assert_eq!(
        operator(Method::POST, format!("{queue}/{choice}/approve"))
            .await
            .unwrap()
            .status(),
        S::NO_CONTENT
    );
    assert_eq!(members(pool, "same@example.test").await, 1);
    // A cursor remains usable even after its row was handled.
    sqlx::query("INSERT INTO company_signup_requests(id,company,administrator,email,confirmed_at,expires_at)
        SELECT 'page-'||n,'Example','Applicant','example'||n||'@example.test',now(),now()+interval '1 day'
        FROM generate_series(1,100) n").execute(pool).await.unwrap();
    let page = operator(Method::GET, queue.into()).await.unwrap();
    let cursor = page.headers()["x-next-after"].to_str().unwrap().to_owned();
    let first: Vec<Value> =
        serde_json::from_slice(&to_bytes(page.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(first.len(), 100);
    let handled = first.last().unwrap()["id"].as_str().unwrap();
    assert_eq!(
        operator(Method::POST, format!("{queue}/{handled}/reject"))
            .await
            .unwrap()
            .status(),
        S::NO_CONTENT
    );
    let page = operator(Method::GET, format!("{queue}?after={cursor}"))
        .await
        .unwrap();
    assert!(!page.headers().contains_key("x-next-after"));
    let last: Vec<Value> =
        serde_json::from_slice(&to_bytes(page.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(last.len(), 2);
    assert!(last.iter().all(|row| !first.contains(row)));

    deployment.access.signup_approval = false;
    deployment.access.signup_open = true;
    let open = build(&deployment);
    assert_eq!(post(&open, START, &input, 3).await, accepted);
    let token = latest();
    sqlx::query(
        "UPDATE company_signup_requests SET expires_at=now()-interval '1 minute' WHERE email=$1",
    )
    .bind(&email)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(
        post(&open, CONFIRM, &json!({"token":token}), 3).await.0,
        S::BAD_REQUEST
    );
    process_pending(&deployment, &mailer).await;
    assert_eq!(members(pool, &email).await, 0);
    for attempt in 0..2 {
        assert_eq!(post(&open, START, &input, 3).await, accepted);
        assert_eq!(
            post(&open, CONFIRM, &json!({"token":latest()}), 3).await,
            accepted
        );
        if attempt == 0 {
            // A paused copy creates and mails nothing, and keeps the confirmed request past its time.
            // Someone who had no answer and asked again still gets one workspace.
            pause(pool, true).await;
            sqlx::query(
                "INSERT INTO company_signup_requests
                     (id,company,administrator,email,confirmation_digest,expires_at,requires_approval,verified_at)
                 SELECT md5(id)||'0123456789a','Older request',administrator,upper(email),
                     sha256(confirmation_digest),expires_at,requires_approval,verified_at-interval '1 hour'
                 FROM company_signup_requests WHERE email=$1",
            )
            .bind(&email)
            .execute(pool)
            .await
            .unwrap();
            let sent = mailbox.0.lock().unwrap().len();
            sqlx::query("UPDATE company_signup_requests SET expires_at=now()-interval '1 day' WHERE lower(email)=lower($1)")
                .bind(&email).execute(pool).await.unwrap();
            process_pending(&deployment, &mailer).await;
            assert_eq!(members(pool, &email).await, 0);
            // A copy confirmed as a drill never creates it, so there a request expires.
            sqlx::query("UPDATE installation_identity SET mode='drill'")
                .execute(pool)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO company_signup_requests
                     (id,company,administrator,email,confirmation_digest,expires_at,requires_approval,verified_at)
                 VALUES (repeat('d',43),'Drill','Ada','drill@example.org',sha256('drill'),
                     now()-interval '1 minute',false,now()-interval '1 day')",
            )
            .execute(pool)
            .await
            .unwrap();
            process_pending(&deployment, &mailer).await;
            let left: Vec<String> = sqlx::query_scalar("SELECT email FROM company_signup_requests")
                .fetch_all(pool)
                .await
                .unwrap();
            assert!(!left.contains(&"drill@example.org".to_owned()));
            assert_eq!(mailbox.0.lock().unwrap().len(), sent);
            pause(pool, false).await;
            process_pending(&deployment, &mailer).await;
            assert_eq!(members(pool, &email).await, 1);
            assert_eq!(mailbox.0.lock().unwrap().len(), sent + 1);
            let older: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM company_signup_requests WHERE company='Older request'",
            )
            .fetch_one(pool)
            .await
            .unwrap();
            assert_eq!(older, 0);

            // An invitation that waits to be sent again stays queued the same way.
            sqlx::query(
                "INSERT INTO platform_invitation_deliveries (workspace_id,member_id,email,digest,retry_at)
                 SELECT p.workspace_id,p.member_id,p.contact_email,i.digest,now()-interval '1 hour'
                 FROM workspace_member_profiles p JOIN access_codes i USING (workspace_id,member_id)
                 WHERE p.contact_email=$1",
            )
            .bind(&email)
            .execute(pool)
            .await
            .unwrap();
            for (paused, more) in [(true, 1), (false, 2)] {
                pause(pool, paused).await;
                deliver_due(&deployment, &mailer).await;
                assert_eq!(mailbox.0.lock().unwrap().len(), sent + more);
            }
        }
        process_pending(&deployment, &mailer).await;
        assert_eq!(members(pool, &email).await, 1);
        let (to, subject, message) = mailbox.0.lock().unwrap().last().unwrap().clone();
        assert_eq!(to, email);
        if attempt == 0 {
            // The language of the registration page reaches the workspace and its invitation.
            assert_eq!(subject, "Open Compliance davetiniz");
            let code = message
                .split_once("#code=")
                .unwrap()
                .1
                .split_whitespace()
                .next()
                .unwrap();
            assert_eq!(
                post(&open, "/api/session", &json!({"code":code}), 3)
                    .await
                    .0,
                S::NO_CONTENT
            );
        } else {
            assert!(!message.contains("#code="));
            assert!(!message.contains(&fresh));
        }
    }
    assert_eq!(post(&open, START, &input, 4).await.0, S::TOO_MANY_REQUESTS);
    let mut tagged = input.clone();
    tagged["email"] = json!(email.replace('@', "+tag@"));
    assert_eq!(post(&open, START, &tagged, 4).await.0, S::TOO_MANY_REQUESTS);

    // An administrator can change a display name and enter someone else's
    // contact address. Neither action can reserve that person's new company.
    let workspace: String = sqlx::query_scalar(
        "SELECT workspace_id FROM workspace_member_profiles WHERE contact_email=$1",
    )
    .bind(&email)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE workspaces SET display_name='Beta' WHERE id=$1")
        .bind(&workspace)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO workspace_members(workspace_id,member_id,role,presets) VALUES
        ($1,'unclaimed','operator','{administrator}'),($1,'consultant','operator','{contributor}'),
        ($1,'planted','operator','{administrator}')",
    )
    .bind(&workspace)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE workspace_members SET first_signed_in_at=now() WHERE workspace_id=$1 AND member_id IN ('consultant','planted')")
        .bind(&workspace).execute(pool).await.unwrap();
    // "planted" is an address an administrator added to their own directory and signed in
    // as. The directory is theirs to write, so it must not keep the owner from registering.
    for member in ["unclaimed", "consultant", "planted"] {
        let target = format!("{member}@example.net");
        sqlx::query("INSERT INTO workspace_member_profiles(workspace_id,member_id,contact_email) VALUES ($1,$2,$3)")
            .bind(&workspace).bind(member).bind(&target).execute(pool).await.unwrap();
        let applicant = json!({"company":"Beta","name":"Lee","email":target});
        assert_eq!(post(&open, START, &applicant, 6).await, accepted);
        assert_eq!(
            post(&open, CONFIRM, &json!({"token":latest()}), 6).await,
            accepted
        );
        process_pending(&deployment, &mailer).await;
        assert_eq!(members(pool, &target).await, 2);
    }
    for source in 5..=20 {
        let mut next = input.clone();
        next["email"] = json!(format!("{}-{source}@example.org", &fresh[..20]));
        assert_eq!(post(&open, START, &next, source).await, accepted);
    }
    let mut blocked = input.clone();
    blocked["email"] = json!("limited@EXAMPLE.ORG");
    // Other sources have not consumed this source's domain budget.
    assert_eq!(post(&open, START, &blocked, 22).await, accepted);
    for _ in 0..8 {
        assert_eq!(post(&open, START, &json!({}), 23).await.0, S::BAD_REQUEST);
    }
    assert_eq!(
        post(&open, START, &json!({}), 23).await.0,
        S::TOO_MANY_REQUESTS
    );
    sqlx::query("DELETE FROM company_signup_requests WHERE left(email,20)=$1")
        .bind(&fresh[..20])
        .execute(pool)
        .await
        .unwrap();

    // One shared last slot across two independently constructed API routers.
    sqlx::query("DELETE FROM signup_confirmation_mail")
        .execute(pool)
        .await
        .unwrap();
    deployment.access.signup_mail_per_hour = 1;
    let first = build(&deployment);
    let second = build(&deployment);
    let before = mailbox.0.lock().unwrap().len();
    let (a, b) = tokio::join!(
        post(&first, START, &input, 24),
        post(&second, START, &blocked, 25)
    );
    assert!(matches!(
        (a.0, b.0),
        (S::ACCEPTED, S::TOO_MANY_REQUESTS) | (S::TOO_MANY_REQUESTS, S::ACCEPTED)
    ));
    assert_eq!(mailbox.0.lock().unwrap().len(), before + 1);
    sqlx::query("UPDATE signup_confirmation_mail SET reserved_at=now()-interval '1 hour'")
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(post(&second, START, &blocked, 26).await, accepted);
}
