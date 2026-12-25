use super::*;

const MAPPING: &str = "/api/workspace/scim";

struct Directory {
    workspace: String,
    admin: String,
    bearer: String,
    token_id: String,
}

impl Directory {
    async fn new(pool: &PgPool, app: &Router) -> Self {
        let workspace = access::random_token().unwrap();
        let admin = sign_in(pool, app, &workspace, "admin").await;
        let (token_id, bearer) = directory_token(app, &admin, "directory").await;
        Self {
            workspace,
            admin,
            bearer,
            token_id,
        }
    }

    async fn call(&self, app: &Router, method: Method, path: &str, body: Option<Value>) -> Answer {
        send(
            app,
            method,
            &format!("/api/v1/scim/v2/{}/{path}", self.workspace),
            Credentials::Token(&self.bearer),
            body,
        )
        .await
    }

    async fn seed(&self, app: &Router) -> (String, String) {
        let user = self
            .call(
                app,
                Method::POST,
                "Users",
                Some(json!({"userName":"person@example.org","displayName":"Directory person"})),
            )
            .await;
        assert_eq!(user.status, StatusCode::CREATED, "{}", user.text);
        let id = user.body["id"].as_str().unwrap().to_owned();
        let group = self
            .call(
                app,
                Method::POST,
                "Groups",
                Some(json!({"displayName":"Administrator","members":[{"value":id}]})),
            )
            .await;
        assert_eq!(group.status, StatusCode::CREATED, "{}", group.text);
        (id, group.body["id"].as_str().unwrap().to_owned())
    }

    async fn map(&self, app: &Router, group: &str, preset: Option<&str>) -> Answer {
        send(app,Method::PUT,MAPPING,Credentials::Session(&self.admin),Some(json!({
            "workspaceId":self.workspace,"memberId":"admin","requestId":access::random_token().unwrap(),
            "groupId":group,"preset":preset
        }))).await
    }

    async fn membership(&self, pool: &PgPool) -> (String, Role, Vec<Preset>) {
        sqlx::query_as("SELECT member_id,role,presets FROM workspace_members JOIN scim_users USING(workspace_id,member_id) WHERE workspace_id=$1")
        .bind(&self.workspace).fetch_one(pool).await.unwrap()
    }
}

async fn directory_token(app: &Router, admin: &str, name: &str) -> (String, String) {
    let expiry = register(app, admin).await.body["expiry"]["defaultExpiresOn"].clone();
    let issued = send(
        app,
        Method::POST,
        TOKENS,
        Credentials::Session(admin),
        Some(json!({
            "name":name,"requestId":name,"scopes":["scim"],"expiresOn":expiry
        })),
    )
    .await;
    assert_eq!(issued.status, StatusCode::OK);
    (
        issued.body["token"]["id"].as_str().unwrap().to_owned(),
        issued.body["value"].as_str().unwrap().to_owned(),
    )
}

pub(super) async fn only_administrators_can_map_a_group_and_changes_keep_their_actor() {
    let pool = database().await;
    let app = app(&pool, None);
    let dir = Directory::new(&pool, &app).await;
    let (user, group) = dir.seed(&app).await;
    let (member, role, _) = dir.membership(&pool).await;
    assert_eq!(role, Role::Participant);
    // Nobody invited a member the directory added, so the member list does not say so.
    let listed = send(
        &app,
        Method::GET,
        &format!("/api/members?ids={member}"),
        Credentials::Session(&dir.admin),
        None,
    )
    .await;
    assert_eq!(listed.body["members"][0]["invitationIssued"], false);
    // Okta names the group beside its new name.
    let rename = json!({"Operations":[{"op":"replace","value":{"id":group,"displayName":"Compliance manager"}}]});
    assert_eq!(
        dir.call(
            &app,
            Method::PATCH,
            &format!("Groups/{group}"),
            Some(rename)
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(dir.membership(&pool).await.1, Role::Participant);
    let cookie = sign_in(&pool, &app, &dir.workspace, "other").await;
    sqlx::query("UPDATE workspace_members SET presets=ARRAY['contributor']::member_preset[] WHERE workspace_id=$1 AND member_id='other'")
        .bind(&dir.workspace).execute(&pool).await.unwrap();
    let mapping = json!({
        "workspaceId": dir.workspace, "memberId": "other", "groupId": group,
        "requestId": "refused", "preset": "approver"
    });
    // Supply the allowed Origin so the write reaches session authentication.
    let bearer_only = Request::builder()
        .method(Method::PUT)
        .uri(MAPPING)
        .header(header::ORIGIN, ORIGIN)
        .header(header::AUTHORIZATION, format!("Bearer {}", dir.bearer))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(mapping.to_string()))
        .unwrap();
    let response = app.clone().oneshot(bearer_only).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let refused = send(
        &app,
        Method::PUT,
        MAPPING,
        Credentials::Session(&cookie),
        Some(mapping),
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.error(), "role_not_allowed");
    assert_eq!(
        dir.map(&app, &group, Some("administrator")).await.status,
        StatusCode::BAD_REQUEST
    );
    let mapped = dir.map(&app, &group, Some("contributor")).await;
    assert_eq!(mapped.status, StatusCode::OK, "{}", mapped.text);
    assert_eq!(dir.membership(&pool).await.2, vec![Preset::Contributor]);
    assert_eq!(
        dir.map(&app, &group, Some("approver")).await.status,
        StatusCode::OK
    );
    assert_eq!(dir.membership(&pool).await.2, vec![Preset::Approver]);
    assert_eq!(dir.map(&app, &group, None).await.status, StatusCode::OK);
    assert_eq!(dir.membership(&pool).await.1, Role::Participant);
    let history:Vec<Option<Preset>>=sqlx::query_scalar("SELECT preset FROM scim_mapping_history WHERE workspace_id=$1 AND actor_member_id='admin' ORDER BY id")
        .bind(&dir.workspace).fetch_all(&pool).await.unwrap();
    assert_eq!(
        history,
        vec![Some(Preset::Contributor), Some(Preset::Approver), None]
    );
    let path = format!("Users/{user}");
    // Another address ends the sessions and the unused sign-in link of the one before. The same
    // address written differently ends nothing.
    sqlx::query("INSERT INTO sessions(digest,workspace_id,member_id,expires_at) VALUES(sha256($1::bytea),$1,$2,statement_timestamp()+interval '1 day')")
        .bind(&dir.workspace).bind(&member).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO access_codes(digest,workspace_id,member_id,expires_at) VALUES(sha256($1::bytea),$1,$2,statement_timestamp()+interval '1 day')")
        .bind(&dir.workspace).bind(&member).execute(&pool).await.unwrap();
    for (address, opened) in [("Person@example.org", 1), ("new@example.org", 0)] {
        let email =
            json!({"Operations":[{"op":"replace","path":"emails","value":[{"value":address}]}]});
        assert_eq!(
            dir.call(&app, Method::PATCH, &path, Some(email))
                .await
                .status,
            StatusCode::OK
        );
        let left: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM sessions WHERE workspace_id=$1 AND member_id=$2),
                (SELECT count(*) FROM access_codes WHERE workspace_id=$1 AND member_id=$2)",
        )
        .bind(&dir.workspace)
        .bind(&member)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(left, (opened, opened), "{address}");
    }
    // Who signs in with a password has the address alone on this server.
    sqlx::query("INSERT INTO member_passwords(workspace_id,member_id,password_hash,password_salt,memory_kib,passes,lanes,totp_secret,totp_sealed,confirmed_at)
        VALUES($1,$2,sha256('p'),substring(sha256('s') FOR 16),8,1,1,'t',false,statement_timestamp())")
        .bind(&dir.workspace).bind(&member).execute(&pool).await.unwrap();
    let elsewhere = Directory::new(&pool, &app).await;
    let holder = format!("{}@example.org", elsewhere.token_id);
    let created = elsewhere
        .call(
            &app,
            Method::POST,
            "Users",
            Some(json!({"userName":holder})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let taken = json!({"Operations":[{"op":"replace","path":"emails","value":[{"value":holder}]}]});
    assert_eq!(
        dir.call(&app, Method::PATCH, &path, Some(taken))
            .await
            .status,
        StatusCode::CONFLICT
    );
    let other = json!({"userName":"other@example.org","externalId":"other"});
    assert_eq!(
        dir.call(&app, Method::POST, "Users", Some(other))
            .await
            .status,
        StatusCode::CREATED
    );
    // Neither a field we do not keep nor a value we cannot use or that another user has holds up
    // the end of access.
    for (method, body) in [
        (
            Method::PATCH,
            json!({"Operations":[
                {"op":"Replace","path":"userName","value":"Other@example.org"},
                {"op":"Replace","path":"active","value":"False"}
            ]}),
        ),
        (
            Method::PATCH,
            json!({"Operations":[
                {"op":"Replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"Sales"},
                {"op":"Replace","path":"displayName","value":""},
                {"op":"Replace","path":"active","value":"False"}
            ]}),
        ),
        (
            Method::PUT,
            json!({"userName":"person@example.org","externalId":"other","active":false}),
        ),
        (Method::PUT, json!({"userName":"","active":false})),
    ] {
        let result = dir.call(&app, method, &path, Some(body)).await;
        assert_eq!(result.status, StatusCode::OK, "{}", result.text);
        assert_eq!(result.body["active"], false);
        assert_eq!(result.body["userName"], "person@example.org");
    }
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM policy_directory_person_departures WHERE workspace_id=$1 AND rejoined_at IS NULL")
        .bind(&dir.workspace).fetch_one(&pool).await.unwrap();
    assert_eq!(count, 1);
    let actions:Vec<String>=sqlx::query_scalar("SELECT kind FROM access_events WHERE workspace_id=$1 AND api_token_id::text=$2
        AND (kind='scim_contact_changed' OR (member_id=$3 AND kind IN ('member_added','access_revoked'))) ORDER BY id")
        .bind(&dir.workspace).bind(&dir.token_id).bind(member).fetch_all(&pool).await.unwrap();
    assert_eq!(
        actions,
        [
            "member_added",
            "scim_contact_changed",
            "scim_contact_changed",
            "access_revoked"
        ]
    );
}

pub(super) async fn directory_access_requires_workspace_scope_and_an_active_admin() {
    let pool = database().await;
    let app = app(&pool, None);
    let a = Directory::new(&pool, &app).await;
    let b = Directory::new(&pool, &app).await;
    let (user, group) = a.seed(&app).await;
    let (own_user, own_group) = b.seed(&app).await;
    let (_, other) = create(&app, &a.admin, "Status").await;
    for (kind, id) in [("Users", &user), ("Groups", &group)] {
        for method in [Method::GET, Method::PUT, Method::PATCH, Method::DELETE] {
            let missing = b
                .call(
                    &app,
                    method.clone(),
                    &format!("{kind}/9223372036854775807"),
                    Some(json!({})),
                )
                .await;
            assert_eq!(missing.status, StatusCode::NOT_FOUND);
            for workspace in [&a.workspace, &b.workspace] {
                let path = format!("/api/v1/scim/v2/{workspace}/{kind}/{id}");
                let answer = send(
                    &app,
                    method.clone(),
                    &path,
                    Credentials::Token(&b.bearer),
                    Some(json!({})),
                )
                .await;
                assert_eq!(answer.status, missing.status);
                assert_eq!(answer.text, missing.text);
            }
        }
        for method in [Method::GET, Method::POST, Method::PATCH, Method::DELETE] {
            let mut path = format!("/api/v1/scim/v2/{}/{kind}", a.workspace);
            if method != Method::POST {
                path.push_str(&format!("/{id}"));
            }
            assert_eq!(
                send(
                    &app,
                    method,
                    &path,
                    Credentials::Token(&other),
                    Some(json!({}))
                )
                .await
                .status,
                StatusCode::FORBIDDEN
            );
        }
    }
    assert_eq!(
        send(
            &app,
            Method::GET,
            STATUS,
            Credentials::Token(&a.bearer),
            None
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        b.map(&app, &group, Some("approver")).await.status,
        StatusCode::NOT_FOUND
    );
    let path = format!("Groups/{own_group}");
    let before = b.call(&app, Method::GET, &path, None).await.body;
    let bad = b
        .call(
            &app,
            Method::PUT,
            &path,
            Some(json!({"displayName":"Other","members":[{"value":user}]})),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad.headers[header::CONTENT_TYPE], "application/scim+json");
    assert_eq!(bad.body["status"], "400");
    assert_eq!(bad.body["scimType"], "invalidValue");
    assert_eq!(b.call(&app, Method::GET, &path, None).await.body, before);

    // Reuse the second workspace to exercise token lifetime and creator permissions.
    let dir = b;
    let user = own_user;
    let w = &dir.workspace;
    let mixed = sqlx::query(
        "UPDATE api_tokens SET scopes=ARRAY['scim','read_status'] WHERE workspace_id=$1",
    )
    .bind(w)
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(
        mixed.as_database_error().unwrap().constraint(),
        Some("api_tokens_scim_only")
    );
    let (expired_id, expired) = directory_token(&app, &dir.admin, "expired").await;
    let (revoked_id, revoked) = directory_token(&app, &dir.admin, "revoked").await;
    assert_eq!(
        revoke(&app, &dir.admin, &revoked_id).await.status,
        StatusCode::OK
    );
    sqlx::query("UPDATE api_tokens SET created_at=now()-interval '2 days',expires_at=now()-interval '1 day' WHERE workspace_id=$1 AND id::text=$2")
        .bind(w).bind(expired_id).execute(&pool).await.unwrap();
    let path = format!("/api/v1/scim/v2/{w}/Users/{user}");
    for token in [&expired, &revoked] {
        assert_eq!(
            send(&app, Method::DELETE, &path, Credentials::Token(token), None)
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
    }
    let member = dir.membership(&pool).await.0;
    sqlx::query("UPDATE workspace_members SET role='operator',presets=ARRAY['administrator']::member_preset[] WHERE workspace_id=$1 AND member_id=$2")
        .bind(w).bind(&member).execute(&pool).await.unwrap();
    sqlx::query("UPDATE workspace_members SET presets=ARRAY['contributor']::member_preset[] WHERE workspace_id=$1 AND member_id='admin'")
        .bind(w).execute(&pool).await.unwrap();
    assert_eq!(
        dir.call(&app, Method::DELETE, &format!("Users/{user}"), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(dir.membership(&pool).await.2, vec![Preset::Administrator]);
}

pub(super) async fn manual_roles_and_token_owners_survive_membership_changes() {
    let pool = database().await;
    let app = app(&pool, None);
    let dir = Directory::new(&pool, &app).await;
    let (id, group) = dir.seed(&app).await;
    let member = dir.membership(&pool).await.0;
    let w = &dir.workspace;
    assert_eq!(
        dir.map(&app, &group, Some("contributor")).await.status,
        StatusCode::OK
    );
    for role in [Role::Reviewer, Role::Tester, Role::Operator] {
        let presets = if role == Role::Operator {
            vec![Preset::Administrator]
        } else {
            vec![]
        };
        sqlx::query("UPDATE workspace_members SET role=$3,presets=$4 WHERE workspace_id=$1 AND member_id=$2")
            .bind(w).bind(&member).bind(role).bind(&presets).execute(&pool).await.unwrap();
        for members in [json!([]), json!([{"value":id}])] {
            let result = dir
                .call(
                    &app,
                    Method::PUT,
                    &format!("Groups/{group}"),
                    Some(json!({"displayName":"Approver","members":members})),
                )
                .await;
            assert_eq!(result.status, StatusCode::OK);
            assert_eq!(
                dir.membership(&pool).await,
                (member.clone(), role, presets.clone())
            );
        }
    }
    // Both addresses of an administrator are told, once.
    let outbox = Arc::new(crate::members::tests::Outbox::default());
    let mailing = app.clone().layer(Extension(
        outbox.clone() as open_compliance_core::outbound_mail::Mailer
    ));
    let moved = json!({"Operations":[
        {"op":"replace","path":"emails","value":[{"value":"moved@example.org"}]}
    ]});
    for _ in 0..2 {
        let path = format!("Users/{id}");
        let answer = dir
            .call(&mailing, Method::PATCH, &path, Some(moved.clone()))
            .await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    }
    assert_eq!(
        outbox.receivers(2).await,
        ["person@example.org", "moved@example.org"]
    );
    let cookie = sign_in(&pool, &app, w, &member).await;
    let (_, owner) = directory_token(&app, &cookie, "owned").await;
    let path = format!("/api/v1/scim/v2/{w}/Users/{id}");
    assert_eq!(
        send(
            &app,
            Method::DELETE,
            &path,
            Credentials::Token(&owner),
            None
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    let (_, status) = create(&app, &cookie, "status").await;
    let Ok(assistant) = mint() else {
        panic!("token mint failed")
    };
    sqlx::query("INSERT INTO api_tokens(workspace_id,public_id,secret_digest,name,scopes,created_by_member_id,expires_at,request_id)
        VALUES($1,$2,$3,'Assistant',ARRAY['ai_assistant'],$4,statement_timestamp()+interval '1 day','assistant')")
        .bind(w).bind(assistant.public_id).bind(assistant.secret_digest).bind(&member).execute(&pool).await.unwrap();
    assert_eq!(
        dir.call(&app, Method::DELETE, &format!("Users/{id}"), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send(
            &app,
            Method::GET,
            TOKENS,
            Credentials::Session(&cookie),
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    for (method, url, value) in [
        (Method::GET, STATUS, &status),
        (Method::GET, &path[..], &owner),
        (Method::POST, "/api/v1/mcp", &assistant.value),
    ] {
        assert_eq!(
            send(
                &app,
                method,
                url,
                Credentials::Token(value),
                Some(json!({}))
            )
            .await
            .status,
            StatusCode::UNAUTHORIZED
        );
    }
}
