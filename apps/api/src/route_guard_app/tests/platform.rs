//! Shared-hosting branch of the route matrix.
use super::*;
use open_compliance_core::{platform::Platform, signin_throttle::Settings};

#[derive(Default)]
pub(super) struct Mailbox(
    pub(super) std::sync::Mutex<Vec<(String, String, String)>>,
    Option<PgPool>,
    bool,
);
impl open_compliance_core::outbound_mail::OutboundMail for Mailbox {
    fn send<'a>(
        &'a self,
        to: &'a str,
        _language: &'a str,
        email: open_compliance_core::email_page::Email,
    ) -> open_compliance_core::outbound_mail::MailFuture<'a> {
        Box::pin(async move {
            if let Some(pool) = &self.1 {
                // A second connection must see the committed company before SMTP starts.
                assert!(
                    sqlx::query_scalar::<_, bool>(
                        "SELECT EXISTS(SELECT 1 FROM platform_invitation_deliveries WHERE email=$1)"
                    )
                    .bind(to)
                    .fetch_one(pool)
                    .await
                    .unwrap()
                );
            }
            if self.2 {
                return Err(open_compliance_core::outbound_mail::MailFailure::NotSent);
            }
            self.0
                .lock()
                .unwrap()
                .push((to.to_owned(), email.subject, email.text));
            Ok(())
        })
    }
}

const ROOT: &str = "/api/platform/v1/workspaces";
const QUEUE: &str = "/api/platform/v1/signup-requests";

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    bearer: &str,
    input: Value,
    expected: StatusCode,
) -> Value {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(input.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let output = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
    assert_eq!(
        status,
        expected,
        "{method} {path} {:?}",
        output.get("error")
    );
    output
}

async fn signed_document(pool: &PgPool, id: &str) {
    sqlx::query("WITH r AS (INSERT INTO document_signature_requests
       (workspace_id,document_kind,document_id,revision,member_id,title,content,viewed_at)
       VALUES ($1,'policy','1',1,'member','Agreement','Text',now()) RETURNING id)
       INSERT INTO document_signatures(workspace_id,request_id,viewed_at,consented_at,signed_at,full_name,signed_pdf,certificate)
       SELECT $1,id,now(),now(),now(),'Member','pdf','certificate' FROM r").bind(id).execute(pool).await.unwrap();
    assert!(
        sqlx::query("DELETE FROM document_signatures WHERE workspace_id=$1")
            .bind(id)
            .execute(pool)
            .await
            .is_err()
    );
}

/// Tables whose rows the route deletes itself, because no foreign key can lead to them: the server
/// writes them before the workspace exists. [`exercise`] checks that they are gone.
const DELETED_BY_THE_ROUTE: [&str; 1] = ["github_installation_servers"];

/// `delete_suspended_workspace` follows foreign keys from the tables it names. A table with a
/// `workspace_id` that none of them leads to would keep its rows after the workspace is gone.
async fn assert_deletion_reaches_every_table(pool: &PgPool) {
    let missed: Vec<String> = sqlx::query_scalar(
        "WITH RECURSIVE reached(rel) AS (
             SELECT to_regclass(named[1])::oid FROM regexp_matches(
                 pg_get_functiondef('delete_suspended_workspace(text,bigint)'::regprocedure),
                 '''([a-z0-9_]+)''::regclass', 'g') named
             UNION
             SELECT fk.conrelid FROM pg_constraint fk JOIN reached ON reached.rel = fk.confrelid
             WHERE fk.contype = 'f'
         )
         SELECT c.relname::text FROM pg_class c
         JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'workspace_id' AND NOT a.attisdropped
         WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition
           AND c.relnamespace = (SELECT relnamespace FROM pg_class WHERE oid = 'workspaces'::regclass)
           AND c.relname <> ALL($1)
           AND NOT EXISTS (SELECT 1 FROM reached WHERE reached.rel = c.oid)
         ORDER BY 1",
    )
    .bind(DELETED_BY_THE_ROUTE.as_slice())
    .fetch_all(pool)
    .await
    .unwrap();
    assert!(
        missed.is_empty(),
        "deleting a workspace leaves its rows in {missed:?}: give each a foreign key that leads to workspaces"
    );
}

pub(super) async fn exercise(pool: &PgPool) {
    use axum::http::StatusCode as S;
    let mut deployment = state(pool.clone());
    let files = tempfile::tempdir().unwrap();
    let store =
        open_compliance_core::evidence_store::EvidenceStore::create(files.path().join("objects"))
            .unwrap();
    deployment.evidence_store = Some(store.clone());
    deployment.access.approval_example = false;
    deployment.access.multi_workspace = false;
    deployment.access.signup_open = false;
    let single = crate::app(deployment.clone(), Path::new("unused"));
    let key = access::random_token().unwrap();
    let missing = send(
        &single,
        "GET",
        "/api/unknown",
        &key,
        Value::Null,
        S::NOT_FOUND,
    )
    .await;
    for (method, path) in [
        ("POST", "/api/workspace-exports"),
        ("GET", "/api/workspace-exports/missing"),
    ] {
        assert_eq!(
            send(&single, method, path, &key, Value::Null, S::NOT_FOUND).await,
            missing
        );
    }
    deployment.access.multi_workspace = true;
    deployment.access.signup_approval = true;
    deployment.access.platform = Some(Platform::new(&key, Settings::default()));
    let app = crate::app(deployment.clone(), Path::new("unused"));
    let refusal_rows = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM platform_calls WHERE NOT authorized OR status IN (401,429)",
        )
        .fetch_one(pool)
        .await
        .unwrap()
    };
    let initial = refusal_rows().await;
    for route in declared(&deployment)
        .into_iter()
        .filter(|r| matches!(r.requirement, Requirement::Platform(_)))
    {
        let path = format!("/api{}", with_parameters(&route.path, "1"));
        assert_eq!(
            send(
                &single,
                route.method.as_str(),
                &path,
                &key,
                Value::Null,
                S::NOT_FOUND
            )
            .await,
            missing
        );
        send(
            &app,
            route.method.as_str(),
            &path,
            "wrong",
            Value::Null,
            S::UNAUTHORIZED,
        )
        .await;
    }
    let id = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let input = json!({"id":id,"displayName":"Company","administratorName":"Test Owner","administratorEmail":"owner@example.org"});
    let invitation = send(&app, "POST", ROOT, &key, input.clone(), S::CREATED).await;
    send(&app, "POST", ROOT, &key, input, S::CONFLICT).await;
    let code = invitation["invitationLink"]
        .as_str()
        .unwrap()
        .strip_prefix(&format!("{ORIGIN}/#code="))
        .unwrap();
    let redeem = || async {
        app.clone()
            .oneshot(
                Request::post("/api/session")
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"code":code}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
    };
    let login = redeem().await;
    assert_eq!(login.status(), S::NO_CONTENT);
    assert_eq!(redeem().await.status(), S::UNAUTHORIZED);
    let cookie = login.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let session = || async {
        app.clone()
            .oneshot(
                Request::get("/api/session")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    };
    assert_eq!(session().await, S::OK);
    let waiting = crate::members::codes::issue_code(pool, &id, "waiting", Role::Operator, None)
        .await
        .unwrap();
    let other_cookie = sign_in(pool, &app, &other, Role::Operator).await;
    let assignment = sqlx::query(
        "WITH created AS (
        INSERT INTO workspace_custom_roles(workspace_id,name,grants)
        VALUES ($1,'Decisions',$2) RETURNING id)
        UPDATE workspace_members SET custom_role_id=(SELECT id FROM created)
        WHERE workspace_id=$1 AND member_id='waiting'",
    )
    .bind(&id)
    .bind(json!([{"capability":"approval","reach":"workspace"}]))
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(assignment.rows_affected(), 1);
    signed_document(pool, &id).await;
    signed_document(pool, &other).await;

    // A private completion belongs to the deleted workspace, while both use the source.
    let shared = store
        .write(format!("agreement-{id}").into_bytes())
        .await
        .unwrap();
    let private = store
        .write(format!("completion-{id}").into_bytes())
        .await
        .unwrap();
    for workspace in [&id, &other] {
        sqlx::query(
            "INSERT INTO signing_requests(workspace_id,requester,title,source_hash)
                     VALUES ($1,'member','Agreement',$2)",
        )
        .bind(workspace)
        .bind(&shared)
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query("INSERT INTO signing_outcomes(workspace_id,request_id,actor,state,file_hash,key_id,public_key,signature)
                 SELECT workspace_id,id,'member','completed',$2,'test',decode(repeat('01',32),'hex'),decode(repeat('02',64),'hex')
                 FROM signing_requests WHERE workspace_id=$1")
        .bind(&id).bind(&private).execute(pool).await.unwrap();
    sqlx::query(
        "INSERT INTO document_seal_keys(workspace_id,public_key,sealed_private_key)
                 VALUES ($1,decode(repeat('01',32),'hex'),'test')",
    )
    .bind(&id)
    .execute(pool)
    .await
    .unwrap();
    let usage = send(&app, "GET", ROOT, &key, Value::Null, S::OK).await;
    let row = usage
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap();
    assert_eq!(row["members"], 2);
    assert_eq!(row.as_object().unwrap().len(), 6);
    let path = format!("{ROOT}/{id}");
    let first = format!("{path}/service-accounts");
    let issued = send(&app, "POST", &first, &key, Value::Null, S::CREATED).await;
    let token = issued["token"].as_str().unwrap();
    send(&app, "POST", &first, &key, Value::Null, S::CONFLICT).await;
    send(&app, "GET", ROOT, token, Value::Null, S::UNAUTHORIZED).await;
    for (method, path) in [
        ("POST", "/api/workspace-exports"),
        ("GET", "/api/workspace-exports/missing"),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), S::UNAUTHORIZED);
    }
    send(
        &app,
        "GET",
        "/api/v1/status",
        &key,
        Value::Null,
        S::UNAUTHORIZED,
    )
    .await;
    send(&app, "GET", "/api/v1/status", token, Value::Null, S::OK).await;
    sqlx::query("INSERT INTO email_domains(workspace_id,name,sends_mail,selectors,added_by_member_id)
                 VALUES ($1,'example.org',false,'{}','member'), ($1,'example.net',false,'{}','member')")
        .bind(&id).execute(pool).await.unwrap();
    let usage_path = format!("{path}/usage");
    let domains = send(&app, "GET", &usage_path, &key, Value::Null, S::OK).await;
    assert_eq!(
        domains["connectedConnectors"], 1,
        "two domains share one provider"
    );
    // Only Rippling adds a second provider. BambooHR is disconnected.
    sqlx::query(
        "INSERT INTO connector_inventory
            (workspace_id,provider,resources,updated_by_member_id,disconnected_by_member_id,disconnected_at)
         VALUES ($1,'rippling',ARRAY['example'],'member',NULL,NULL),
                ($1,'bamboohr',ARRAY['example'],'member','member',statement_timestamp())",
    )
    .bind(&id)
    .execute(pool)
    .await
    .unwrap();
    let budget_path = format!("{path}/budget");
    send(
        &app,
        "GET",
        &usage_path,
        token,
        Value::Null,
        S::UNAUTHORIZED,
    )
    .await;
    send(
        &app,
        "PUT",
        &budget_path,
        &key,
        json!({"requestsPerMinute":1}),
        S::NO_CONTENT,
    )
    .await;
    let refused = send(
        &app,
        "GET",
        "/api/v1/status",
        token,
        Value::Null,
        S::TOO_MANY_REQUESTS,
    )
    .await;
    assert_eq!(refused["error"], "rate_limited");
    let counts = send(&app, "GET", &usage_path, &key, Value::Null, S::OK).await;
    assert_eq!(
        counts,
        json!({
            "activeMembers": 2, "connectedConnectors": 2, "apiRequests": 2,
            "storedEvidenceBytes": format!("agreement-{id}completion-{id}").len(), "requestsPerMinute": 1
        })
    );
    send(
        &app,
        "PUT",
        &budget_path,
        &key,
        json!({"requestsPerMinute":null}),
        S::NO_CONTENT,
    )
    .await;
    send(&app, "DELETE", &path, &key, Value::Null, S::CONFLICT).await;
    send(
        &app,
        "POST",
        &format!("{path}/suspend"),
        &key,
        Value::Null,
        S::NO_CONTENT,
    )
    .await;
    assert_eq!(session().await, S::UNAUTHORIZED);
    let refused = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"code":waiting}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(refused.status(), S::UNAUTHORIZED);
    send(
        &app,
        "GET",
        "/api/v1/status",
        token,
        Value::Null,
        S::UNAUTHORIZED,
    )
    .await;
    send(
        &app,
        "POST",
        &format!("{path}/resume"),
        &key,
        Value::Null,
        S::NO_CONTENT,
    )
    .await;
    assert_eq!(session().await, S::UNAUTHORIZED);
    send(&app, "GET", "/api/v1/status", token, Value::Null, S::OK).await;
    send(
        &app,
        "POST",
        &format!("{path}/suspend"),
        &key,
        Value::Null,
        S::NO_CONTENT,
    )
    .await;
    send(&app, "DELETE", &path, &key, Value::Null, S::CONFLICT).await;
    sqlx::query("UPDATE workspace_lifecycle SET suspended_at=now()-interval '31 days' WHERE workspace_id=$1").bind(&id).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO evidence_legal_holds(workspace_id,evidence_class,title,reason,placed_by_member_id,request_id)
        VALUES($1,'uploaded_documents','Hold','Preserve documents','member','hold')").bind(&id).execute(pool).await.unwrap();
    send(&app, "DELETE", &path, &key, Value::Null, S::CONFLICT).await;
    // Approved text is never deleted on its own, only with its whole workspace.
    sqlx::query("WITH d AS (INSERT INTO soc2_documents(workspace_id,kind,report_type,created_by_member_id,request_id)
            VALUES($1,'bridge_letter','type2','member','letter') RETURNING id),
        r AS (INSERT INTO soc2_document_revisions(workspace_id,document_id,revision,title,details,sections,
                revised_by_member_id,request_id,request_digest)
            SELECT $1,id,1,'Bridge letter','{}','[{}]','member','letter',decode(repeat('b',64),'hex') FROM d),
        a AS (INSERT INTO soc2_document_approvals(workspace_id,document_id,revision,approved_by_member_id,single_operator)
            SELECT $1,id,1,'member',true FROM d),
        e AS (INSERT INTO evidence_documents(workspace_id,title,classification,owner_member_id,created_by_member_id,request_id)
            SELECT $1,'Signed letter','internal','member','member','signed-letter' RETURNING id),
        v AS (INSERT INTO evidence_document_versions(workspace_id,document_id,version,content_digest,size_bytes,
                content_type,file_name,uploaded_by_member_id,request_id)
            SELECT $1,id,1,repeat('d',64),1,'application/pdf','signed.pdf','member','signed-letter' FROM e)
        INSERT INTO soc2_document_signed_copies(workspace_id,document_id,revision,evidence_document_id,
            evidence_document_version,added_by_member_id) SELECT $1,d.id,1,e.id,1,'member' FROM d,e")
        .bind(&id).execute(pool).await.unwrap();
    // Nor a signed-off access review, or the role a manager lost while one was open.
    let mut review = pool.begin().await.unwrap();
    for statement in [
        "INSERT INTO access_reviews(workspace_id,request_id,system_name,source,due_on,reviewer_member_id,
             started_by_member_id) VALUES($1,'open','Members','workspace_members',current_date,'member','member')",
        "INSERT INTO access_review_former_roles(workspace_id,review_id,member_id,role,presets)
             SELECT workspace_id,id,'member','operator','{compliance_manager}' FROM access_reviews WHERE workspace_id=$1",
        "INSERT INTO access_reviews(workspace_id,request_id,system_name,source,due_on,reviewer_member_id,
             started_by_member_id,signed_off_by_member_id,signed_off_at)
             VALUES($1,'signed','Members','workspace_members',current_date,'member','member','signer',now())",
    ] {
        sqlx::query(statement).bind(&id).execute(&mut *review).await.unwrap();
    }
    review.commit().await.unwrap();
    // The DORA register's own tables hang on the workspace, not on a vendor.
    for statement in [
        "INSERT INTO dora_register_entity_revisions(workspace_id,revision,entity,revised_by_member_id,
             request_id,request_digest) VALUES($1,1,'{}','member','entity',decode(repeat('b',64),'hex'))",
        "INSERT INTO dora_register_function_revisions(workspace_id,revision,items,last_number,revised_by_member_id,
             request_id,request_digest) VALUES($1,1,'[]',0,'member','functions',decode(repeat('b',64),'hex'))",
        "INSERT INTO dora_register_group_revisions(workspace_id,revision,items,last_number,revised_by_member_id,
             request_id,request_digest) VALUES($1,1,'[]',0,'member','group',decode(repeat('b',64),'hex'))",
    ] {
        sqlx::query(statement).bind(&id).execute(pool).await.unwrap();
    }
    assert!(
        sqlx::query(
            "DELETE FROM access_reviews WHERE workspace_id=$1 AND signed_off_at IS NOT NULL"
        )
        .bind(&id)
        .execute(pool)
        .await
        .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM soc2_document_revisions WHERE workspace_id=$1")
            .bind(&id)
            .execute(pool)
            .await
            .is_err()
    );
    sqlx::query("UPDATE evidence_legal_holds SET released_at=now(),released_by_member_id='member',release_reason='Released' WHERE workspace_id=$1").bind(&id).execute(pool).await.unwrap();
    assert_deletion_reaches_every_table(pool).await;
    sqlx::query("INSERT INTO github_installation_servers(workspace_id,installation_id,host) VALUES($1,1,'github.com')")
        .bind(&id).execute(pool).await.unwrap();
    send(&app, "DELETE", &path, &key, Value::Null, S::NO_CONTENT).await;
    assert!(store.read(&shared).await.is_ok());
    assert!(store.read(&private).await.is_err());
    assert!(sqlx::query_scalar::<_,bool>("SELECT NOT EXISTS(SELECT 1 FROM workspaces WHERE id=$1)
        AND NOT EXISTS(SELECT 1 FROM workspace_custom_roles WHERE workspace_id=$1)
        AND NOT EXISTS(SELECT 1 FROM document_signatures WHERE workspace_id=$1)
        AND NOT EXISTS(SELECT 1 FROM signing_requests WHERE workspace_id=$1)
        AND NOT EXISTS(SELECT 1 FROM signing_outcomes WHERE workspace_id=$1)
        AND NOT EXISTS(SELECT 1 FROM document_seal_keys WHERE workspace_id=$1)
        AND NOT EXISTS(SELECT 1 FROM soc2_documents WHERE workspace_id=$1)
        AND NOT EXISTS(SELECT 1 FROM access_reviews WHERE workspace_id=$1)
        AND NOT EXISTS(SELECT 1 FROM access_review_former_roles WHERE workspace_id=$1)
        AND NOT EXISTS(SELECT 1 FROM github_installation_servers WHERE workspace_id=$1)
        AND NOT EXISTS(SELECT 1 FROM dora_register_entity_revisions WHERE workspace_id=$1)
        AND NOT EXISTS(SELECT 1 FROM dora_register_function_revisions WHERE workspace_id=$1)
        AND NOT EXISTS(SELECT 1 FROM dora_register_group_revisions WHERE workspace_id=$1)
        AND EXISTS(SELECT 1 FROM signing_requests WHERE workspace_id=$2)
        AND EXISTS(SELECT 1 FROM document_signatures WHERE workspace_id=$2)
        AND EXISTS(SELECT 1 FROM platform_calls WHERE target=$1 AND operation='delete' AND status=204)")
        .bind(&id).bind(&other).fetch_one(pool).await.unwrap());
    assert_eq!(
        app.clone()
            .oneshot(
                Request::get("/api/session")
                    .header(header::COOKIE, other_cookie)
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        S::OK
    );
    // Even a direct legacy seeder cannot recreate a retired ID.
    let blocked = sqlx::query("INSERT INTO workspaces(id) VALUES($1) ON CONFLICT DO NOTHING")
        .bind(&id)
        .execute(pool)
        .await
        .unwrap_err();
    assert_eq!(
        blocked.as_database_error().unwrap().constraint(),
        Some("platform_retired_id")
    );
    let request = access::random_token().unwrap();
    sqlx::query("INSERT INTO company_signup_requests(id,company,administrator,email,confirmed_at,expires_at)
        VALUES($1,'Pending','Owner',$2,now(),now()+interval '1 day')").bind(&request).bind(format!("{}@example.org",&request[..12])).execute(pool).await.unwrap();
    let queue = send(&app, "GET", QUEUE, &key, Value::Null, S::OK).await;
    assert!(queue.as_array().unwrap().iter().any(|r| r["id"] == request));
    send(
        &app,
        "POST",
        &format!("{QUEUE}/{request}/approve"),
        &key,
        Value::Null,
        S::INTERNAL_SERVER_ERROR,
    )
    .await;
    send(
        &app,
        "POST",
        &format!("{QUEUE}/{request}/reject"),
        &key,
        Value::Null,
        S::NO_CONTENT,
    )
    .await;
    send(
        &app,
        "POST",
        &format!("{QUEUE}/{request}/approve"),
        &key,
        Value::Null,
        S::NOT_FOUND,
    )
    .await;

    let mailbox = std::sync::Arc::new(Mailbox(Default::default(), Some(pool.clone()), false));
    let mailer: open_compliance_core::outbound_mail::Mailer = mailbox.clone();
    let sending = app.clone().layer(axum::Extension(mailer));
    let address = format!("{}@example.org", &request[..16]);
    sqlx::query("INSERT INTO company_signup_requests(id,company,administrator,email,confirmed_at,expires_at)
        VALUES($1,$1,'Owner',$2,now(),now()+interval '1 day')").bind(&request).bind(&address).execute(pool).await.unwrap();
    let approve = format!("{QUEUE}/{request}/approve");
    send(&sending, "POST", &approve, &key, Value::Null, S::NO_CONTENT).await;
    send(&sending, "POST", &approve, &key, Value::Null, S::NOT_FOUND).await;
    {
        let delivered = mailbox.0.lock().unwrap();
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].0, address);
        assert!(delivered[0].2.contains(&format!("{ORIGIN}/#code=")));
    }
    let failure: open_compliance_core::outbound_mail::Mailer =
        std::sync::Arc::new(Mailbox(Default::default(), Some(pool.clone()), true));
    let deferred = app.clone().layer(axum::Extension(failure));
    let retry_id = access::random_token().unwrap();
    let recipient = format!("{}@example.org", &retry_id[..16]);
    sqlx::query("INSERT INTO company_signup_requests(id,company,administrator,email,confirmed_at,expires_at)
        VALUES($1,$1,'Owner',$2,now(),now()+interval '1 day')").bind(&retry_id).bind(&recipient).execute(pool).await.unwrap();
    send(
        &deferred,
        "POST",
        &format!("{QUEUE}/{retry_id}/approve"),
        &key,
        Value::Null,
        S::ACCEPTED,
    )
    .await;
    let pending =
        sqlx::query("UPDATE platform_invitation_deliveries SET retry_at=now() WHERE email=$1")
            .bind(&recipient)
            .execute(pool)
            .await
            .unwrap();
    assert_eq!(pending.rows_affected(), 1);
    // A linked identity makes reissuing its invitation fail. Put this row
    // first and require the healthy company to receive mail in the same pass.
    let bad_digest = access::digest_token(&access::random_token().unwrap()).unwrap();
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id,member_id,contact_email)
        VALUES ($1,'operator','linked@example.org')
        ON CONFLICT (workspace_id,member_id) DO UPDATE SET contact_email=excluded.contact_email",
    )
    .bind(&other)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO oidc_identities (workspace_id,issuer,subject,member_id)
        VALUES ($1,'https://issuer.example.org','linked','operator')",
    )
    .bind(&other)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO identity_invitations (workspace_id,member_id,digest,expires_at)
        VALUES ($1,'operator',$2,now()+interval '1 day')",
    )
    .bind(&other)
    .bind(bad_digest.as_slice())
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO platform_invitation_deliveries (workspace_id,member_id,email,digest,retry_at)
        VALUES ($1,'operator','linked@example.org',$2,now()-interval '1 hour')",
    )
    .bind(&other)
    .bind(bad_digest.as_slice())
    .execute(pool)
    .await
    .unwrap();
    let retry_mailer: open_compliance_core::outbound_mail::Mailer = mailbox.clone();
    open_compliance_identity::platform::delivery::deliver_due(&deployment, &retry_mailer).await;
    assert_eq!(mailbox.0.lock().unwrap().last().unwrap().0, recipient);
    assert!(
        sqlx::query_scalar::<_, bool>(
            "DELETE FROM platform_invitation_deliveries WHERE workspace_id=$1
         RETURNING retry_at>now() AND digest=$2"
        )
        .bind(&other)
        .bind(bad_digest.as_slice())
        .fetch_one(pool)
        .await
        .unwrap()
    );
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM platform_invitation_deliveries WHERE email=$1)"
        )
        .bind(&recipient)
        .fetch_one(pool)
        .await
        .unwrap()
    );
    for _ in 0..61 {
        let response = app
            .clone()
            .oneshot(Request::get(QUEUE).body(Body::empty()).unwrap())
            .await
            .unwrap();
        if response.status() == S::TOO_MANY_REQUESTS {
            assert!(response.headers().contains_key(header::RETRY_AFTER));
            assert_eq!(refusal_rows().await, initial);
            return;
        }
        assert_eq!(response.status(), S::UNAUTHORIZED);
    }
    panic!("platform attempts were not limited");
}

pub(super) async fn exports(scratch: &open_compliance_core::scratch_database::ScratchPool) {
    let pool = scratch.pool();
    use axum::http::StatusCode as S;
    let mut deployment = state(pool.clone());
    deployment.access.approval_example = false;
    let key = access::random_token().unwrap();
    deployment.access.platform = Some(Platform::new(&key, Settings::default()));
    let routes = declared(&deployment);
    let app = crate::app(deployment, Path::new("unused"));
    let left = access::random_token().unwrap();
    let right = access::random_token().unwrap();
    let cookie = sign_in(pool, &app, &left, Role::Operator).await;
    let other = sign_in(pool, &app, &right, Role::Operator).await;
    let start = routes
        .iter()
        .find(|r| r.path == "/workspace-exports")
        .unwrap();
    let status = routes
        .iter()
        .find(|r| r.path == "/workspace-exports/{job_id}")
        .unwrap();

    for (install, remove) in [
        (
            "ALTER TABLE access_events ADD CONSTRAINT refuse_export CHECK (kind <> 'workspace_export_queued') NOT VALID",
            "ALTER TABLE access_events DROP CONSTRAINT refuse_export",
        ),
        (
            "ALTER TABLE platform_calls ADD CONSTRAINT refuse_export CHECK (operation <> 'workspace_export_queued') NOT VALID",
            "ALTER TABLE platform_calls DROP CONSTRAINT refuse_export",
        ),
    ] {
        sqlx::query(install).execute(pool).await.unwrap();
        let answer = call(&app, start, Some(&cookie)).await;
        assert!(answer.status.is_server_error());
        sqlx::query(remove).execute(pool).await.unwrap();
        assert!(sqlx::query_scalar::<_, bool>("SELECT NOT EXISTS(SELECT FROM workspace_export_jobs WHERE workspace_id=$1)
            AND NOT EXISTS(SELECT FROM access_events WHERE workspace_id=$1 AND export_job_id IS NOT NULL)
            AND NOT EXISTS(SELECT FROM platform_calls WHERE target=$1 AND export_job_id IS NOT NULL)")
            .bind(&left).fetch_one(pool).await.unwrap());
    }

    let (first, retry) = tokio::join!(
        call(&app, start, Some(&cookie)),
        call(&app, start, Some(&cookie))
    );
    assert_eq!((first.status, retry.status), (S::OK, S::OK));
    let id = first.body["jobId"].as_str().unwrap();
    assert_eq!(first.body, json!({"jobId":id,"state":"queued"}));
    assert_eq!(first.raw, retry.raw);
    assert_eq!(
        call_with(&app, status, Some(&cookie), id).await.raw,
        first.raw
    );
    let foreign = call_with(&app, status, Some(&other), id).await;
    let missing = call_with(&app, status, Some(&other), "missing").await;
    assert_eq!(
        (foreign.status, missing.status),
        (S::NOT_FOUND, S::NOT_FOUND)
    );
    assert_eq!(foreign.raw, missing.raw);
    let path = format!("{ROOT}/{left}/exports");
    assert_eq!(
        send(&app, "POST", &path, &key, Value::Null, S::OK).await,
        first.body
    );
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT count(*)=1 FROM access_events a JOIN platform_calls p USING(export_job_id)
         WHERE a.workspace_id=$1 AND a.member_id='operator' AND a.export_initiator='administrator'
         AND p.target=$1 AND p.export_request_id IS NULL AND a.export_job_id=$2"
        )
        .bind(&left)
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
    );
    let duplicate = sqlx::query("INSERT INTO workspace_export_jobs(workspace_id,requested_by_member_id) VALUES ($1,'operator')")
        .bind(&left).execute(pool).await.unwrap_err();
    assert_eq!(
        duplicate.as_database_error().unwrap().constraint(),
        Some("workspace_export_outstanding")
    );

    let path = format!("{ROOT}/{right}/exports");
    send(
        &app,
        "POST",
        &format!("{ROOT}/{right}/suspend"),
        &key,
        Value::Null,
        S::NO_CONTENT,
    )
    .await;
    assert_eq!(
        call(&app, start, Some(&other)).await.status,
        S::UNAUTHORIZED
    );
    assert_eq!(
        call_with(&app, status, Some(&other), id).await.status,
        S::UNAUTHORIZED
    );
    let job = send(&app, "POST", &path, &key, Value::Null, S::OK).await;
    let job_id = job["jobId"].as_str().unwrap();
    assert_ne!(id, job_id);
    assert_eq!(job, json!({"jobId":job_id,"state":"queued"}));
    assert_eq!(
        send(
            &app,
            "GET",
            &format!("{path}/{job_id}"),
            &key,
            Value::Null,
            S::OK
        )
        .await,
        job
    );
    assert_eq!(
        send(
            &app,
            "GET",
            &format!("{path}/{id}"),
            &key,
            Value::Null,
            S::NOT_FOUND
        )
        .await,
        send(
            &app,
            "GET",
            &format!("{path}/missing"),
            &key,
            Value::Null,
            S::NOT_FOUND
        )
        .await
    );
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT count(*)=1 FROM access_events a JOIN platform_calls p USING(export_job_id)
         JOIN platform_calls request ON request.id=p.export_request_id
         WHERE a.workspace_id=$1 AND a.export_initiator='platform' AND a.member_id='system'
         AND p.target=$1 AND request.target=$1 AND request.operation='export_start'
         AND a.export_job_id=$2"
        )
        .bind(&right)
        .bind(job_id)
        .fetch_one(pool)
        .await
        .unwrap()
    );
    sqlx::query("UPDATE workspace_lifecycle SET suspended_at=now()-interval '31 days' WHERE workspace_id=$1").bind(&right).execute(pool).await.unwrap();
    send(
        &app,
        "DELETE",
        &format!("{ROOT}/{right}"),
        &key,
        Value::Null,
        S::NO_CONTENT,
    )
    .await;
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT FROM platform_calls WHERE export_job_id=$1)
        AND NOT EXISTS(SELECT FROM workspace_export_jobs WHERE id=$1)"
        )
        .bind(job_id)
        .fetch_one(pool)
        .await
        .unwrap()
    );
}
