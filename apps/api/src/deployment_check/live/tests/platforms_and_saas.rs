use super::*;

#[test]
fn compose_forwards_platform_connectors_settings_with_secret_overlays() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |file: &str| {
        std::fs::read_to_string(root.join(file)).unwrap_or_else(|error| panic!("{file}: {error}"))
    };
    let compose = read("compose.yaml");
    for setting in [
        "OPEN_COMPLIANCE_HEROKU_WORKSPACE",
        "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE",
        "OPEN_COMPLIANCE_RENDER_WORKSPACE",
        "OPEN_COMPLIANCE_RENDER_TOKEN_FILE",
        "OPEN_COMPLIANCE_RENDER_ORG_ID",
        "OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE",
        "OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE",
        "OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE",
        "OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE",
        "OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID",
        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID",
        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE",
    ] {
        assert!(
            compose
                .lines()
                .any(|line| line.trim_start().starts_with(&format!("{setting}:"))),
            "compose.yaml does not forward {setting}"
        );
    }
    for (overlay, setting, secret_path) in [
        (
            "deploy/compose/heroku.yaml",
            "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE",
            "/run/secrets/heroku_api_token",
        ),
        (
            "deploy/compose/render.yaml",
            "OPEN_COMPLIANCE_RENDER_TOKEN_FILE",
            "/run/secrets/render_api_token",
        ),
        (
            "deploy/compose/render-org-audit.yaml",
            "OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE",
            "/run/secrets/render_org_audit_token",
        ),
        (
            "deploy/compose/digitalocean.yaml",
            "OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE",
            "/run/secrets/digitalocean_api_token",
        ),
        (
            "deploy/compose/mongodb-atlas.yaml",
            "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE",
            "/run/secrets/mongodb_atlas_client_secret",
        ),
    ] {
        let content = read(overlay);
        assert!(
            content.contains(&format!("{setting}: {secret_path}")),
            "{overlay} does not point {setting} at {secret_path}"
        );
        assert!(
            content.contains(&format!("${{{setting}:?")),
            "{overlay} does not mount host file from {setting}"
        );
    }
    let guide = connector_setup_docs();
    for expected in [
        "deploy/compose/heroku.yaml",
        "deploy/compose/render.yaml",
        "deploy/compose/render-org-audit.yaml",
        "deploy/compose/digitalocean.yaml",
        "deploy/compose/mongodb-atlas.yaml",
    ] {
        assert!(
            guide.contains(expected),
            "connector setup documentation does not document {expected}"
        );
    }
}

#[tokio::test]
async fn platform_connector_live_probes_check_settings_fakes_isolation_and_secret_redaction() {
    use crate::server_secret::EncryptionSecret;
    use std::sync::atomic::{AtomicU16, Ordering};

    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    {
        use crate::zendesk::{
            Config,
            client::{Credential, Zendesk},
            deadline,
        };
        use open_compliance_connectors::{
            connector_contract::Provider,
            saved_settings::{self, Change, Current, Source},
        };
        let connection = saved_settings::connection(Provider::Zendesk).unwrap();
        let mut fields: Vec<_> = connection
            .fields
            .iter()
            .map(|field| Current {
                field,
                source: Source::Unset,
                value: None,
            })
            .collect();
        let mut changes = vec![
            (
                "OPEN_COMPLIANCE_ZENDESK_SUBDOMAIN".to_owned(),
                Change::Set("northwind".to_owned()),
            ),
            (
                "OPEN_COMPLIANCE_ZENDESK_CLIENT_ID".to_owned(),
                Change::Set("northwind-app".to_owned()),
            ),
            (
                "OPEN_COMPLIANCE_ZENDESK_CLIENT_SECRET_FILE".to_owned(),
                Change::Set(crate::access::random_token().unwrap()),
            ),
        ];
        assert!(crate::zendesk::valid_setup(&fields, &changes));
        let key = EncryptionSecret::from_bytes(&[7; 32]);
        let rows = saved_settings::validate(connection, &changes, Some(&key)).unwrap();
        assert!(rows[2].1.is_some() && rows[2].2.is_none());
        changes.push((
            "OPEN_COMPLIANCE_ZENDESK_EMAIL".to_owned(),
            Change::Set("admin@example.com".to_owned()),
        ));
        assert!(!crate::zendesk::valid_setup(&fields, &changes));
        changes.pop();
        for field in &mut fields {
            if changes.iter().any(|(name, _)| name == field.field.key) {
                field.source = Source::App;
            }
        }
        assert!(!crate::zendesk::valid_setup(&fields, &changes));
        for (_, change) in &mut changes {
            *change = Change::Clear;
        }
        assert!(crate::zendesk::valid_setup(&fields, &changes));
        assert!(!crate::zendesk::valid_setup(&fields, &changes[..2]));
        let mut settings = vec![
            ("OPEN_COMPLIANCE_ZENDESK_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_ZENDESK_SUBDOMAIN", "northwind"),
            ("OPEN_COMPLIANCE_ZENDESK_CLIENT_ID", "northwind-app"),
        ];
        assert!(Config::from_settings(&policy, true, lookup(&settings)).is_err());
        settings.push((
            "OPEN_COMPLIANCE_ZENDESK_CLIENT_SECRET_FILE",
            "/run/secrets/client",
        ));
        let config = Config::from_settings(&policy, true, lookup(&settings))
            .unwrap()
            .unwrap();
        assert_eq!(config.secret_setting(), settings[3].0);
        assert!(!format!("{config:?}").contains("northwind-app"));
        settings.push(("OPEN_COMPLIANCE_ZENDESK_EMAIL", "admin@example.com"));
        settings.push(("OPEN_COMPLIANCE_ZENDESK_API_TOKEN_FILE", "/run/secrets/api"));
        assert!(Config::from_settings(&policy, true, lookup(&settings)).is_err());
        settings.drain(2..4);
        let legacy = Config::from_settings(&policy, true, lookup(&settings))
            .unwrap()
            .unwrap();
        assert_eq!(legacy.secret_setting(), settings[3].0);

        let server = serve(Router::new()
            .route("/oauth/tokens", post(|body: String| async move {
                let form = url::form_urlencoded::parse(body.as_bytes()).collect::<std::collections::BTreeMap<_,_>>();
                assert_eq!(form["grant_type"], "client_credentials");
                assert_eq!(form["scope"], "users:read");
                assert!(!form["client_secret"].is_empty());
                let scope = if form["client_id"] == "northwind-app" { "users:read" } else { "read" };
                Json(json!({"access_token":crate::access::random_token().unwrap(),"token_type":"bearer","scope":scope}))
            }))
            .route("/api/v2/users", get(|headers: axum::http::HeaderMap| async move {
                let auth = headers["authorization"].to_str().unwrap();
                assert!(auth.starts_with("Bearer ") || auth.starts_with("Basic "));
                Json(json!({"users":[{"id":if auth.starts_with("Bearer ") {1} else {2}}],"meta":{"has_more":false}}))
            }))).await;
        let client =
            Zendesk::new(Url::parse(&format!("http://{}", server.address)).unwrap()).unwrap();
        let secret = crate::access::random_token().unwrap();
        let bearer = client
            .client_credentials("northwind-app", &secret, deadline())
            .await
            .unwrap();
        assert_eq!(format!("{bearer:?}"), "Credential(..)");
        assert_eq!(
            client.list_members(&bearer, deadline()).await.members[0].id,
            "1"
        );
        assert!(
            client
                .client_credentials("broader", &secret, deadline())
                .await
                .is_err()
        );
        let basic = Credential::new("admin@example.com", &secret).unwrap();
        assert_eq!(
            client.list_members(&basic, deadline()).await.members[0].id,
            "2"
        );
    }
    {
        use crate::kubernetes::{
            Config as Cluster,
            rules::{Outcome, SourceError},
        };
        for address in [
            "http://api.example.com",
            "https://169.254.169.254",
            "https://localhost",
            "https://user@api.example.com",
            "https://api.example.com/path",
        ] {
            assert!(
                Cluster::from_settings(&policy, true, |key| Some(
                    match key {
                        "OPEN_COMPLIANCE_KUBERNETES_URL" => address,
                        _ => "synthetic",
                    }
                    .to_owned()
                ))
                .is_err()
            );
        }
        let server = serve(Router::new().fallback(|req: axum::extract::Request| async move {
            assert_eq!(req.method(), axum::http::Method::GET);
            assert!(req.headers().contains_key("authorization"));
            let body = match req.uri().path() {
                "/api/v1/namespaces" if req.uri().query().unwrap().contains("continue=more") => json!({
                    "kind":"NamespaceList", "metadata":{}, "items":[{"metadata":{"name":"second"}}]
                }),
                "/api/v1/namespaces" => json!({
                    "kind":"NamespaceList", "metadata":{"continue":"more"},
                    "items":[{"metadata":{"name":"first","labels":{"pod-security.kubernetes.io/enforce":"baseline"}}}]
                }),
                "/api/v1/pods" => json!({
                    "kind":"PodList", "metadata":{}, "items":[{
                        "metadata":{"name":"debug","namespace":"first"},
                        "spec":{
                            "containers":[{"name":"worker","env":[{"value":"unrelated-private-value"}]}],
                            "ephemeralContainers":[{"name":"debug","securityContext":{"privileged":true}}]
                        }
                    }]
                }),
                "/apis/networking.k8s.io/v1/networkpolicies" => json!({
                    "kind":"NetworkPolicyList", "metadata":{},
                    "items":[{"metadata":{"name":"deny","namespace":"first"}}]
                }),
                "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings" => return StatusCode::FORBIDDEN.into_response(),
                _ => panic!("unexpected Kubernetes request"),
            };
            Json(body).into_response()
        })).await;
        let token = crate::access::random_token().unwrap();
        let mut receipt = crate::kubernetes::client::fixture(
            server
                .address
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .port(),
            &token,
        )
        .await;
        let stored = serde_json::to_string(&receipt).unwrap();
        assert!(!stored.contains(&token) && !stored.contains("unrelated-private-value"));
        let results = receipt.replay().unwrap();
        assert_eq!(results[0].outcome, Outcome::InsufficientEvidence);
        assert_eq!(results[1].failing, ["second"]);
        assert_eq!(results[2].failing, ["first/debug"]);
        assert_eq!(results[3].failing, ["second"]);
        assert_eq!(results[4].outcome, Outcome::InsufficientEvidence);
        for index in 0..results.len() {
            use crate::kubernetes::rules::{JUDGES, RULES};
            use open_compliance_connectors::connector_contract::portable;
            let check = receipt.check("example", index, receipt.inputs.observed_at);
            portable::export("example", &check)
                .unwrap()
                .replay_judged(RULES, &JUDGES)
                .unwrap();
        }
        receipt.inputs.errors[2] = Some(SourceError::PaginationGap);
        assert_eq!(
            receipt.replay().unwrap()[1].outcome,
            Outcome::InsufficientEvidence
        );
    }
    let demo_policy =
        crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    {
        use crate::{
            connector_contract::{Outcome, portable},
            oci::{
                rules::{JUDGES, RULES},
                test_support,
            },
        };
        let key = dir.path().join("oci.pem");
        std::fs::write(&key, crate::test_support::rsa_private_key_pem()).unwrap();
        let server = serve(Router::new().fallback(|req: axum::extract::Request| async move {
            assert_eq!(req.method(), "GET");
            assert!(req.headers()["authorization"].to_str().unwrap().starts_with("Signature "));
            assert!(req.headers().contains_key("date"));
            let body = match req.uri().path() {
                "/20160918/users" if !req.uri().query().unwrap().contains("page=second") => {
                    return ([("opc-next-page", "second")], Json(json!([]))).into_response();
                }
                "/20160918/users" => json!([{
                    "lifecycleState": "ACTIVE", "name": "Sample",
                    "id": "ocid1.user.oc1..sample", "isMfaActivated": false
                }]),
                "/20160918/users/ocid1.user.oc1..sample/apiKeys" => json!([{
                    "lifecycleState": "ACTIVE",
                    "fingerprint": "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff",
                    "timeCreated": "2001-01-01T00:00:00Z", "keyValue": "discard-me"
                }]),
                "/20160918/compartments" => json!([]),
                "/n/" => json!("example"),
                "/n/example/b" => json!([{"name": "public"}]),
                "/n/example/b/public" => json!({
                    "name": "public", "id": "bucket1", "compartmentId": "ocid1.tenancy.oc1..example",
                    "publicAccessType": "ObjectReadWithoutList"
                }),
                "/20190901/configuration" => json!({"retentionPeriodDays": 365}),
                "/20200131/configuration" => return StatusCode::FORBIDDEN.into_response(),
                _ => return StatusCode::NOT_FOUND.into_response(),
            };
            Json(body).into_response()
        })).await;
        let config = test_support::fixture(
            "northwind".into(),
            Url::parse(&format!("http://{}", server.address)).unwrap(),
            key,
        );
        let (checks, receipt) = test_support::checks(&config, true).await;
        assert!(
            !receipt.contains("PRIVATE KEY")
                && !receipt.contains("discard-me")
                && !receipt.contains("signature=")
        );
        assert_eq!(
            checks.iter().map(|c| c.outcome()).collect::<Vec<_>>(),
            [
                Outcome::Failed,
                Outcome::Failed,
                Outcome::Failed,
                Outcome::Passed,
                Outcome::InsufficientEvidence
            ]
        );
        assert_eq!(checks[2].failing_resources()[0].name, "public");
        for check in checks {
            let bundle = portable::export("northwind", &check).unwrap();
            assert_eq!(
                bundle.replay_judged(RULES, &JUDGES).unwrap().outcome,
                check.outcome()
            );
        }
        let (unset, _) = test_support::checks(&config, false).await;
        for i in [1, 3] {
            assert_eq!(unset[i].outcome(), Outcome::InsufficientEvidence);
        }
    }
    let heroku_file = dir.path().join("heroku-token");
    let render_file = dir.path().join("render-token");
    let do_file = dir.path().join("do-token");
    let atlas_file = dir.path().join("atlas-secret");

    let heroku_secret = "heroku-probe-sentinel-never-print";
    let render_secret = "rnd_probe-sentinel-never-print";
    let do_secret = "dop_v1_probe-sentinel-never-print";
    let atlas_secret = "atlas-probe-sentinel-never-print";

    std::fs::write(&heroku_file, format!("{heroku_secret}\n")).unwrap();
    std::fs::write(&render_file, format!("{render_secret}\n")).unwrap();
    std::fs::write(&do_file, format!("{do_secret}\n")).unwrap();
    std::fs::write(&atlas_file, format!("{atlas_secret}\n")).unwrap();

    let enc = || Ok(Some(EncryptionSecret::from_bytes(&[7; 32])));
    let no_enc = || Ok(None);

    // Refusal classification on missing settings, demo mode, and missing encryption secret.
    let ws_only: &[(&str, &str)] = &[
        ("OPEN_COMPLIANCE_HEROKU_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_RENDER_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE", "northwind"),
    ];
    let lookup_ws_only = |key: &str| {
        ws_only
            .iter()
            .find_map(|(name, value)| (*name == key).then(|| (*value).to_owned()))
    };
    let h_demo = heroku::load_with(&demo_policy, &lookup_ws_only, enc);
    assert_probe(
        &heroku::probes(&h_demo, Scope::Installation, false).await[0],
        ProbeId::HerokuConnection,
        Status::Failed,
        "public_demo",
    );
    let d_missing = digitalocean::load_with(&policy, &lookup_ws_only, enc);
    assert_probe(
        &digitalocean::probes(&d_missing, Scope::Installation, false).await[0],
        ProbeId::DigitaloceanConnection,
        Status::Failed,
        "token_file_missing",
    );
    let a_missing = mongodb_atlas::load_with(&policy, &lookup_ws_only, enc);
    assert_probe(
        &mongodb_atlas::probes(&a_missing, Scope::Installation, false).await[0],
        ProbeId::MongodbAtlasConnection,
        Status::Failed,
        "client_secret_file_missing",
    );
    let heroku_file_str = heroku_file.to_str().unwrap().to_owned();
    let lookup_heroku_no_enc = |key: &str| match key {
        "OPEN_COMPLIANCE_HEROKU_WORKSPACE" => Some("northwind".to_owned()),
        "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE" => Some(heroku_file_str.clone()),
        _ => None,
    };
    let h_no_enc = heroku::load_with(&policy, &lookup_heroku_no_enc, no_enc);
    assert_probe(
        &heroku::probes(&h_no_enc, Scope::Installation, false).await[0],
        ProbeId::HerokuConnection,
        Status::Failed,
        "encryption_secret_missing",
    );

    // Live probes against local mock servers: healthy (200), refused (401), unreachable (503),
    // unreadable file, workspace isolation, and secret non-leakage.
    let status_code = Arc::new(AtomicU16::new(200));
    let sc = status_code.clone();
    let server = serve(Router::new().fallback(move |req: axum::extract::Request| {
        let code = StatusCode::from_u16(sc.load(Ordering::SeqCst)).unwrap();
        async move {
            if code != StatusCode::OK {
                return code.into_response();
            }
            match req.uri().path() {
                path if path.starts_with("/v1/") && path != "/v1/owners" => {
                    assert_eq!(req.method(), axum::http::Method::GET);
                    assert!(req.headers().contains_key("authorization"));
                    match path {
                        "/v1/instance" => Json(json!({"id":"ins_Test"})).into_response(),
                        "/v1/organizations/org_Staff/memberships" => {
                            let first = req.uri().query().unwrap().contains("offset=0");
                            let id = if first { "First" } else { "Second" };
                            Json(json!({"total_count":2,"data":[{
                                "id":format!("orgmem_{id}"), "role":"org:admin",
                                "public_user_data":{"user_id":format!("user_{id}")}
                            }]})).into_response()
                        }
                        "/v1/users" => Json(json!([
                            {"id":"user_First","two_factor_enabled":true},
                            {"id":"user_Second","two_factor_enabled":false,"private_metadata":{"ignored":"discard-me"}}
                        ])).into_response(),
                        _ => StatusCode::NOT_FOUND.into_response(),
                    }
                }
                "/account" => Json(json!({
                    "id": "acc-probe-1",
                    "email": "ops@example.test",
                    "name": "Probe Org"
                }))
                .into_response(),
                "/apps" => Json(json!([])).into_response(),
                "/v1/owners" => Json(json!([{
                    "cursor": "c1",
                    "owner": { "id": "tea-probe-1", "name": "Probe Team", "type": "team" }
                }]))
                .into_response(),
                "/v2/account" => Json(json!({
                    "account": {
                        "uuid": "acc-probe-1",
                        "email": "ops@example.test",
                        "status": "active",
                        "team": { "uuid": "team-probe-1", "name": "Probe Team" }
                    }
                }))
                .into_response(),
                "/api/oauth/token" => Json(json!({
                    "access_token": "bearer-probe-token",
                    "token_type": "Bearer",
                    "expires_in": 3600
                }))
                .into_response(),
                "/api/atlas/v2/orgs/507f1f77bcf86cd799439011" => Json(json!({
                    "id": "507f1f77bcf86cd799439011",
                    "name": "Probe Atlas Org"
                }))
                .into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    }))
    .await;
    let origin = Url::parse(&format!("http://{}", server.address)).unwrap();

    {
        use crate::clerk::{
            client::{AuthToken, Clerk},
            rules::{Inputs, Outcome, Receipt, SourceError},
        };
        let client = Clerk::new(origin.join("/v1/").unwrap()).unwrap();
        let sentinel = format!("synthetic-{}", origin.port().unwrap());
        let key = AuthToken::new(&sentinel).unwrap();
        let until = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let staff = vec!["org_Staff".to_owned()];
        let wrong = client.list_members(&key, "ins_Other", &staff, until).await;
        assert_eq!(wrong.error, Some(SourceError::InvalidResponse));
        assert!(wrong.members.is_empty());
        let listing = client.list_members(&key, "ins_Test", &staff, until).await;
        assert_eq!(listing.error, None);
        let mut inputs = Inputs {
            target: "ins_Test".into(),
            observed_at: Utc::now(),
            staff_organizations: Some(staff),
            members: listing.members,
            source_error: listing.error,
        };
        let receipt = Receipt::new(inputs.clone());
        assert_eq!(receipt.replay(), Some(Outcome::Failed));
        assert_eq!(receipt.assessment.members[1].member_id, "user_Second");
        let result = crate::clerk::rules::check_result(
            "northwind",
            &inputs,
            &receipt.assessment,
            &Default::default(),
            inputs.observed_at,
        );
        assert_eq!(result.failing_resources()[0].id, "user/user_Second");
        let encoded = serde_json::to_string(&receipt).unwrap();
        assert!(!encoded.contains(&sentinel) && !encoded.contains("discard-me"));
        inputs.members[1].two_factor = None;
        assert_eq!(
            Receipt::new(inputs.clone()).replay(),
            Some(Outcome::InsufficientEvidence)
        );
        inputs.members[1].two_factor = Some(true);
        assert_eq!(Receipt::new(inputs.clone()).replay(), Some(Outcome::Passed));
        inputs.source_error = Some(SourceError::PaginationGap);
        assert_eq!(
            Receipt::new(inputs).replay(),
            Some(Outcome::InsufficientEvidence)
        );
    }
    let h_cfg = ConnectorSetup::Ready(crate::heroku_connector::Config::fixture(
        "northwind",
        origin.clone(),
        heroku_file.clone(),
    ));
    let r_cfg = ConnectorSetup::Ready(crate::render_connector::Config::fixture(
        "northwind",
        origin.clone(),
        render_file.clone(),
        None,
        None,
    ));
    let d_cfg = ConnectorSetup::Ready(crate::digitalocean_connector::Config::fixture(
        "northwind",
        origin.clone(),
        do_file.clone(),
    ));
    let a_cfg = ConnectorSetup::Ready(crate::mongodb_atlas_connector::Config::fixture(
        "northwind",
        origin.clone(),
        Some("507f1f77bcf86cd799439011"),
        Some("sa-probe-client"),
        atlas_file.clone(),
    ));
    let a_file_only_cfg = ConnectorSetup::Ready(crate::mongodb_atlas_connector::Config::fixture(
        "northwind",
        origin,
        None,
        None,
        atlas_file.clone(),
    ));

    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let serialized = async {
        let mut collected = Vec::new();

        // Paused restored installation -> Skipped(collection_paused) without calling upstream
        assert_probe(
            &heroku::probes(&h_cfg, Scope::Workspace("northwind"), true).await[0],
            ProbeId::HerokuConnection,
            Status::Skipped,
            "collection_paused",
        );
        assert_probe(
            &render::probes(&r_cfg, Scope::Workspace("northwind"), true).await[0],
            ProbeId::RenderConnection,
            Status::Skipped,
            "collection_paused",
        );
        assert_probe(
            &digitalocean::probes(&d_cfg, Scope::Workspace("northwind"), true).await[0],
            ProbeId::DigitaloceanConnection,
            Status::Skipped,
            "collection_paused",
        );
        assert_probe(
            &mongodb_atlas::probes(&a_cfg, Scope::Workspace("northwind"), true).await[0],
            ProbeId::MongodbAtlasConnection,
            Status::Skipped,
            "collection_paused",
        );

        // 200 -> Verified (and Configured for Atlas without env client_id)
        status_code.store(200, Ordering::SeqCst);
        let hp = heroku::probes(&h_cfg, Scope::Workspace("northwind"), false).await;
        assert_probe(&hp[0], ProbeId::HerokuConnection, Status::Ok, "verified");
        let rp = render::probes(&r_cfg, Scope::Workspace("northwind"), false).await;
        assert_probe(&rp[0], ProbeId::RenderConnection, Status::Ok, "verified");
        let dp = digitalocean::probes(&d_cfg, Scope::Workspace("northwind"), false).await;
        assert_probe(
            &dp[0],
            ProbeId::DigitaloceanConnection,
            Status::Ok,
            "verified",
        );
        let ap = mongodb_atlas::probes(&a_cfg, Scope::Workspace("northwind"), false).await;
        assert_probe(
            &ap[0],
            ProbeId::MongodbAtlasConnection,
            Status::Ok,
            "verified",
        );
        let ap_conf =
            mongodb_atlas::probes(&a_file_only_cfg, Scope::Workspace("northwind"), false).await;
        assert_probe(
            &ap_conf[0],
            ProbeId::MongodbAtlasConnection,
            Status::Ok,
            "configured",
        );
        collected.extend(hp);
        collected.extend(rp);
        collected.extend(dp);
        collected.extend(ap);
        collected.extend(ap_conf);

        // Other workspace -> Skipped
        assert_probe(
            &heroku::probes(&h_cfg, Scope::Workspace("other"), false).await[0],
            ProbeId::HerokuConnection,
            Status::Skipped,
            "not_enabled",
        );
        assert_probe(
            &render::probes(&r_cfg, Scope::Workspace("other"), false).await[0],
            ProbeId::RenderConnection,
            Status::Skipped,
            "not_enabled",
        );
        assert_probe(
            &digitalocean::probes(&d_cfg, Scope::Workspace("other"), false).await[0],
            ProbeId::DigitaloceanConnection,
            Status::Skipped,
            "not_enabled",
        );
        assert_probe(
            &mongodb_atlas::probes(&a_cfg, Scope::Workspace("other"), false).await[0],
            ProbeId::MongodbAtlasConnection,
            Status::Skipped,
            "not_enabled",
        );

        // 401 -> credential_refused
        status_code.store(401, Ordering::SeqCst);
        for (probe, id) in [
            (
                heroku::probes(&h_cfg, Scope::Installation, false)
                    .await
                    .remove(0),
                ProbeId::HerokuConnection,
            ),
            (
                render::probes(&r_cfg, Scope::Installation, false)
                    .await
                    .remove(0),
                ProbeId::RenderConnection,
            ),
            (
                digitalocean::probes(&d_cfg, Scope::Installation, false)
                    .await
                    .remove(0),
                ProbeId::DigitaloceanConnection,
            ),
            (
                mongodb_atlas::probes(&a_cfg, Scope::Installation, false)
                    .await
                    .remove(0),
                ProbeId::MongodbAtlasConnection,
            ),
        ] {
            assert_probe(&probe, id, Status::Failed, "credential_refused");
            collected.push(probe);
        }

        // 503 -> *_unreachable
        status_code.store(503, Ordering::SeqCst);
        assert_probe(
            &heroku::probes(&h_cfg, Scope::Installation, false).await[0],
            ProbeId::HerokuConnection,
            Status::Failed,
            "heroku_unreachable",
        );
        assert_probe(
            &render::probes(&r_cfg, Scope::Installation, false).await[0],
            ProbeId::RenderConnection,
            Status::Failed,
            "render_unreachable",
        );
        assert_probe(
            &digitalocean::probes(&d_cfg, Scope::Installation, false).await[0],
            ProbeId::DigitaloceanConnection,
            Status::Failed,
            "digitalocean_unreachable",
        );
        assert_probe(
            &mongodb_atlas::probes(&a_cfg, Scope::Installation, false).await[0],
            ProbeId::MongodbAtlasConnection,
            Status::Failed,
            "mongodb_atlas_unreachable",
        );

        // Missing file after startup -> token_unreadable / client_secret_unreadable
        std::fs::remove_file(&heroku_file).unwrap();
        std::fs::remove_file(&render_file).unwrap();
        std::fs::remove_file(&do_file).unwrap();
        std::fs::remove_file(&atlas_file).unwrap();
        assert_probe(
            &heroku::probes(&h_cfg, Scope::Installation, false).await[0],
            ProbeId::HerokuConnection,
            Status::Failed,
            "token_unreadable",
        );
        assert_probe(
            &render::probes(&r_cfg, Scope::Installation, false).await[0],
            ProbeId::RenderConnection,
            Status::Failed,
            "token_unreadable",
        );
        assert_probe(
            &digitalocean::probes(&d_cfg, Scope::Installation, false).await[0],
            ProbeId::DigitaloceanConnection,
            Status::Failed,
            "token_unreadable",
        );
        assert_probe(
            &mongodb_atlas::probes(&a_cfg, Scope::Installation, false).await[0],
            ProbeId::MongodbAtlasConnection,
            Status::Failed,
            "client_secret_unreadable",
        );

        serde_json::to_string(&Report::new(collected)).unwrap()
    }
    .with_subscriber(subscriber)
    .await;

    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    for secret in [heroku_secret, render_secret, do_secret, atlas_secret] {
        assert!(!serialized.contains(secret), "probe output leaked a secret");
        assert!(!logs.contains(secret), "probe logs leaked a secret");
    }
}

#[tokio::test]
async fn heroku_probe_live_refuses_identity_only_token_lacking_read_scope() {
    let dir = tempfile::tempdir().unwrap();
    let heroku_file = dir.path().join("heroku-token");
    std::fs::write(&heroku_file, "heroku-identity-only-token\n").unwrap();

    let server = serve(
        Router::new().fallback(|req: axum::extract::Request| async move {
            match req.uri().path() {
                "/account" => Json(json!({
                    "id": "acc-probe-1",
                    "email": "ops@example.test",
                    "name": "Probe Org"
                }))
                .into_response(),
                "/apps" => (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "id": "forbidden",
                        "message": "The OAuth token does not have the required scope."
                    })),
                )
                    .into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }),
    )
    .await;
    let origin = Url::parse(&format!("http://{}", server.address)).unwrap();

    let cfg = ConnectorSetup::Ready(crate::heroku_connector::Config::fixture(
        "northwind",
        origin,
        heroku_file,
    ));
    let probes = heroku::probes(&cfg, Scope::Workspace("northwind"), false).await;
    assert_probe(
        &probes[0],
        ProbeId::HerokuConnection,
        Status::Failed,
        "credential_refused",
    );
}

#[tokio::test]
async fn code_host_connectors_validate_secret_files_managed_identity_and_workspace_scope() {
    let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let pat_file = dir.path().join("ado-pat");
    let bb_file = dir.path().join("bb-token");
    let gl_file = dir.path().join("gl-token");
    std::fs::write(&pat_file, "ado-pat-sentinel-123\n").unwrap();
    std::fs::write(&bb_file, "bb-token-sentinel-456\n").unwrap();
    std::fs::write(&gl_file, "glpat-sentinel-789\n").unwrap();
    let enc = || {
        Ok(Some(
            open_compliance_core::server_secret::EncryptionSecret::from_bytes(&[7u8; 32]),
        ))
    };
    let no_enc = || Ok(None);

    // Azure DevOps secretless managed identity works without OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE.
    let ado_mi = azure_devops::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY", "true"),
        ]),
        no_enc,
    );
    let mi_probes = azure_devops::probes(&ado_mi, Scope::Workspace("northwind")).await;
    assert_probe(
        &mi_probes[0],
        ProbeId::AzureDevopsConnection,
        Status::Ok,
        "managed_identity_configured",
    );
    let other_mi = azure_devops::probes(&ado_mi, Scope::Workspace("other")).await;
    assert_probe(
        &other_mi[0],
        ProbeId::AzureDevopsConnection,
        Status::Skipped,
        "not_enabled",
    );

    // File-based Azure DevOps PAT requires OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE.
    let ado_no_enc = azure_devops::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE",
                pat_file.to_str().unwrap(),
            ),
        ]),
        no_enc,
    );
    let ado_no_enc_probes = azure_devops::probes(&ado_no_enc, Scope::Installation).await;
    assert_probe(
        &ado_no_enc_probes[0],
        ProbeId::AzureDevopsConnection,
        Status::Failed,
        "encryption_secret_missing",
    );

    // Valid PAT + encryption secret -> ok.
    let ado_pat = azure_devops::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE",
                pat_file.to_str().unwrap(),
            ),
        ]),
        enc,
    );
    let ado_pat_probes = azure_devops::probes(&ado_pat, Scope::Workspace("northwind")).await;
    assert_probe(
        &ado_pat_probes[0],
        ProbeId::AzureDevopsConnection,
        Status::Ok,
        "pat_configured",
    );

    // Bitbucket & GitLab valid token files + encryption secret -> ok, and hidden from other workspaces.
    let bb = bitbucket::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_BITBUCKET_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE",
                bb_file.to_str().unwrap(),
            ),
        ]),
        enc,
    );
    assert_probe(
        &bitbucket::probes(&bb, Scope::Workspace("northwind")).await[0],
        ProbeId::BitbucketConnection,
        Status::Ok,
        "configured",
    );
    assert_probe(
        &bitbucket::probes(&bb, Scope::Workspace("other")).await[0],
        ProbeId::BitbucketConnection,
        Status::Skipped,
        "not_enabled",
    );

    let gl = gitlab::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_GITLAB_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE",
                gl_file.to_str().unwrap(),
            ),
        ]),
        enc,
    );
    assert_probe(
        &gitlab::probes(&gl, Scope::Workspace("northwind")).await[0],
        ProbeId::GitlabConnection,
        Status::Ok,
        "configured",
    );
    assert_probe(
        &gitlab::probes(&gl, Scope::Workspace("other")).await[0],
        ProbeId::GitlabConnection,
        Status::Skipped,
        "not_enabled",
    );

    // Removing the token file after startup makes live probes report unreadable.
    std::fs::remove_file(&bb_file).unwrap();
    std::fs::remove_file(&gl_file).unwrap();
    assert_probe(
        &bitbucket::probes(&bb, Scope::Installation).await[0],
        ProbeId::BitbucketConnection,
        Status::Failed,
        "token_unreadable",
    );
    assert_probe(
        &gitlab::probes(&gl, Scope::Installation).await[0],
        ProbeId::GitlabConnection,
        Status::Failed,
        "token_unreadable",
    );
}

#[tokio::test]
async fn datadog_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let api_file = dir.path().join("datadog-api-key");
    let app_file = dir.path().join("datadog-app-key");
    let api_sentinel = "datadog-probe-api-sentinel-111";
    let app_sentinel = "datadog-probe-app-sentinel-222";

    let disabled = datadog::load_with(&policy, lookup(&[]));
    assert_probe(
        &datadog::probes(&disabled, Scope::Installation).await[0],
        ProbeId::DatadogConnection,
        Status::Skipped,
        "not_enabled",
    );

    let full = [
        ("OPEN_COMPLIANCE_DATADOG_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_DATADOG_SITE", "datadoghq.eu"),
        (
            "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
            api_file.to_str().unwrap(),
        ),
        (
            "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE",
            app_file.to_str().unwrap(),
        ),
    ];

    let public_demo = datadog::load_with(&demo, lookup(&full));
    assert_probe(
        &datadog::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::DatadogConnection,
        Status::Failed,
        "public_demo",
    );

    let bad_site = datadog::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_DATADOG_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_DATADOG_SITE", "https://evil.example"),
            (
                "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
                api_file.to_str().unwrap(),
            ),
            (
                "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE",
                app_file.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &datadog::probes(&bad_site, Scope::Installation).await[0],
        ProbeId::DatadogConnection,
        Status::Failed,
        "site_missing",
    );
    // Another workspace sees byte-identical not_enabled even when misconfigured.
    assert_probe(
        &datadog::probes(&bad_site, Scope::Workspace("other")).await[0],
        ProbeId::DatadogConnection,
        Status::Skipped,
        "not_enabled",
    );

    let configured = datadog::load_with(&policy, lookup(&full));
    assert_probe(
        &datadog::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::DatadogConnection,
        Status::Failed,
        "api_key_unreadable",
    );
    std::fs::write(&api_file, format!("{api_sentinel}\n")).unwrap();
    assert_probe(
        &datadog::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::DatadogConnection,
        Status::Failed,
        "app_key_unreadable",
    );
    std::fs::write(&app_file, format!("{app_sentinel}\n")).unwrap();
    let ready = datadog::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready[0],
        ProbeId::DatadogConnection,
        Status::Ok,
        "configured",
    );
    let serialized = serde_json::to_string(&ready).unwrap();
    assert!(!serialized.contains(api_sentinel));
    assert!(!serialized.contains(app_sentinel));
    assert_probe(
        &datadog::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::DatadogConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn knowbe4_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo_policy =
        crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let key_path = directory.path().join("knowbe4-api-key");
    let key_file = key_path.to_str().unwrap();

    // Disabled -> skipped not_enabled.
    let disabled = knowbe4::load_with(&policy, lookup(&[]));
    assert_probe(
        &knowbe4::probes(&disabled, Scope::Installation).await[0],
        ProbeId::Knowbe4Connection,
        Status::Skipped,
        "not_enabled",
    );

    // Public demo fails with a clear code.
    let public_demo = knowbe4::load_with(
        &demo_policy,
        lookup(&[("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &knowbe4::probes(&public_demo, Scope::Installation).await[0],
        ProbeId::Knowbe4Connection,
        Status::Failed,
        "public_demo",
    );

    for (settings, expected_code) in [
        (
            vec![(
                "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
                "https://us.api.knowbe4.com",
            )],
            "workspace_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_KNOWBE4_BASE_URL", "https://evil.example"),
                ("OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE", key_file),
            ],
            "base_url_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
                    "https://us.api.knowbe4.com",
                ),
            ],
            "api_key_file_missing",
        ),
    ] {
        let setup = knowbe4::load_with(&policy, lookup(&settings));
        assert_probe(
            &knowbe4::probes(&setup, Scope::Installation).await[0],
            ProbeId::Knowbe4Connection,
            Status::Failed,
            expected_code,
        );
    }

    // Invalid configuration bound to another workspace reads as not_enabled.
    let other_invalid = knowbe4::load_with(
        &policy,
        lookup(&[("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &knowbe4::probes(&other_invalid, Scope::Workspace("other")).await[0],
        ProbeId::Knowbe4Connection,
        Status::Skipped,
        "not_enabled",
    );

    let configured = knowbe4::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
                "https://eu.api.knowbe4.com",
            ),
            ("OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE", key_file),
        ]),
    );

    // Missing, blank, and multiline API key files fail closed as api_key_unreadable.
    assert_probe(
        &knowbe4::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::Knowbe4Connection,
        Status::Failed,
        "api_key_unreadable",
    );
    std::fs::write(&key_path, "  \n").unwrap();
    assert_probe(
        &knowbe4::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::Knowbe4Connection,
        Status::Failed,
        "api_key_unreadable",
    );
    std::fs::write(&key_path, "line1\nline2").unwrap();
    assert_probe(
        &knowbe4::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::Knowbe4Connection,
        Status::Failed,
        "api_key_unreadable",
    );

    // Readable API key passes for owning workspace and reads as not_enabled for another workspace.
    let sentinel = "kb4-probe-sentinel-secret-must-not-leak";
    std::fs::write(&key_path, format!("{sentinel}\n")).unwrap();
    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let ready = knowbe4::probes(&configured, Scope::Workspace("northwind"))
        .with_subscriber(subscriber)
        .await;
    assert_probe(
        &ready[0],
        ProbeId::Knowbe4Connection,
        Status::Ok,
        "configured",
    );
    assert!(
        ready[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE")
    );
    let serialized = serde_json::to_string(&Report::new(ready)).unwrap();
    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert!(!serialized.contains(sentinel));
    assert!(!logs.contains(sentinel));

    assert_probe(
        &knowbe4::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::Knowbe4Connection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn knowbe4_workspace_probe_checks_existence_and_scope() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let existing = crate::access::random_token().unwrap();
    let missing = crate::access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&existing)
        .execute(&pool)
        .await
        .unwrap();

    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("knowbe4-key");
    std::fs::write(&key_file, "knowbe4-workspace-probe-secret\n").unwrap();
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();

    let target = |workspace: &str| Target {
        origin: "http://127.0.0.1:3000".to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: ConnectorSetup::Disabled,
        google: ConnectorSetup::Disabled,
        google_cloud: ConnectorSetup::Disabled,
        aws: Ok(None),
        prowler_workspace: Setup::Disabled,
        azure: ConnectorSetup::Disabled,
        entra: ConnectorSetup::Disabled,
        okta: ConnectorSetup::Disabled,
        rippling: ConnectorSetup::Disabled,
        jumpcloud: ConnectorSetup::Disabled,
        supabase: ConnectorSetup::Disabled,
        vercel: ConnectorSetup::Disabled,
        cloudflare: ConnectorSetup::Disabled,
        netlify: ConnectorSetup::Disabled,
        heroku: ConnectorSetup::Disabled,
        render: ConnectorSetup::Disabled,
        digitalocean: ConnectorSetup::Disabled,
        mongodb_atlas: ConnectorSetup::Disabled,
        intune: ConnectorSetup::Disabled,
        jamf_pro: ConnectorSetup::Disabled,
        kandji: ConnectorSetup::Disabled,
        fleet: ConnectorSetup::Disabled,
        personio: ConnectorSetup::Disabled,
        auth0: ConnectorSetup::Disabled,
        tailscale: ConnectorSetup::Disabled,
        sentinelone: ConnectorSetup::Disabled,
        oci: ConnectorSetup::Disabled,
        anthropic: ConnectorSetup::Disabled,
        openai: ConnectorSetup::Disabled,
        clerk: ConnectorSetup::Disabled,
        kubernetes: ConnectorSetup::Disabled,
        sentry: ConnectorSetup::Disabled,
        posthog: ConnectorSetup::Disabled,
        notion: ConnectorSetup::Disabled,
        confluence: ConnectorSetup::Disabled,
        zendesk: ConnectorSetup::Disabled,
        azure_devops: ConnectorSetup::Disabled,
        bitbucket: ConnectorSetup::Disabled,
        gitlab: ConnectorSetup::Disabled,
        crowdstrike_falcon: ConnectorSetup::Disabled,
        microsoft_defender_endpoint: ConnectorSetup::Disabled,
        datadog: ConnectorSetup::Disabled,
        knowbe4: knowbe4::load_with(
            &policy,
            lookup(&[
                ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", workspace),
                (
                    "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
                    "https://us.api.knowbe4.com",
                ),
                (
                    "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE",
                    key_file.to_str().unwrap(),
                ),
            ]),
        ),
        onepassword: ConnectorSetup::Disabled,
        pagerduty: ConnectorSetup::Disabled,
        bamboohr: ConnectorSetup::Disabled,
        deel: ConnectorSetup::Disabled,
        jira: ConnectorSetup::Disabled,
        linear: ConnectorSetup::Disabled,
        snyk: ConnectorSetup::Disabled,
        sophos_central: ConnectorSetup::Disabled,
        snowflake: ConnectorSetup::Disabled,
        tenable_vm: ConnectorSetup::Disabled,
        qualys_vmdr: ConnectorSetup::Disabled,
        evidence_directory: None,
        thresholds: Thresholds::from_environment(),
    };

    let present =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Installation).await;
    assert_eq!(present.len(), 1);
    assert_probe(
        &present[0],
        ProbeId::Knowbe4Workspace,
        Status::Ok,
        "workspace_exists",
    );

    let absent =
        database::connector_workspaces(Some(&pool), &target(&missing), Scope::Installation).await;
    assert_eq!(absent.len(), 1);
    assert_probe(
        &absent[0],
        ProbeId::Knowbe4Workspace,
        Status::Failed,
        "workspace_missing",
    );

    let other_scope =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Workspace(&missing))
            .await;
    assert!(other_scope.is_empty());

    let no_db = database::connector_workspaces(None, &target(&existing), Scope::Installation).await;
    assert_eq!(no_db.len(), 1);
    assert_probe(
        &no_db[0],
        ProbeId::Knowbe4Workspace,
        Status::Skipped,
        "database_unavailable",
    );
}

#[tokio::test]
async fn onepassword_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo_policy =
        crate::access::AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let secret_path = directory.path().join("onepassword-secret");
    let secret_file = secret_path.to_str().unwrap();

    let disabled = onepassword::load_with(&policy, lookup(&[]));
    assert_probe(
        &onepassword::probes(&disabled, Scope::Installation).await[0],
        ProbeId::OnepasswordConnection,
        Status::Skipped,
        "not_enabled",
    );

    let demo = onepassword::load_with(
        &demo_policy,
        lookup(&[("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &onepassword::probes(&demo, Scope::Installation).await[0],
        ProbeId::OnepasswordConnection,
        Status::Failed,
        "public_demo",
    );

    for (settings, expected_code) in [
        (
            vec![(
                "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
                "https://api.1password.com",
            )],
            "workspace_missing",
        ),
        (
            vec![("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind")],
            "base_url_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
                    "https://api.1password.com",
                ),
            ],
            "account_id_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
                    "https://api.1password.com",
                ),
                (
                    "OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID",
                    "WX52YXL2MVEPBK43P3R4XMWKXI",
                ),
            ],
            "client_id_missing",
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
                    "https://api.1password.com",
                ),
                (
                    "OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID",
                    "WX52YXL2MVEPBK43P3R4XMWKXI",
                ),
                ("OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID", "op-client-id"),
            ],
            "client_secret_file_missing",
        ),
    ] {
        let setup = onepassword::load_with(&policy, lookup(&settings));
        assert_probe(
            &onepassword::probes(&setup, Scope::Installation).await[0],
            ProbeId::OnepasswordConnection,
            Status::Failed,
            expected_code,
        );
    }

    let other_invalid = onepassword::load_with(
        &policy,
        lookup(&[("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &onepassword::probes(&other_invalid, Scope::Workspace("other")).await[0],
        ProbeId::OnepasswordConnection,
        Status::Skipped,
        "not_enabled",
    );

    let configured = onepassword::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
                "https://api.1password.com",
            ),
            (
                "OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID",
                "WX52YXL2MVEPBK43P3R4XMWKXI",
            ),
            ("OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID", "op-client-id"),
            (
                "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE",
                secret_file,
            ),
        ]),
    );

    assert_probe(
        &onepassword::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::OnepasswordConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "  \n").unwrap();
    assert_probe(
        &onepassword::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::OnepasswordConnection,
        Status::Failed,
        "client_secret_unreadable",
    );
    std::fs::write(&secret_path, "line1\nline2").unwrap();
    assert_probe(
        &onepassword::probes(&configured, Scope::Workspace("northwind")).await[0],
        ProbeId::OnepasswordConnection,
        Status::Failed,
        "client_secret_unreadable",
    );

    let secret_sentinel = "onepassword-live-probe-secret-sentinel";
    std::fs::write(&secret_path, format!("{secret_sentinel}\n")).unwrap();
    let ready = onepassword::probes(&configured, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready[0],
        ProbeId::OnepasswordConnection,
        Status::Ok,
        "configured",
    );
    assert!(
        ready[0]
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE")
    );
    assert!(
        !serde_json::to_string(&ready)
            .unwrap()
            .contains(secret_sentinel)
    );
    assert_probe(
        &onepassword::probes(&configured, Scope::Workspace("other")).await[0],
        ProbeId::OnepasswordConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn pagerduty_probe_reports_modes_invalid_settings_workspace_scope_and_no_secret_leaks() {
    let policy = AccessPolicy::new("https://compliance.northwind.example", false, false).unwrap();
    let demo_policy = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();

    let disabled = pagerduty::load_with(&policy, lookup(&[]));
    assert_probe(
        &pagerduty::probes(&disabled, Scope::Installation).await[0],
        ProbeId::PagerdutyConnection,
        Status::Skipped,
        "not_enabled",
    );

    let demo = pagerduty::load_with(
        &demo_policy,
        lookup(&[("OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &pagerduty::probes(&demo, Scope::Installation).await[0],
        ProbeId::PagerdutyConnection,
        Status::Failed,
        "public_demo",
    );

    let both_modes = pagerduty::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN", "northwind"),
            ("OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE", "/run/secrets/key"),
            ("OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID", "pd-client"),
            (
                "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE",
                "/run/secrets/secret",
            ),
        ]),
    );
    assert_probe(
        &pagerduty::probes(&both_modes, Scope::Installation).await[0],
        ProbeId::PagerdutyConnection,
        Status::Failed,
        "multiple_auth_modes",
    );

    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("pagerduty-api-key");
    let secret_value = "sentinel-pagerduty-api-key-never-print";
    let key_setup = pagerduty::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE",
                key_file.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &pagerduty::probes(&key_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::PagerdutyConnection,
        Status::Failed,
        "api_key_unreadable",
    );
    std::fs::write(&key_file, format!("{secret_value}\n")).unwrap();
    let ready = pagerduty::probes(&key_setup, Scope::Workspace("northwind")).await;
    assert_probe(
        &ready[0],
        ProbeId::PagerdutyConnection,
        Status::Ok,
        "api_key_configured",
    );
    let rendered = serde_json::to_string(&ready).unwrap();
    assert!(!rendered.contains(secret_value));
    assert!(!rendered.contains(key_file.to_str().unwrap()));

    // Another workspace sees PagerDuty as not_enabled.
    assert_probe(
        &pagerduty::probes(&key_setup, Scope::Workspace("other")).await[0],
        ProbeId::PagerdutyConnection,
        Status::Skipped,
        "not_enabled",
    );

    // OAuth mode readable check.
    let oauth_file = dir.path().join("pagerduty-oauth-secret");
    std::fs::write(&oauth_file, "sentinel-oauth-secret-never-print\n").unwrap();
    let oauth_setup = pagerduty::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_PAGERDUTY_REGION", "eu"),
            ("OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN", "northwind-eu"),
            ("OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID", "pd-client-eu"),
            (
                "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE",
                oauth_file.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &pagerduty::probes(&oauth_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::PagerdutyConnection,
        Status::Ok,
        "oauth_configured",
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn pagerduty_workspace_probe_reports_existence_cross_workspace_and_no_db() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let existing = crate::access::random_token().unwrap();
    let missing = crate::access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&existing)
        .execute(&pool)
        .await
        .unwrap();

    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("pagerduty-api-key");
    std::fs::write(&key_file, "pagerduty-workspace-probe-secret\n").unwrap();
    let policy = crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();

    let target = |workspace: &str| Target {
        origin: "http://127.0.0.1:3000".to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: ConnectorSetup::Disabled,
        google: ConnectorSetup::Disabled,
        google_cloud: ConnectorSetup::Disabled,
        aws: Ok(None),
        prowler_workspace: Setup::Disabled,
        azure: ConnectorSetup::Disabled,
        entra: ConnectorSetup::Disabled,
        okta: ConnectorSetup::Disabled,
        rippling: ConnectorSetup::Disabled,
        jumpcloud: ConnectorSetup::Disabled,
        supabase: ConnectorSetup::Disabled,
        vercel: ConnectorSetup::Disabled,
        cloudflare: ConnectorSetup::Disabled,
        netlify: ConnectorSetup::Disabled,
        heroku: ConnectorSetup::Disabled,
        render: ConnectorSetup::Disabled,
        digitalocean: ConnectorSetup::Disabled,
        mongodb_atlas: ConnectorSetup::Disabled,
        intune: ConnectorSetup::Disabled,
        jamf_pro: ConnectorSetup::Disabled,
        kandji: ConnectorSetup::Disabled,
        fleet: ConnectorSetup::Disabled,
        personio: ConnectorSetup::Disabled,
        auth0: ConnectorSetup::Disabled,
        tailscale: ConnectorSetup::Disabled,
        sentinelone: ConnectorSetup::Disabled,
        oci: ConnectorSetup::Disabled,
        anthropic: ConnectorSetup::Disabled,
        openai: ConnectorSetup::Disabled,
        clerk: ConnectorSetup::Disabled,
        kubernetes: ConnectorSetup::Disabled,
        sentry: ConnectorSetup::Disabled,
        posthog: ConnectorSetup::Disabled,
        notion: ConnectorSetup::Disabled,
        confluence: ConnectorSetup::Disabled,
        zendesk: ConnectorSetup::Disabled,
        azure_devops: ConnectorSetup::Disabled,
        bitbucket: ConnectorSetup::Disabled,
        gitlab: ConnectorSetup::Disabled,
        crowdstrike_falcon: ConnectorSetup::Disabled,
        microsoft_defender_endpoint: ConnectorSetup::Disabled,
        datadog: ConnectorSetup::Disabled,
        knowbe4: ConnectorSetup::Disabled,
        onepassword: ConnectorSetup::Disabled,
        pagerduty: pagerduty::load_with(
            &policy,
            lookup(&[
                ("OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE", workspace),
                (
                    "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE",
                    key_file.to_str().unwrap(),
                ),
            ]),
        ),
        bamboohr: ConnectorSetup::Disabled,
        deel: ConnectorSetup::Disabled,
        jira: ConnectorSetup::Disabled,
        linear: ConnectorSetup::Disabled,
        snyk: ConnectorSetup::Disabled,
        sophos_central: ConnectorSetup::Disabled,
        snowflake: ConnectorSetup::Disabled,
        tenable_vm: ConnectorSetup::Disabled,
        qualys_vmdr: ConnectorSetup::Disabled,
        evidence_directory: None,
        thresholds: Thresholds::from_environment(),
    };

    let present =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Installation).await;
    assert_eq!(present.len(), 1);
    assert_probe(
        &present[0],
        ProbeId::PagerdutyWorkspace,
        Status::Ok,
        "workspace_exists",
    );

    let own_scope = database::connector_workspaces(
        Some(&pool),
        &target(&existing),
        Scope::Workspace(&existing),
    )
    .await;
    assert_eq!(own_scope.len(), 1);
    assert_probe(
        &own_scope[0],
        ProbeId::PagerdutyWorkspace,
        Status::Ok,
        "workspace_exists",
    );

    let absent =
        database::connector_workspaces(Some(&pool), &target(&missing), Scope::Installation).await;
    assert_eq!(absent.len(), 1);
    assert_probe(
        &absent[0],
        ProbeId::PagerdutyWorkspace,
        Status::Failed,
        "workspace_missing",
    );

    let other_scope =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Workspace(&missing))
            .await;
    assert!(other_scope.is_empty());

    let no_db = database::connector_workspaces(None, &target(&existing), Scope::Installation).await;
    assert_eq!(no_db.len(), 1);
    assert_probe(
        &no_db[0],
        ProbeId::PagerdutyWorkspace,
        Status::Skipped,
        "database_unavailable",
    );
}

#[tokio::test]
async fn jira_probe_reports_configured_missing_setting_unreadable_and_workspace_scope() {
    let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let mut approval = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    approval.approval_example = true;

    let disabled = jira::load_with(&policy, lookup(&[]));
    assert_probe(
        &jira::probes(&disabled, Scope::Installation).await[0],
        ProbeId::JiraConnection,
        Status::Skipped,
        "not_enabled",
    );

    let cloud_id = crate::jira::test_support::CLOUD_ID;
    let demo_setup = jira::load_with(
        &demo,
        lookup(&[("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &jira::probes(&demo_setup, Scope::Installation).await[0],
        ProbeId::JiraConnection,
        Status::Failed,
        "public_demo",
    );

    let approval_setup = jira::load_with(
        &approval,
        lookup(&[("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &jira::probes(&approval_setup, Scope::Installation).await[0],
        ProbeId::JiraConnection,
        Status::Failed,
        "approval_example",
    );

    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("jira-token");
    let entries = [
        ("OPEN_COMPLIANCE_JIRA_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_JIRA_CLOUD_ID", cloud_id),
        (
            "OPEN_COMPLIANCE_JIRA_TOKEN_FILE",
            token_path.to_str().unwrap(),
        ),
    ];
    let setup = jira::load_with(&policy, lookup(&entries));
    assert_probe(
        &jira::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::JiraConnection,
        Status::Failed,
        "token_unreadable",
    );

    std::fs::write(&token_path, "valid-jira-token-123\n").unwrap();
    assert_probe(
        &jira::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::JiraConnection,
        Status::Ok,
        "configured",
    );
    assert_probe(
        &jira::probes(&setup, Scope::Workspace("other")).await[0],
        ProbeId::JiraConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn linear_probe_reports_configured_api_key_unreadable_and_workspace_scope() {
    let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let mut approval = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    approval.approval_example = true;

    let disabled = linear::load_with(&policy, lookup(&[]));
    assert_probe(
        &linear::probes(&disabled, Scope::Installation).await[0],
        ProbeId::LinearConnection,
        Status::Skipped,
        "not_enabled",
    );

    let demo_setup = linear::load_with(
        &demo,
        lookup(&[("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &linear::probes(&demo_setup, Scope::Installation).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "public_demo",
    );

    let approval_setup = linear::load_with(
        &approval,
        lookup(&[("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &linear::probes(&approval_setup, Scope::Installation).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "approval_example",
    );

    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("linear-token");
    let entries = [
        ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
        (
            "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
            token_path.to_str().unwrap(),
        ),
    ];
    let setup = linear::load_with(&policy, lookup(&entries));
    assert_probe(
        &linear::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "token_unreadable",
    );

    std::fs::write(&token_path, "lin_api_read_only_key\n").unwrap();
    assert_probe(
        &linear::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Ok,
        "configured",
    );

    std::fs::write(&token_path, "valid-linear-oauth-token-123\n").unwrap();
    assert_probe(
        &linear::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Ok,
        "configured",
    );
    assert_probe(
        &linear::probes(&setup, Scope::Workspace("other")).await[0],
        ProbeId::LinearConnection,
        Status::Skipped,
        "not_enabled",
    );

    // OAuth client_credentials mode: mutual exclusivity, missing halves, unreadable secret,
    // configured probe without leaking secrets, and workspace scope isolation.
    let secret_path = dir.path().join("linear-oauth-client-secret");
    let both_modes = linear::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
            (
                "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
                token_path.to_str().unwrap(),
            ),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", "linear-client-1"),
            (
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                secret_path.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &linear::probes(&both_modes, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "multiple_auth_modes",
    );

    let creds_missing = linear::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
        ]),
    );
    assert_probe(
        &linear::probes(&creds_missing, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "credentials_missing",
    );

    let missing_client_id = linear::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
            (
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                secret_path.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &linear::probes(&missing_client_id, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "client_id_missing",
    );

    let missing_secret_file = linear::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", "linear-client-1"),
        ]),
    );
    assert_probe(
        &linear::probes(&missing_secret_file, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "client_secret_file_missing",
    );

    let oauth_setup = linear::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_LINEAR_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_ORGANIZATION", "northwind"),
            ("OPEN_COMPLIANCE_LINEAR_CLIENT_ID", "linear-client-1"),
            (
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                secret_path.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &linear::probes(&oauth_setup, Scope::Workspace("northwind")).await[0],
        ProbeId::LinearConnection,
        Status::Failed,
        "client_secret_unreadable",
    );

    let oauth_secret = "linear-live-probe-oauth-secret-sentinel";
    std::fs::write(&secret_path, format!("{oauth_secret}\n")).unwrap();
    let oauth_probe = &linear::probes(&oauth_setup, Scope::Workspace("northwind")).await[0];
    assert_probe(
        oauth_probe,
        ProbeId::LinearConnection,
        Status::Ok,
        "oauth_configured",
    );
    assert!(
        !serde_json::to_string(oauth_probe)
            .unwrap()
            .contains(oauth_secret)
    );
    assert_probe(
        &linear::probes(&oauth_setup, Scope::Workspace("other")).await[0],
        ProbeId::LinearConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn snyk_probe_reports_configured_unreadable_refusals_and_workspace_scope() {
    let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let mut approval = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    approval.approval_example = true;

    let disabled = snyk::load_with(&policy, lookup(&[]));
    assert_probe(
        &snyk::probes(&disabled, Scope::Installation).await[0],
        ProbeId::SnykConnection,
        Status::Skipped,
        "not_enabled",
    );

    let demo_setup = snyk::load_with(
        &demo,
        lookup(&[("OPEN_COMPLIANCE_SNYK_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &snyk::probes(&demo_setup, Scope::Installation).await[0],
        ProbeId::SnykConnection,
        Status::Failed,
        "public_demo",
    );

    let approval_setup = snyk::load_with(
        &approval,
        lookup(&[("OPEN_COMPLIANCE_SNYK_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &snyk::probes(&approval_setup, Scope::Installation).await[0],
        ProbeId::SnykConnection,
        Status::Failed,
        "approval_example",
    );

    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("snyk-token");
    let bad_region = snyk::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_SNYK_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_SNYK_REGION", "SNYK-XX-99"),
            (
                "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE",
                token_path.to_str().unwrap(),
            ),
        ]),
    );
    assert_probe(
        &snyk::probes(&bad_region, Scope::Workspace("northwind")).await[0],
        ProbeId::SnykConnection,
        Status::Failed,
        "region_invalid",
    );
    assert_probe(
        &snyk::probes(&bad_region, Scope::Workspace("other")).await[0],
        ProbeId::SnykConnection,
        Status::Skipped,
        "not_enabled",
    );

    let bad_org = snyk::load_with(
        &policy,
        lookup(&[
            ("OPEN_COMPLIANCE_SNYK_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_SNYK_REGION", "SNYK-US-01"),
            (
                "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE",
                token_path.to_str().unwrap(),
            ),
            ("OPEN_COMPLIANCE_SNYK_ORG_ID", "not-a-uuid"),
        ]),
    );
    assert_probe(
        &snyk::probes(&bad_org, Scope::Workspace("northwind")).await[0],
        ProbeId::SnykConnection,
        Status::Failed,
        "org_id_invalid",
    );

    let entries = [
        ("OPEN_COMPLIANCE_SNYK_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_SNYK_REGION", "snyk-eu-01"),
        (
            "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE",
            token_path.to_str().unwrap(),
        ),
        (
            "OPEN_COMPLIANCE_SNYK_ORG_ID",
            crate::snyk::test_support::ORG_NORTHWIND_ID,
        ),
    ];
    let setup = snyk::load_with(&policy, lookup(&entries));
    assert_probe(
        &snyk::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::SnykConnection,
        Status::Failed,
        "api_token_unreadable",
    );

    std::fs::write(&token_path, "valid-snyk-service-account-token\n").unwrap();
    let ok_probe = snyk::probes(&setup, Scope::Workspace("northwind"))
        .await
        .remove(0);
    assert_probe(&ok_probe, ProbeId::SnykConnection, Status::Ok, "configured");
    assert!(
        !serde_json::to_string(&ok_probe)
            .unwrap()
            .contains("valid-snyk-service-account-token")
    );
    assert_probe(
        &snyk::probes(&setup, Scope::Workspace("other")).await[0],
        ProbeId::SnykConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn tenable_vm_probe_reports_configured_unreadable_refusals_and_workspace_scope() {
    let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let mut approval = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    approval.approval_example = true;

    let disabled = tenable_vm::load_with(&policy, lookup(&[]));
    assert_probe(
        &tenable_vm::probes(&disabled, Scope::Installation).await[0],
        ProbeId::TenableVmConnection,
        Status::Skipped,
        "not_enabled",
    );

    let demo_setup = tenable_vm::load_with(
        &demo,
        lookup(&[("OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &tenable_vm::probes(&demo_setup, Scope::Installation).await[0],
        ProbeId::TenableVmConnection,
        Status::Failed,
        "public_demo",
    );

    let approval_setup = tenable_vm::load_with(
        &approval,
        lookup(&[("OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &tenable_vm::probes(&approval_setup, Scope::Installation).await[0],
        ProbeId::TenableVmConnection,
        Status::Failed,
        "approval_example",
    );

    let dir = tempfile::tempdir().unwrap();
    let access_path = dir.path().join("tenable-access");
    let secret_path = dir.path().join("tenable-secret");

    for (settings, scope, expected_code, expected_setting, other_hidden) in [
        (
            vec![
                ("OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE", "demo"),
                (
                    "OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE",
                    access_path.to_str().unwrap(),
                ),
                (
                    "OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE",
                    secret_path.to_str().unwrap(),
                ),
            ],
            Scope::Installation,
            "workspace_missing",
            "OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE",
            false,
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE",
                    secret_path.to_str().unwrap(),
                ),
            ],
            Scope::Workspace("northwind"),
            "access_key_file_missing",
            "OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE",
            true,
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE", "northwind"),
                (
                    "OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE",
                    access_path.to_str().unwrap(),
                ),
            ],
            Scope::Workspace("northwind"),
            "secret_key_file_missing",
            "OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE",
            true,
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT", "evilcloud"),
                (
                    "OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE",
                    access_path.to_str().unwrap(),
                ),
                (
                    "OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE",
                    secret_path.to_str().unwrap(),
                ),
            ],
            Scope::Workspace("northwind"),
            "deployment_invalid",
            "OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT",
            true,
        ),
    ] {
        let refused = tenable_vm::load_with(&policy, lookup(&settings));
        let probes = tenable_vm::probes(&refused, scope).await;
        let probe = &probes[0];
        assert_probe(
            probe,
            ProbeId::TenableVmConnection,
            Status::Failed,
            expected_code,
        );
        assert!(probe.hint.unwrap().contains(expected_setting), "{probe:?}");
        let refused_json = serde_json::to_string(probe).unwrap();
        assert!(!refused_json.contains(access_path.to_str().unwrap()));
        assert!(!refused_json.contains(secret_path.to_str().unwrap()));
        assert!(
            !Report::new(probes).ready,
            "a refused Tenable VM setting must keep the report from being ready"
        );
        if other_hidden {
            let other = tenable_vm::probes(&refused, Scope::Workspace("other")).await;
            assert_probe(
                &other[0],
                ProbeId::TenableVmConnection,
                Status::Skipped,
                "not_enabled",
            );
            assert!(Report::new(other).ready);
        }
    }

    let entries = [
        ("OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT", "fedcloud"),
        (
            "OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE",
            access_path.to_str().unwrap(),
        ),
        (
            "OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE",
            secret_path.to_str().unwrap(),
        ),
    ];
    let setup = tenable_vm::load_with(&policy, lookup(&entries));
    assert_probe(
        &tenable_vm::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::TenableVmConnection,
        Status::Failed,
        "access_key_unreadable",
    );

    std::fs::write(&access_path, "valid-tenable-access-key-sentinel\n").unwrap();
    assert_probe(
        &tenable_vm::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::TenableVmConnection,
        Status::Failed,
        "secret_key_unreadable",
    );

    std::fs::write(&secret_path, "valid-tenable-secret-key-sentinel\n").unwrap();
    let ok_probe = tenable_vm::probes(&setup, Scope::Workspace("northwind"))
        .await
        .remove(0);
    assert_probe(
        &ok_probe,
        ProbeId::TenableVmConnection,
        Status::Ok,
        "configured",
    );
    let ok_json = serde_json::to_string(&ok_probe).unwrap();
    assert!(!ok_json.contains("valid-tenable-access-key-sentinel"));
    assert!(!ok_json.contains("valid-tenable-secret-key-sentinel"));
    assert!(!ok_json.contains(access_path.to_str().unwrap()));
    assert!(!ok_json.contains(secret_path.to_str().unwrap()));
    assert_probe(
        &tenable_vm::probes(&setup, Scope::Workspace("other")).await[0],
        ProbeId::TenableVmConnection,
        Status::Skipped,
        "not_enabled",
    );
}

#[tokio::test]
async fn qualys_vmdr_probe_reports_configured_unreadable_refusals_and_workspace_scope() {
    let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let mut approval = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    approval.approval_example = true;

    let disabled = qualys_vmdr::load_with(&policy, lookup(&[]));
    assert_probe(
        &qualys_vmdr::probes(&disabled, Scope::Installation).await[0],
        ProbeId::QualysVmdrConnection,
        Status::Skipped,
        "not_enabled",
    );

    let demo_setup = qualys_vmdr::load_with(
        &demo,
        lookup(&[("OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &qualys_vmdr::probes(&demo_setup, Scope::Installation).await[0],
        ProbeId::QualysVmdrConnection,
        Status::Failed,
        "public_demo",
    );

    let approval_setup = qualys_vmdr::load_with(
        &approval,
        lookup(&[("OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE", "northwind")]),
    );
    assert_probe(
        &qualys_vmdr::probes(&approval_setup, Scope::Installation).await[0],
        ProbeId::QualysVmdrConnection,
        Status::Failed,
        "approval_example",
    );

    let dir = tempfile::tempdir().unwrap();
    let user_path = dir.path().join("qualys-user");
    let pass_path = dir.path().join("qualys-pass");

    for (settings, scope, expected_code, expected_setting, other_hidden) in [
        (
            vec![
                ("OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE", "demo"),
                ("OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM", "US2"),
                (
                    "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE",
                    user_path.to_str().unwrap(),
                ),
                (
                    "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
                    pass_path.to_str().unwrap(),
                ),
            ],
            Scope::Installation,
            "workspace_missing",
            "OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE",
            false,
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM", "XX9"),
                (
                    "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE",
                    user_path.to_str().unwrap(),
                ),
                (
                    "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
                    pass_path.to_str().unwrap(),
                ),
            ],
            Scope::Workspace("northwind"),
            "platform_invalid",
            "OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM",
            true,
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM", "US2"),
                (
                    "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
                    pass_path.to_str().unwrap(),
                ),
            ],
            Scope::Workspace("northwind"),
            "username_file_missing",
            "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE",
            true,
        ),
        (
            vec![
                ("OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM", "US2"),
                (
                    "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE",
                    user_path.to_str().unwrap(),
                ),
            ],
            Scope::Workspace("northwind"),
            "password_file_missing",
            "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
            true,
        ),
    ] {
        let refused = qualys_vmdr::load_with(&policy, lookup(&settings));
        let probes = qualys_vmdr::probes(&refused, scope).await;
        let probe = &probes[0];
        assert_probe(
            probe,
            ProbeId::QualysVmdrConnection,
            Status::Failed,
            expected_code,
        );
        assert!(probe.hint.unwrap().contains(expected_setting), "{probe:?}");
        let refused_json = serde_json::to_string(probe).unwrap();
        assert!(!refused_json.contains(user_path.to_str().unwrap()));
        assert!(!refused_json.contains(pass_path.to_str().unwrap()));
        assert!(
            !Report::new(probes).ready,
            "a refused Qualys VMDR setting must keep the report from being ready"
        );
        if other_hidden {
            let other = qualys_vmdr::probes(&refused, Scope::Workspace("other")).await;
            assert_probe(
                &other[0],
                ProbeId::QualysVmdrConnection,
                Status::Skipped,
                "not_enabled",
            );
            assert!(Report::new(other).ready);
        }
    }

    let entries = [
        ("OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM", "US2"),
        (
            "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE",
            user_path.to_str().unwrap(),
        ),
        (
            "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
            pass_path.to_str().unwrap(),
        ),
    ];
    let setup = qualys_vmdr::load_with(&policy, lookup(&entries));
    assert_probe(
        &qualys_vmdr::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::QualysVmdrConnection,
        Status::Failed,
        "username_unreadable",
    );

    std::fs::write(&user_path, "qualys_reader_sentinel\n").unwrap();
    assert_probe(
        &qualys_vmdr::probes(&setup, Scope::Workspace("northwind")).await[0],
        ProbeId::QualysVmdrConnection,
        Status::Failed,
        "password_unreadable",
    );

    std::fs::write(&pass_path, "qualys-password-sentinel-never-print\n").unwrap();
    let ok_probe = qualys_vmdr::probes(&setup, Scope::Workspace("northwind"))
        .await
        .remove(0);
    assert_probe(
        &ok_probe,
        ProbeId::QualysVmdrConnection,
        Status::Ok,
        "configured",
    );
    let ok_json = serde_json::to_string(&ok_probe).unwrap();
    assert!(!ok_json.contains("qualys_reader_sentinel"));
    assert!(!ok_json.contains("qualys-password-sentinel-never-print"));
    assert!(!ok_json.contains(user_path.to_str().unwrap()));
    assert!(!ok_json.contains(pass_path.to_str().unwrap()));
    assert_probe(
        &qualys_vmdr::probes(&setup, Scope::Workspace("other")).await[0],
        ProbeId::QualysVmdrConnection,
        Status::Skipped,
        "not_enabled",
    );
}
