use super::*;

#[derive(Clone, Copy)]
enum Issuer {
    Healthy {
        acr: Option<&'static [&'static str]>,
    },
    ClaimsAnotherName,
    NoDiscoveryDocument,
    BrokenKeySet,
}

async fn issuer(mode: Issuer) -> (Server, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/realms/fixture", listener.local_addr().unwrap());
    let document_base = base.clone();
    let router = Router::new()
        .route(
            "/realms/fixture/.well-known/openid-configuration",
            get(move || {
                let base = document_base.clone();
                async move {
                    match mode {
                        Issuer::NoDiscoveryDocument => StatusCode::NOT_FOUND.into_response(),
                        _ => {
                            let claimed = if matches!(mode, Issuer::ClaimsAnotherName) {
                                format!("{base}/other")
                            } else {
                                base.clone()
                            };
                            let mut document = json!({
                                "issuer": claimed,
                                "authorization_endpoint": format!("{base}/authorization"),
                                "token_endpoint": format!("{base}/token"),
                                "jwks_uri": format!("{base}/keys"),
                                "response_types_supported": ["code"],
                                "subject_types_supported": ["public"],
                                "id_token_signing_alg_values_supported": ["RS256"],
                            });
                            if let Issuer::Healthy { acr: Some(values) } = mode {
                                document["acr_values_supported"] = json!(values);
                            }
                            Json(document).into_response()
                        }
                    }
                }
            }),
        )
        .route(
            "/realms/fixture/keys",
            get(move || async move {
                if matches!(mode, Issuer::BrokenKeySet) {
                    StatusCode::INTERNAL_SERVER_ERROR.into_response()
                } else {
                    Json(json!({"keys": []})).into_response()
                }
            }),
        );
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (
        Server {
            address: base.clone(),
            task,
        },
        base,
    )
}

fn oidc_config(issuer: &str) -> Config<'_> {
    Config {
        issuer,
        client_id: "fixture-client",
        client_secret: Some(CLIENT_SECRET),
        redirect_uri: "http://127.0.0.1:3000/api/oidc/callback",
        required_acr: Some(REQUIRED_ACR),
        allow_loopback_http: true,
    }
}

#[tokio::test]
async fn a_wrong_issuer_fails_with_the_issuer_discovery_reason() {
    let (_unreachable_guard, _) = issuer(Issuer::NoDiscoveryDocument).await;
    let unreachable = format!("http://{}/realms/fixture", closed_address().await);
    let mut cases = vec![unreachable];
    for mode in [
        Issuer::ClaimsAnotherName,
        Issuer::NoDiscoveryDocument,
        Issuer::BrokenKeySet,
    ] {
        let (server, base) = issuer(mode).await;
        cases.push(base);
        std::mem::forget(server);
    }
    for base in cases {
        let (probe, provider) = oidc::discovery(oidc_config(&base)).await;
        assert_probe(
            &probe,
            ProbeId::OidcDiscovery,
            Status::Failed,
            "issuer_discovery_failed",
        );
        assert!(provider.is_none());
        assert!(probe.hint.is_some());
    }
}

#[tokio::test]
async fn the_required_assurance_level_must_be_advertised_by_the_provider() {
    let listed: &'static [&'static str] = &[REQUIRED_ACR, "other"];
    let unlisted: &'static [&'static str] = &["other"];
    for (acr, expected) in [
        (Some(listed), (Status::Ok, "acr_advertised")),
        (Some(unlisted), (Status::Failed, "acr_not_advertised")),
        (None, (Status::Warning, "acr_unpublished")),
    ] {
        let (_server, base) = issuer(Issuer::Healthy { acr }).await;
        let (discovery, provider) = oidc::discovery(oidc_config(&base)).await;
        assert_probe(
            &discovery,
            ProbeId::OidcDiscovery,
            Status::Ok,
            "issuer_discovered",
        );
        let probe = oidc::acr(&provider.unwrap());
        assert_probe(&probe, ProbeId::OidcAcr, expected.0, expected.1);
    }
}

#[tokio::test]
async fn an_app_that_cannot_see_the_repository_is_scope_denied_not_an_invalid_key() {
    let key = private_key();
    let credentials = credentials(&key);
    let mut wrong_permissions = Installation::healthy();
    wrong_permissions.permissions = json!({"metadata": "read", "pull_requests": "write"});
    let mut other_repository = Installation::healthy();
    other_repository.repositories = json!({
        "total_count": 1,
        "repositories": [{"id": 43, "full_name": "example/another"}]
    });
    for (fixture, status, code) in [
        (Installation::healthy(), Status::Ok, "repository_visible"),
        (
            Installation {
                mint: StatusCode::NOT_FOUND,
                ..Installation::healthy()
            },
            Status::Failed,
            "repository_scope_denied",
        ),
        (
            Installation {
                mint: StatusCode::UNPROCESSABLE_ENTITY,
                ..Installation::healthy()
            },
            Status::Failed,
            "repository_scope_denied",
        ),
        (wrong_permissions, Status::Failed, "repository_scope_denied"),
        (other_repository, Status::Failed, "repository_scope_denied"),
        (
            Installation {
                mint: StatusCode::UNAUTHORIZED,
                ..Installation::healthy()
            },
            Status::Failed,
            "invalid_app_credentials",
        ),
        (
            Installation {
                mint: StatusCode::TOO_MANY_REQUESTS,
                ..Installation::healthy()
            },
            Status::Failed,
            "rate_limited",
        ),
        (
            Installation {
                mint: StatusCode::INTERNAL_SERVER_ERROR,
                ..Installation::healthy()
            },
            Status::Failed,
            "github_unreachable",
        ),
    ] {
        let (_server, transport) = github(fixture).await;
        let probe = github::app(&transport, &credentials, Some(&REPOSITORY)).await;
        assert_probe(&probe, ProbeId::GithubApp, status, code);
    }
}

#[test]
fn every_google_client_answer_has_its_own_reason() {
    use open_compliance_google_workspace::oauth::ClientStatus;
    for (status, expected, code) in [
        (ClientStatus::Accepted, Status::Ok, "client_accepted"),
        (ClientStatus::Rejected, Status::Failed, "client_rejected"),
        (
            ClientStatus::Unexpected,
            Status::Failed,
            "unexpected_response",
        ),
        (
            ClientStatus::Unreachable,
            Status::Failed,
            "google_unreachable",
        ),
    ] {
        assert_probe(
            &google::outcome(status),
            ProbeId::GoogleClient,
            expected,
            code,
        );
    }
}

struct Authority {
    certificate: rcgen::Certificate,
    key: KeyPair,
}

fn authority() -> Authority {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "Test authority");
    let key = KeyPair::generate().unwrap();
    let certificate = params.self_signed(&key).unwrap();
    Authority { certificate, key }
}

fn set_validity(params: &mut CertificateParams, from_days: i64, until_days: i64) {
    let day = |days: i64| (Utc::now() + Duration::days(days)).date_naive();
    let (from, until) = (day(from_days), day(until_days));
    params.not_before = date_time_ymd(from.year(), from.month() as u8, from.day() as u8);
    params.not_after = date_time_ymd(until.year(), until.month() as u8, until.day() as u8);
}

async fn tls_endpoint(authority: &Authority, expires_in_days: i64) -> (Server, String) {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
    set_validity(&mut params, -800, expires_in_days);
    let key = KeyPair::generate().unwrap();
    let leaf = params
        .signed_by(&key, &authority.certificate, &authority.key)
        .unwrap();
    // rustls 0.23.48 deprecated the ring provider; Open Compliance builds on ring.
    #[allow(deprecated)]
    let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(tcp).await;
            });
        }
    });
    (
        Server {
            address: origin.clone(),
            task,
        },
        origin,
    )
}

fn trusting(authority: &Authority) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(authority.certificate.der().clone()).unwrap();
    roots
}

#[tokio::test]
async fn a_certificate_inside_the_warning_window_is_a_warning_not_a_pass() {
    let authority = authority();
    let (_server, origin) = tls_endpoint(&authority, 10).await;
    let probe =
        tls::certificate_trusting(&origin, Threshold::Value(30), trusting(&authority)).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Warning,
        "certificate_expires_soon",
    );
    assert!(probe.expires_at.is_some());

    let probe = tls::certificate_trusting(&origin, Threshold::Value(5), trusting(&authority)).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Ok,
        "certificate_valid",
    );
}

#[tokio::test]
async fn without_a_warning_window_the_expiry_is_reported_for_information() {
    let authority = authority();
    let (_server, origin) = tls_endpoint(&authority, 10).await;
    let probe = tls::certificate_trusting(&origin, Threshold::Unset, trusting(&authority)).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Ok,
        "certificate_valid",
    );
    let remaining = probe.expires_at.unwrap() - Utc::now();
    assert!(remaining > Duration::days(8) && remaining < Duration::days(11));
    let probe = tls::certificate_trusting(&origin, Threshold::Invalid, trusting(&authority)).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Failed,
        "invalid_setting",
    );
}

#[tokio::test]
async fn expired_untrusted_and_unreachable_endpoints_fail_with_their_own_reasons() {
    let authority = authority();
    let (_expired, origin) = tls_endpoint(&authority, -1).await;
    let probe = tls::certificate_trusting(&origin, Threshold::Unset, trusting(&authority)).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Failed,
        "certificate_expired",
    );

    let (_valid, origin) = tls_endpoint(&authority, 400).await;
    let probe = tls::certificate_trusting(&origin, Threshold::Unset, RootCertStore::empty()).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Failed,
        "certificate_untrusted",
    );

    let closed = format!("https://{}", closed_address().await);
    let probe = tls::certificate_trusting(&closed, Threshold::Unset, trusting(&authority)).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Failed,
        "endpoint_unreachable",
    );

    let probe = tls::certificate("http://127.0.0.1:3000", Threshold::Unset).await;
    assert_probe(
        &probe,
        ProbeId::TlsCertificate,
        Status::Skipped,
        "origin_not_https",
    );
}

fn private_directory() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

#[tokio::test]
async fn the_evidence_directory_must_be_writable_and_report_its_free_space() {
    let probe = evidence::directory(None, Threshold::Unset).await;
    assert_probe(
        &probe,
        ProbeId::EvidenceDirectory,
        Status::Skipped,
        "not_configured",
    );

    let directory = private_directory();
    let probe = evidence::directory(Some(directory.path()), Threshold::Unset).await;
    assert_probe(
        &probe,
        ProbeId::EvidenceDirectory,
        Status::Ok,
        "directory_writable",
    );
    assert!(probe.free_mebibytes.is_some());
    let leftover = std::fs::read_dir(directory.path())
        .unwrap()
        .filter_map(Result::ok)
        .any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".preflight-")
        });
    assert!(!leftover, "the probe file is removed");

    let probe = evidence::directory(Some(directory.path()), Threshold::Value(1)).await;
    assert_probe(
        &probe,
        ProbeId::EvidenceDirectory,
        Status::Ok,
        "directory_writable",
    );
    let probe = evidence::directory(Some(directory.path()), Threshold::Value(u64::MAX)).await;
    assert_probe(
        &probe,
        ProbeId::EvidenceDirectory,
        Status::Failed,
        "low_free_space",
    );
    let probe = evidence::directory(Some(directory.path()), Threshold::Invalid).await;
    assert_probe(
        &probe,
        ProbeId::EvidenceDirectory,
        Status::Failed,
        "invalid_setting",
    );

    let missing = directory.path().join("missing");
    let probe = evidence::directory(Some(&missing), Threshold::Unset).await;
    assert_probe(
        &probe,
        ProbeId::EvidenceDirectory,
        Status::Failed,
        "directory_invalid",
    );
}

#[tokio::test]
async fn an_evidence_directory_the_service_user_cannot_write_fails() {
    let directory = private_directory();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let probe = evidence::directory(Some(directory.path()), Threshold::Unset).await;
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    if tempfile::Builder::new()
        .tempfile_in(directory.path())
        .is_ok()
        && probe.status == Status::Ok
    {
        // Running as a user that ignores directory permissions: nothing to assert.
        return;
    }
    assert_probe(
        &probe,
        ProbeId::EvidenceDirectory,
        Status::Failed,
        "directory_not_writable",
    );
}

#[test]
fn clock_skew_fails_only_beyond_a_configured_limit() {
    let skew = Duration::seconds(90);
    let probe = database::assess_skew(skew, Threshold::Unset);
    assert_probe(&probe, ProbeId::ClockSkew, Status::Ok, "clock_in_sync");
    assert_eq!(probe.clock_skew_seconds, Some(90));
    let probe = database::assess_skew(skew, Threshold::Value(120));
    assert_probe(&probe, ProbeId::ClockSkew, Status::Ok, "clock_in_sync");
    let probe = database::assess_skew(skew, Threshold::Value(30));
    assert_probe(
        &probe,
        ProbeId::ClockSkew,
        Status::Failed,
        "clock_skew_exceeded",
    );
    let probe = database::assess_skew(-skew, Threshold::Value(30));
    assert_probe(
        &probe,
        ProbeId::ClockSkew,
        Status::Failed,
        "clock_skew_exceeded",
    );
    assert_eq!(probe.clock_skew_seconds, Some(-90));
    let probe = database::assess_skew(skew, Threshold::Invalid);
    assert_probe(
        &probe,
        ProbeId::ClockSkew,
        Status::Failed,
        "invalid_setting",
    );
}

#[tokio::test]
async fn database_probes_are_skipped_without_a_database() {
    let probe = database::clock_skew(None, Threshold::Unset).await;
    assert_probe(
        &probe,
        ProbeId::ClockSkew,
        Status::Skipped,
        "database_unavailable",
    );
    let probe = database::active_operator(None, None, None, false).await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Skipped,
        "database_unavailable",
    );
    let probe = database::active_operator(None, None, None, true).await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Skipped,
        "public_demo",
    );
}

#[test]
fn a_report_fails_only_when_a_probe_failed() {
    let warning = Probe::warning(
        ProbeId::TlsCertificate,
        "certificate_expires_soon",
        "Renew.",
    );
    let skipped = Probe::skipped(ProbeId::GithubApp, "not_enabled", "Not enabled.");
    assert!(Report::new(vec![warning, skipped]).ready);
    let failed = Probe::failed(ProbeId::OidcDiscovery, "issuer_discovery_failed", "Fix.");
    assert!(!Report::new(vec![failed]).ready);
}

#[tokio::test]
async fn no_probe_output_or_log_line_contains_a_key_secret_or_token() {
    let key = private_key();
    let pem = String::from_utf8(key.clone()).unwrap();
    let secrets: Vec<&str> = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .chain([CLIENT_SECRET, INSTALLATION_TOKEN])
        .collect();
    assert!(secrets.len() > 3);

    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let output = async {
        let (_issuer, base) = issuer(Issuer::Healthy {
            acr: Some(&[REQUIRED_ACR]),
        })
        .await;
        let (_github, transport) = github(Installation::healthy()).await;
        let credentials = credentials(&key);
        let mut probes = oidc::probes(&Setup::Disabled).await;
        let (discovery, provider) = oidc::discovery(oidc_config(&base)).await;
        probes.push(discovery);
        probes.push(oidc::acr(&provider.unwrap()));
        probes.push(github::app(&transport, &credentials, Some(&REPOSITORY)).await);
        let (_failing_github, failing) = github(Installation {
            mint: StatusCode::UNAUTHORIZED,
            ..Installation::healthy()
        })
        .await;
        probes.push(github::app(&failing, &credentials, Some(&REPOSITORY)).await);
        serde_json::to_string(&Report::new(probes)).unwrap()
    }
    .with_subscriber(subscriber)
    .await;
    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    for secret in secrets {
        assert!(!output.contains(secret), "probe output leaked a secret");
        assert!(!logs.contains(secret), "a log line leaked a secret");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_operator_probe_needs_an_operator_who_can_sign_in_at_the_configured_issuer() {
    let pool = scratch_pool().await;
    let only_reviewer = workspace_with(&pool, "reviewer").await;
    let operator = workspace_with(&pool, "operator").await;
    let issuer = "https://issuer.example";

    let probe = database::active_operator(Some(&pool), Some(&only_reviewer), None, false).await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Failed,
        "no_active_operator",
    );
    let probe = database::active_operator(Some(&pool), Some(&operator), None, false).await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Ok,
        "operator_present",
    );
    let probe = database::active_operator(Some(&pool), Some(&operator), Some(issuer), false).await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Failed,
        "operator_not_linked",
    );

    sqlx::query("INSERT INTO oidc_identities (workspace_id, issuer, subject, member_id) VALUES ($1, $2, 'subject', 'person')")
        .bind(&operator)
        .bind(issuer)
        .execute(&pool)
        .await
        .unwrap();
    let probe = database::active_operator(Some(&pool), Some(&operator), Some(issuer), false).await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Ok,
        "operator_present",
    );
    let probe = database::active_operator(
        Some(&pool),
        Some(&operator),
        Some("https://other.example"),
        false,
    )
    .await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Failed,
        "operator_not_linked",
    );
    let probe =
        database::active_operator(Some(&pool), Some(&only_reviewer), Some(issuer), false).await;
    assert_probe(
        &probe,
        ProbeId::ActiveOperator,
        Status::Failed,
        "no_active_operator",
    );
    let probe = database::clock_skew(Some(&pool), Threshold::Unset).await;
    assert_probe(&probe, ProbeId::ClockSkew, Status::Ok, "clock_in_sync");
    assert!(probe.clock_skew_seconds.is_some());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_connector_workspace_must_exist_and_other_workspaces_stay_out_of_a_scoped_report() {
    let pool = scratch_pool().await;
    let existing = workspace_with(&pool, "operator").await;
    let missing = crate::access::random_token().unwrap();
    let target = |workspace: &str| Target {
        origin: "http://127.0.0.1:3000".to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github: ConnectorSetup::Disabled,
        google: ConnectorSetup::Disabled,
        google_cloud: ConnectorSetup::Disabled,
        aws: Ok(None),
        prowler_workspace: Setup::Ready(workspace.to_owned()),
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
        azure_devops: ConnectorSetup::Disabled,
        bitbucket: ConnectorSetup::Disabled,
        gitlab: ConnectorSetup::Disabled,
        crowdstrike_falcon: ConnectorSetup::Disabled,
        microsoft_defender_endpoint: ConnectorSetup::Disabled,
        datadog: ConnectorSetup::Disabled,
        knowbe4: ConnectorSetup::Disabled,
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

    let probes =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Installation).await;
    assert_probe(
        &probes[0],
        ProbeId::ProwlerWorkspace,
        Status::Ok,
        "workspace_exists",
    );
    let probes =
        database::connector_workspaces(Some(&pool), &target(&missing), Scope::Installation).await;
    assert_probe(
        &probes[0],
        ProbeId::ProwlerWorkspace,
        Status::Failed,
        "workspace_missing",
    );
    let probes =
        database::connector_workspaces(Some(&pool), &target(&existing), Scope::Workspace(&missing))
            .await;
    assert!(
        probes.is_empty(),
        "another workspace's connector is not described"
    );
    let probes = database::connector_workspaces(
        Some(&pool),
        &target(&existing),
        Scope::Workspace(&existing),
    )
    .await;
    assert_eq!(probes.len(), 1);

    let report = run(&target(&existing), Some(&pool), Scope::Workspace(&existing)).await;
    let ids: Vec<_> = report.probes.iter().map(|probe| probe.id).collect();
    assert_eq!(
        ids,
        [
            ProbeId::OidcDiscovery,
            ProbeId::OidcAcr,
            ProbeId::TlsCertificate,
            ProbeId::GithubApp,
            ProbeId::GoogleClient,
            ProbeId::GoogleCloud,
            ProbeId::AzureConnection,
            ProbeId::AwsAccount,
            ProbeId::EntraConnection,
            ProbeId::OktaConnection,
            ProbeId::RipplingConnection,
            ProbeId::JumpcloudConnection,
            ProbeId::SupabaseConnection,
            ProbeId::VercelConnection,
            ProbeId::CloudflareConnection,
            ProbeId::NetlifyConnection,
            ProbeId::HerokuConnection,
            ProbeId::RenderConnection,
            ProbeId::DigitaloceanConnection,
            ProbeId::MongodbAtlasConnection,
            ProbeId::IntuneConnection,
            ProbeId::JamfProConnection,
            ProbeId::KandjiConnection,
            ProbeId::FleetConnection,
            ProbeId::AzureDevopsConnection,
            ProbeId::BitbucketConnection,
            ProbeId::GitlabConnection,
            ProbeId::CrowdstrikeFalconConnection,
            ProbeId::MicrosoftDefenderEndpointConnection,
            ProbeId::DatadogConnection,
            ProbeId::Knowbe4Connection,
            ProbeId::OnepasswordConnection,
            ProbeId::PagerdutyConnection,
            ProbeId::BamboohrConnection,
            ProbeId::DeelConnection,
            ProbeId::JiraConnection,
            ProbeId::LinearConnection,
            ProbeId::SnykConnection,
            ProbeId::SophosCentralConnection,
            ProbeId::SnowflakeConnection,
            ProbeId::TenableVmConnection,
            ProbeId::QualysVmdrConnection,
            ProbeId::ProwlerWorkspace,
            ProbeId::EvidenceDirectory,
            ProbeId::ClockSkew,
            ProbeId::ActiveOperator,
        ]
    );
    assert!(report.ready);
}

#[test]
fn the_aws_probe_names_why_the_connector_was_refused() {
    use crate::aws_connector::ConfigError;

    let sign_in = super::super::aws::refusal(ConfigError::SignInRequired);
    assert_eq!(
        (sign_in.status, sign_in.code),
        (Status::Failed, "shared_sign_in_required")
    );
    let demo = super::super::aws::refusal(ConfigError::PublicDemo);
    assert_eq!((demo.status, demo.code), (Status::Failed, "public_demo"));
    for (setting, code) in [
        ("OPEN_COMPLIANCE_AWS_WORKSPACE", "workspace_invalid"),
        ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", "account_id_invalid"),
        ("OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID", "access_key_invalid"),
        (
            "OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE",
            "access_key_invalid",
        ),
        ("OPEN_COMPLIANCE_AWS_ROLE_ARN", "role_invalid"),
        ("OPEN_COMPLIANCE_AWS_EXTERNAL_ID", "role_invalid"),
        ("OPEN_COMPLIANCE_AWS_REGIONS", "regions_invalid"),
        (
            "OPEN_COMPLIANCE_AWS_PASSWORD_MAX_AGE_DAYS",
            "password_standard_invalid",
        ),
    ] {
        let invalid = super::super::aws::refusal(ConfigError::Invalid(setting));
        assert_eq!((invalid.status, invalid.code), (Status::Failed, code));
        let hint = invalid.hint.unwrap();
        let named = if setting.starts_with("OPEN_COMPLIANCE_AWS_PASSWORD_") {
            "OPEN_COMPLIANCE_AWS_PASSWORD_*"
        } else {
            setting
        };
        assert!(hint.contains(named), "{setting}: {hint}");
        if code == "role_invalid" {
            assert!(hint.contains("2 to 1224 characters"), "{setting}: {hint}");
        }
    }
}

#[tokio::test]
async fn a_refused_google_workspace_setting_is_named_in_the_setup_check() {
    let policy =
        crate::access::AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let settings = [
        ("OPEN_COMPLIANCE_GOOGLE_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_GOOGLE_CUSTOMER", "my_customer"),
        (
            "OPEN_COMPLIANCE_GOOGLE_CLIENT_ID",
            "client.apps.googleusercontent.com",
        ),
        (
            "OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE",
            "/run/secrets/google",
        ),
    ];
    let read = |key: &str| {
        settings
            .iter()
            .find(|(candidate, _)| *candidate == key)
            .map(|(_, value)| (*value).to_owned())
    };
    let setup = google::load_with(&policy, true, &read);
    let [probe] = google::probes(&setup, Scope::Workspace("northwind"), false)
        .await
        .try_into()
        .unwrap();
    assert_probe(
        &probe,
        ProbeId::GoogleClient,
        Status::Failed,
        "customer_invalid",
    );
    assert!(
        probe
            .hint
            .unwrap()
            .contains("OPEN_COMPLIANCE_GOOGLE_CUSTOMER"),
        "{probe:?}"
    );
    let [other] = google::probes(&setup, Scope::Workspace("contoso"), false)
        .await
        .try_into()
        .unwrap();
    assert_probe(
        &other,
        ProbeId::GoogleClient,
        Status::Skipped,
        "not_enabled",
    );

    let unshared = google::load_with(&policy, false, &read);
    let [probe] = google::probes(&unshared, Scope::Installation, false)
        .await
        .try_into()
        .unwrap();
    assert_probe(
        &probe,
        ProbeId::GoogleClient,
        Status::Failed,
        "shared_sign_in_required",
    );
}

#[tokio::test]
async fn a_refused_github_azure_or_google_cloud_setting_fails_the_report_with_its_own_reason() {
    let policy =
        crate::access::AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let github_settings = [
        ("OPEN_COMPLIANCE_GITHUB_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_GITHUB_APP_ID", "not-a-number"),
        ("OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID", "42"),
        (
            "OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE",
            "/run/secrets/github",
        ),
    ];
    let azure_settings = [
        ("OPEN_COMPLIANCE_AZURE_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_AZURE_TENANT_ID", "not-a-guid"),
    ];
    let google_cloud_settings = [
        ("OPEN_COMPLIANCE_GCP_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_GCP_PROJECTS", "northwind-ops"),
        ("OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT", "not-an-email"),
    ];
    let github = github::load_with(&policy, true, &lookup(&github_settings));
    let azure = azure::load_with(&policy, true, lookup(&azure_settings));
    let google_cloud = google_cloud::load_with(&policy, true, lookup(&google_cloud_settings));
    let scope = Scope::Workspace("northwind");
    let mut probes = github::probes(&github, None, scope, false).await;
    probes.extend(azure::probes(&azure, scope, false).await);
    probes.extend(google_cloud::probes(&google_cloud, scope, false).await);
    let reasons: Vec<_> = probes
        .iter()
        .map(|probe| (probe.id, probe.status, probe.code))
        .collect();
    assert_eq!(
        reasons,
        [
            (ProbeId::GithubApp, Status::Failed, "app_id_invalid"),
            (ProbeId::AzureConnection, Status::Failed, "tenant_invalid"),
            (
                ProbeId::GoogleCloud,
                Status::Failed,
                "credential_source_invalid"
            ),
        ]
    );
    for (probe, setting) in probes.iter().zip([
        "OPEN_COMPLIANCE_GITHUB_APP_ID",
        "OPEN_COMPLIANCE_AZURE_TENANT_ID",
        "OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT",
    ]) {
        assert!(probe.hint.unwrap().contains(setting), "{probe:?}");
    }
    assert!(
        !Report::new(probes).ready,
        "a refused connector must keep the report from being ready"
    );

    let other = Scope::Workspace("contoso");
    let mut hidden = github::probes(&github, None, other, false).await;
    hidden.extend(azure::probes(&azure, other, false).await);
    hidden.extend(google_cloud::probes(&google_cloud, other, false).await);
    assert!(
        hidden
            .iter()
            .all(|probe| (probe.status, probe.code) == (Status::Skipped, "not_enabled")),
        "{hidden:?}"
    );
    assert!(Report::new(hidden).ready);
}

#[test]
fn a_passing_azure_check_says_which_credential_source_signs_in() {
    use crate::azure::auth::CredentialSource;
    let hints: Vec<&str> = [
        CredentialSource::ClientSecret,
        CredentialSource::ClientCertificate,
        CredentialSource::AzureCli,
    ]
    .into_iter()
    .map(|source| {
        let probe = super::super::azure::verified(source);
        assert_eq!(probe.status, Status::Ok);
        probe
            .hint
            .expect("a passing check names its credential source")
    })
    .collect();
    assert!(hints[0] != hints[1] && hints[1] != hints[2] && hints[0] != hints[2]);
}

#[tokio::test]
async fn preview_sign_in_and_plain_http_hints_are_distinct_and_use_workspace_wording() {
    let oidc_probes = oidc::probes(&Setup::Disabled).await;
    assert_eq!(oidc_probes.len(), 2);
    assert_probe(
        &oidc_probes[0],
        ProbeId::OidcDiscovery,
        Status::Skipped,
        "preview_sign_in",
    );
    assert_probe(
        &oidc_probes[1],
        ProbeId::OidcAcr,
        Status::Skipped,
        "preview_sign_in",
    );
    let discovery_hint = oidc_probes[0].hint.expect("discovery hint");
    let acr_hint = oidc_probes[1].hint.expect("acr hint");
    assert_ne!(
        discovery_hint, acr_hint,
        "OidcDiscovery and OidcAcr must not repeat the exact same hint"
    );
    assert!(
        discovery_hint.contains("Shared workspaces"),
        "expected workspace wording: {discovery_hint}"
    );
    assert!(
        !discovery_hint.contains("Shared installs") && !acr_hint.contains("Shared installs"),
        "must not leak 'Shared installs'"
    );

    let tls_probe = tls::certificate_trusting(
        "http://example.test",
        Threshold::Unset,
        RootCertStore::empty(),
    )
    .await;
    assert_probe(
        &tls_probe,
        ProbeId::TlsCertificate,
        Status::Skipped,
        "origin_not_https",
    );
    let tls_hint = tls_probe.hint.expect("tls hint");
    assert!(
        tls_hint.contains("Shared workspaces"),
        "expected workspace wording: {tls_hint}"
    );
    assert!(
        !tls_hint.contains("Shared installs"),
        "must not leak 'Shared installs': {tls_hint}"
    );
}
