use open_compliance_core::canonical_json::hex_lower;
use std::{
    collections::HashMap,
    fs,
    process::Command,
    sync::{Arc, Mutex},
};

use axum::{
    extract::State,
    handler::Handler,
    http::{HeaderMap, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use open_compliance_audit::platform_migration::drata_snapshot::parse_drata_snapshot;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

#[derive(Clone)]
struct MockReply {
    status: StatusCode,
    content_type: &'static str,
    body: Vec<u8>,
}

impl MockReply {
    fn json(status: StatusCode, value: Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: serde_json::to_vec(&value).unwrap(),
        }
    }

    fn bytes(content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status: StatusCode::OK,
            content_type,
            body,
        }
    }
}

#[derive(Default)]
struct MockState {
    expected_token: String,
    routes: HashMap<String, MockReply>,
    hit_paths: Vec<String>,
}

async fn mock_handler(
    State(state): State<Arc<Mutex<MockState>>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| uri.path().to_owned());

    let reply = {
        let mut guard = state.lock().unwrap();
        guard.hit_paths.push(path_and_query.clone());

        if uri.path().starts_with("/signed-s3/") {
            guard.routes.get(&path_and_query).cloned()
        } else {
            let expected = format!("Bearer {}", guard.expected_token);
            let actual = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if actual != Some(expected.as_str()) {
                Some(MockReply::json(
                    StatusCode::UNAUTHORIZED,
                    json!({ "message": "Invalid API key" }),
                ))
            } else {
                guard
                    .routes
                    .get(&path_and_query)
                    .or_else(|| guard.routes.get(uri.path()))
                    .cloned()
            }
        }
    };

    let Some(reply) = reply else {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(json!({ "message": format!("unmocked path {path_and_query}") })),
        )
            .into_response();
    };

    let mut response = (reply.status, reply.body).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, reply.content_type.parse().unwrap());
    response
}

async fn start_mock_drata(secret_token: &str) -> (String, Arc<Mutex<MockState>>) {
    let state = Arc::new(Mutex::new(MockState {
        expected_token: secret_token.to_owned(),
        ..MockState::default()
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let base_api = format!("{origin}/public/v2");
    let app = mock_handler.with_state(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });

    let signed_path = "/signed-s3/q3.pdf?X-Amz-Signature=top-secret-amz-sig-binary-cli";
    let signed_url = format!("{origin}{signed_path}");

    {
        let mut guard = state.lock().unwrap();
        let routes = &mut guard.routes;
        routes.insert(
            "/public/v2/workspaces".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 101,
                        "name": "Northwind CLI Binary Workspace",
                        "primary": true
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/users".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 1,
                        "email": "priya@northwind.example",
                        "firstName": "Priya",
                        "lastName": "Shah"
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/frameworks".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({ "data": [], "pagination": { "nextCursor": null } }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/controls".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 501,
                        "code": "DCF-1002",
                        "name": "Quarterly access review",
                        "description": "Review production access quarterly."
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/evidence".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 701,
                        "name": "Q3 access review sign-off",
                        "createdAt": "2026-08-20T09:00:00Z"
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/evidence/701/artifacts".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 8001,
                        "artifactVersion": 1,
                        "artifactType": "S3_FILE",
                        "artifactName": "q3-access-review",
                        "extension": "pdf",
                        "filedAt": "2026-08-15T14:30:00Z",
                        "createdAt": "2026-08-20T09:00:00Z",
                        "source": signed_url
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            signed_path.to_owned(),
            MockReply::bytes(
                "application/pdf",
                b"%PDF-1.7\n% CLI binary test PDF\n".to_vec(),
            ),
        );
        routes.insert(
            "/public/v2/policies".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({ "data": [], "pagination": { "nextCursor": null } }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/monitoring-tests".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({ "data": [], "pagination": { "nextCursor": null } }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/audits".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({ "data": [], "pagination": { "nextCursor": null } }),
            ),
        );
    }

    (base_api, state)
}

async fn run_fetch_drata_cli(
    args: Vec<String>,
    envs: Vec<(String, String)>,
) -> (i32, String, String) {
    tokio::task::spawn_blocking(move || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_open-compliance-api"));
        command
            .arg("fetch-drata-snapshot")
            .args(&args)
            .env_clear()
            .envs(envs);
        let output = command.output().unwrap();
        (
            output.status.code().unwrap(),
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drata_cli_help_and_invalid_flag_combinations() {
    for flag in ["--help", "-h"] {
        let (code, stdout, stderr) = run_fetch_drata_cli(vec![flag.to_owned()], vec![]).await;
        assert_eq!(code, 0, "{flag} must exit 0; stderr: {stderr}");
        assert!(
            stdout.contains("usage: open-compliance-api fetch-drata-snapshot"),
            "{flag} must write usage to stdout; got: {stdout}"
        );
        assert!(
            stderr.is_empty(),
            "{flag} must not write to stderr; got: {stderr}"
        );
    }

    for invalid_args in [
        vec!["--unknown-flag".to_owned()],
        vec!["--region".to_owned(), "mars".to_owned()],
        vec!["--workspace-id".to_owned(), "not-a-number".to_owned()],
        vec![],
        vec![
            "--region".to_owned(),
            "us".to_owned(),
            "--base-url".to_owned(),
            "http://127.0.0.1:9/public/v2".to_owned(),
            "--output".to_owned(),
            "/tmp/unused.tar.gz".to_owned(),
        ],
    ] {
        let (code, stdout, stderr) = run_fetch_drata_cli(invalid_args.clone(), vec![]).await;
        assert_eq!(
            code, 1,
            "expected exit 1 for {invalid_args:?}; stdout: {stdout}"
        );
        assert!(
            stdout.is_empty(),
            "expected empty stdout on error for {invalid_args:?}; got: {stdout}"
        );
        assert!(
            !stderr.is_empty(),
            "expected diagnostic on stderr for {invalid_args:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drata_cli_end_to_end_auth_no_artifacts_permissions_symlink_and_secret_redaction() {
    let secret = "drata_secret_binary_cli_token_never_leak";
    let (base_api, state) = start_mock_drata(secret).await;
    let dir = tempfile::tempdir().unwrap();
    let token_file = dir.path().join("token.txt");
    fs::write(&token_file, format!("{secret}\n")).unwrap();

    // 1. `--token-file` auth writes `0600` `.tar.gz` and prints JSON summary to stdout.
    let out_file = dir.path().join("snapshot.tar.gz");
    let (code, stdout, stderr) = run_fetch_drata_cli(
        vec![
            "--base-url".to_owned(),
            base_api.clone(),
            "--output".to_owned(),
            out_file.display().to_string(),
            "--token-file".to_owned(),
            token_file.display().to_string(),
        ],
        vec![],
    )
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(
        stdout.lines().count(),
        1,
        "expected one JSON line: {stdout}"
    );

    let file_bytes = fs::read(&out_file).unwrap();
    let expected_digest = format!("sha256:{}", hex_lower(Sha256::digest(&file_bytes)));
    let summary: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(summary["sourcePlatform"], "drata");
    assert_eq!(summary["workspaceId"], "101");
    assert_eq!(summary["workspaceName"], "Northwind CLI Binary Workspace");
    assert_eq!(summary["outputPath"], out_file.display().to_string());
    assert_eq!(summary["archiveDigest"], expected_digest);
    assert_eq!(summary["bytes"], file_bytes.len());
    assert_eq!(summary["controls"], 1);
    assert_eq!(summary["evidence"], 1);
    assert_eq!(summary["bundledFiles"], 1);
    assert_eq!(summary["skippedOversizedArtifacts"], 0);

    let parsed = parse_drata_snapshot(&file_bytes).unwrap();
    assert_eq!(parsed.bundled_files.len(), 1);

    // 2. `DRATA_API_TOKEN` + `--no-artifacts` skips S3 download and tightens `0644` -> `0600`.
    let env_out = dir.path().join("env-no-artifacts.tar.gz");
    fs::write(&env_out, b"existing-loose-file").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::symlink_metadata(&out_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        fs::set_permissions(&env_out, fs::Permissions::from_mode(0o644)).unwrap();
    }
    state.lock().unwrap().hit_paths.clear();

    let (env_code, env_stdout, env_stderr) = run_fetch_drata_cli(
        vec![
            "--base-url".to_owned(),
            base_api.clone(),
            "--output".to_owned(),
            env_out.display().to_string(),
            "--no-artifacts".to_owned(),
        ],
        vec![("DRATA_API_TOKEN".to_owned(), secret.to_owned())],
    )
    .await;
    assert_eq!(env_code, 0, "stderr: {env_stderr}");
    assert!(env_stderr.is_empty());
    let env_summary: Value = serde_json::from_str(env_stdout.trim()).unwrap();
    assert_eq!(env_summary["bundledFiles"], 0);
    assert!(
        !state
            .lock()
            .unwrap()
            .hit_paths
            .iter()
            .any(|p| p.starts_with("/signed-s3/")),
        "--no-artifacts must not fetch signed S3 URLs"
    );
    let parsed_env = parse_drata_snapshot(&fs::read(&env_out).unwrap()).unwrap();
    assert!(parsed_env.bundled_files.is_empty());

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        assert_eq!(
            fs::symlink_metadata(&env_out).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // 3. Symlink at `--output` must be replaced atomically without modifying symlink target.
        let victim = dir.path().join("victim.txt");
        fs::write(&victim, b"sensitive-victim-contents").unwrap();
        let link_out = dir.path().join("link-output.tar.gz");
        symlink(&victim, &link_out).unwrap();
        let (link_code, _, link_stderr) = run_fetch_drata_cli(
            vec![
                "--base-url".to_owned(),
                base_api.clone(),
                "--output".to_owned(),
                link_out.display().to_string(),
                "--token-file".to_owned(),
                token_file.display().to_string(),
            ],
            vec![],
        )
        .await;
        assert_eq!(link_code, 0, "stderr: {link_stderr}");
        assert_eq!(fs::read(&victim).unwrap(), b"sensitive-victim-contents");
        let link_meta = fs::symlink_metadata(&link_out).unwrap();
        assert!(link_meta.file_type().is_file());
        assert!(!link_meta.file_type().is_symlink());
        assert_eq!(link_meta.permissions().mode() & 0o777, 0o600);
    }

    // 4. `--region` combined with `--base-url` must fail even when valid token/output are given.
    let conflict_out = dir.path().join("region-conflict.tar.gz");
    let (conflict_code, conflict_stdout, conflict_stderr) = run_fetch_drata_cli(
        vec![
            "--region".to_owned(),
            "eu".to_owned(),
            "--base-url".to_owned(),
            base_api.clone(),
            "--output".to_owned(),
            conflict_out.display().to_string(),
            "--token-file".to_owned(),
            token_file.display().to_string(),
        ],
        vec![],
    )
    .await;
    assert_eq!(conflict_code, 1);
    assert!(conflict_stdout.is_empty());
    assert!(!conflict_stderr.is_empty());
    assert!(!conflict_out.exists());

    // 5. Secret-free error output (wrong env token, wrong file token, illegal header-char token).
    let wrong_env_secret = "drata_secret_wrong_env_value_999";
    let (err_code, err_stdout, err_stderr) = run_fetch_drata_cli(
        vec![
            "--base-url".to_owned(),
            base_api.clone(),
            "--output".to_owned(),
            dir.path().join("fail-env.tar.gz").display().to_string(),
        ],
        vec![("DRATA_API_TOKEN".to_owned(), wrong_env_secret.to_owned())],
    )
    .await;
    assert_eq!(err_code, 1);
    assert!(err_stdout.is_empty());
    assert!(!err_stderr.contains(wrong_env_secret));

    let bad_char_token_file = dir.path().join("bad-token.txt");
    let bad_char_secret = "drata_secret_control_char_\x07_999";
    fs::write(&bad_char_token_file, bad_char_secret).unwrap();
    let (bad_code, bad_stdout, bad_stderr) = run_fetch_drata_cli(
        vec![
            "--base-url".to_owned(),
            base_api.clone(),
            "--output".to_owned(),
            dir.path().join("fail-bad.tar.gz").display().to_string(),
            "--token-file".to_owned(),
            bad_char_token_file.display().to_string(),
        ],
        vec![],
    )
    .await;
    assert_eq!(bad_code, 1);
    assert!(bad_stdout.is_empty());
    assert!(!bad_stderr.contains("drata_secret_control_char_"));

    // 6. Write error (output path is an existing directory) cleans up any temporary file.
    let err_parent = tempfile::tempdir().unwrap();
    let existing_dir = err_parent.path().join("already-a-dir");
    fs::create_dir(&existing_dir).unwrap();
    let (dir_code, dir_stdout, dir_stderr) = run_fetch_drata_cli(
        vec![
            "--base-url".to_owned(),
            base_api,
            "--output".to_owned(),
            existing_dir.display().to_string(),
            "--token-file".to_owned(),
            token_file.display().to_string(),
        ],
        vec![],
    )
    .await;
    assert_eq!(dir_code, 1);
    assert!(dir_stdout.is_empty());
    assert!(!dir_stderr.is_empty());
    let leftover_entries: Vec<_> = fs::read_dir(err_parent.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(leftover_entries, vec!["already-a-dir".to_owned()]);

    automation_cli_does_not_replay_bearer_credentials();
}

// A redirect, even to the same origin, must never replay the token.
fn automation_cli_does_not_replay_bearer_credentials() {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        time::Duration,
    };

    // Cargo exposes CARGO_BIN_EXE only within the binary's own package. Locate
    // the sibling executable before starting the network deadline.
    let build = Command::new(env!("CARGO"))
        .args([
            "build",
            "--locked",
            "--offline",
            "-p",
            "oc",
            "--message-format=json",
        ])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let executable = String::from_utf8(build.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|item| item["target"]["name"] == "oc" && item["executable"].is_string())
        .expect("Cargo emitted the oc executable");
    let executable = executable["executable"].as_str().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let secret = format!("synthetic-{}", std::process::id());
    listener.set_nonblocking(true).unwrap();
    // A limited page must be retried with the same cursor and bearer, without
    // exposing the credential in a reflected record or error.
    for (case, expected) in [
        ("redirect", 1),
        ("recover", 3),
        ("exhaust", 4),
        ("malformed", 2),
    ] {
        let mut child = Command::new(executable)
            .env("OPEN_COMPLIANCE_URL", &origin)
            .env("OPEN_COMPLIANCE_API_TOKEN", &secret)
            .args(["list", "controls", "--all"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        let mut requests = 0;
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while child.try_wait().unwrap().is_none() {
            assert!(std::time::Instant::now() < deadline);
            let (mut stream, _) = match listener.accept() {
                Ok(connection) => connection,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(e) => panic!("{e}"),
            };
            requests += 1;
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let headers = BufReader::new(&stream)
                .lines()
                .map(Result::unwrap)
                .take_while(|line| !line.is_empty())
                .collect::<Vec<_>>();
            let suffix = if requests == 1 { "" } else { "&after=42" };
            assert_eq!(
                headers[0],
                format!("GET /api/v1/records?kind=controls{suffix} HTTP/1.1")
            );
            assert!(headers.iter().any(|line| {
                line.eq_ignore_ascii_case(&format!("authorization: Bearer {secret}"))
            }));
            let (status, body) = match (case, requests) {
                ("redirect", 1) => (
                    "307 Temporary Redirect\r\nLocation: /other",
                    serde_json::json!({"error":"redirect","message":secret}),
                ),
                (_, 1) => (
                    "200 OK",
                    serde_json::json!({"controls":[{"id":"42","title":secret}],"nextBefore":"42"}),
                ),
                ("recover", 3) => (
                    "200 OK",
                    serde_json::json!({"controls":[{"id":"41"}],"nextBefore":null}),
                ),
                ("malformed", 2) => ("200 OK", serde_json::json!([])),
                ("recover" | "exhaust", 2..=4) => (
                    "429 Too Many Requests\r\nRetry-After: 0",
                    serde_json::json!({"error":"bad\u{9b}code","message":format!("wait\u{7f}\u{9b}{secret}")}),
                ),
                _ => panic!("unexpected request"),
            };
            let body = body.to_string();
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert_eq!(requests, expected);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!stderr.contains(&secret));
        assert!(!String::from_utf8_lossy(&output.stdout).contains(&secret));
        if case == "recover" {
            assert!(output.status.success());
            assert!(stderr.is_empty());
            let result: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                result["controls"],
                serde_json::json!([{"id":"42","title":"[REDACTED]"},{"id":"41"}])
            );
        } else {
            assert!(!output.status.success());
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            if case != "redirect" {
                assert!(stderr.contains("--after 42"));
            }
            if case == "exhaust" {
                let error: Value = serde_json::from_str(stderr.lines().next().unwrap()).unwrap();
                assert_eq!(error["error"], "http_error");
                assert_eq!(error["message"], "wait[REDACTED]");
            }
        }
    }

    // The automation client sends Office formats to the server for its validation.
    let files = tempfile::tempdir().unwrap();
    for (extension, media) in [
        (
            "docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ),
        (
            "pptx",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        ),
        (
            "xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ),
    ] {
        let file = files.path().join(format!("evidence.{extension}"));
        fs::write(&file, b"synthetic bytes checked by the server").unwrap();
        let mut child = Command::new(executable)
            .env("OPEN_COMPLIANCE_URL", &origin)
            .env("OPEN_COMPLIANCE_API_TOKEN", &secret)
            .args([
                "upload",
                "controls",
                "1",
                file.to_str().unwrap(),
                "2026-10-01",
                "Evidence",
                "office-test",
                "internal",
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let (mut stream, _) = loop {
            assert!(
                std::time::Instant::now() < deadline,
                "{extension} request timed out"
            );
            assert!(
                child.try_wait().unwrap().is_none(),
                "{extension} was refused before sending"
            );
            match listener.accept() {
                Ok(connection) => break connection,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => panic!("{e}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let headers = BufReader::new(&stream)
            .lines()
            .map(Result::unwrap)
            .take_while(|line| !line.is_empty())
            .collect::<Vec<_>>();
        assert!(
            headers
                .iter()
                .any(|line| line.eq_ignore_ascii_case(&format!("content-type: {media}"))),
            "{extension}: unexpected media type"
        );
        write!(
            stream,
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stderr).contains(&secret));
    }
}
