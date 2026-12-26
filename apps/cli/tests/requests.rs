//! What the built `oc` command sends to a server and prints.

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    process::Command,
    time::Duration,
};

use serde_json::Value;

// A redirect, even to the same origin, must never replay the token.
#[test]
fn the_cli_does_not_replay_bearer_credentials() {
    let executable = env!("CARGO_BIN_EXE_oc");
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
            // Nothing listens there: a request to this machine never goes through a proxy.
            .env("http_proxy", "http://127.0.0.1:9")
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
            // On macOS an accepted connection is non-blocking like its listener.
            stream.set_nonblocking(false).unwrap();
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
                    serde_json::json!({"error":"bad\u{9b}code","message":format!("wait\u{7f}\u{9b}{secret}"),"field":"treatment.strategy","problem":secret}),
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
                assert_eq!(error["field"], "treatment.strategy");
                assert_eq!(error["problem"], Value::Null);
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
        // On macOS an accepted connection is non-blocking like its listener.
        stream.set_nonblocking(false).unwrap();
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
