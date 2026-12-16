//! A redirect, even to the same origin, must never replay the token or the upload.
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    process::Command,
    time::Duration,
};

#[test]
fn automation_cli_does_not_replay_bearer_credentials() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let secret = format!("synthetic-{}", std::process::id());
    let mut child = Command::new(env!("CARGO_BIN_EXE_oc"))
        .env("OPEN_COMPLIANCE_URL", &origin)
        .env("OPEN_COMPLIANCE_API_TOKEN", &secret)
        .args(["--json", "list", "controls"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    listener.set_nonblocking(true).unwrap();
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
        assert_eq!(headers[0], "GET /api/v1/records?kind=controls HTTP/1.1");
        assert!(
            headers.iter().any(|line| {
                line.eq_ignore_ascii_case(&format!("authorization: Bearer {secret}"))
            })
        );
        write!(
            stream,
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: /other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert_eq!(requests, 1);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains(&secret));
}
