//! What the built `oc` command sends to a server, prints and says about a plan.

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::Command,
    time::Duration,
};

use serde_json::Value;

// A redirect, even to the same origin, must never replay the token, and a plan that leaves
// something open must never read as in order.
#[test]
fn the_cli_keeps_secrets_and_never_passes_what_a_plan_leaves_open() {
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
    a_plan_is_judged_without_a_token(executable, &secret);
    listener.set_nonblocking(false).unwrap();
    only_what_the_server_approved_passes(executable, &listener, &origin, &secret);
}

/// Runs `oc check plan` on `plan` with no server and no token: the exit status and the findings.
fn check_plan(executable: &str, plan: &Value, options: &[&str]) -> (i32, Value) {
    let mut child = Command::new(executable)
        .env_remove("OPEN_COMPLIANCE_URL")
        .env_remove("OPEN_COMPLIANCE_API_TOKEN")
        .args(["--json", "check", "plan", "-"])
        .args(options)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(plan.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap_or_default(),
    )
}

fn a_plan_is_judged_without_a_token(executable: &str, secret: &str) {
    let folder = tempfile::tempdir().unwrap();
    let source = folder.path().to_str().unwrap();
    // The plan says the same of both ways to write the bucket, only the text tells them apart.
    let write_code = |bucket: &str| {
        fs::write(
            folder.path().join("main.tf"),
            format!(
                r#"
                resource "aws_db_instance" "main" {{
                  publicly_accessible = terraform_data.late.output
                }}
                resource "aws_s3_bucket" "logs" {{}}
                resource "aws_s3_bucket_policy" "logs" {{ bucket = aws_s3_bucket.logs.id }}
                module "guard" {{
                  source = "./guard"
                  bucket = {bucket} # the bucket to guard
                }}
                "#
            ),
        )
        .unwrap();
    };
    fs::create_dir(folder.path().join("guard")).unwrap();
    fs::write(
        folder.path().join("guard/main.tf"),
        r#"resource "aws_s3_bucket_public_access_block" "this" { bucket = var.bucket }"#,
    )
    .unwrap();
    let resource = |module: &str, kind: &str, name: &str, after: Value, unknown: Value| {
        serde_json::json!({
            "address": format!("{module}{}{kind}.{name}", if module.is_empty() { "" } else { "." }),
            "module_address": module, "mode": "managed", "type": kind, "name": name,
            "change": {
                "actions": ["create"], "after": after, "after_unknown": unknown,
                "after_sensitive": {"password": true},
            },
        })
    };
    let code = |kind: &str, name: &str, expressions: Value| {
        serde_json::json!({
            "mode": "managed", "type": kind, "name": name, "expressions": expressions,
            "provider_config_key": "aws",
        })
    };
    let none = || serde_json::json!({});
    let database = |setting: Value, unknown: Value| {
        let mut after = serde_json::json!({
            "engine": "postgres", "password": secret, "publicly_accessible": false,
            "storage_encrypted": true, "backup_retention_period": 7,
        });
        after
            .as_object_mut()
            .unwrap()
            .extend(setting.as_object().unwrap().clone());
        resource("", "aws_db_instance", "main", after, unknown)
    };
    let everyone = r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject"}]}"#;
    let bucket_in_module = |restrict: Value, unknown: Value| {
        [
            resource(
                "",
                "aws_s3_bucket",
                "logs",
                serde_json::json!({}),
                serde_json::json!({"bucket": true}),
            ),
            resource(
                "",
                "aws_s3_bucket_policy",
                "logs",
                serde_json::json!({"policy": everyone}),
                serde_json::json!({"bucket": true}),
            ),
            // The block reaches its bucket only through a variable of the module.
            resource(
                "module.guard",
                "aws_s3_bucket_public_access_block",
                "this",
                serde_json::json!({"restrict_public_buckets": restrict}),
                unknown,
            ),
        ]
    };
    // AWS finds a bucket only in its own Region, so this block protects nothing.
    let mut other_region = bucket_in_module(true.into(), none());
    other_region[0]["change"]["after"]["region"] = "eu-central-1".into();
    other_region[2]["change"]["after"]["region"] = "us-east-2".into();
    // The running bucket still has the policy this plan makes private.
    let repaired = {
        let private = r#"{"Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:*"}]}"#;
        let state =
            |policy: &str| serde_json::json!({"id": "logs", "bucket": "logs", "policy": policy});
        let mut bucket = resource("", "aws_s3_bucket", "logs", state(everyone), Value::Null);
        bucket["change"]["actions"] = serde_json::json!(["no-op"]);
        bucket["change"]["before"] = state(everyone);
        let mut policy = resource(
            "",
            "aws_s3_bucket_policy",
            "logs",
            state(private),
            Value::Null,
        );
        policy["change"]["actions"] = serde_json::json!(["update"]);
        policy["change"]["before"] = state(everyone);
        [bucket, policy]
    };
    // A policy the code only lets go of stays on the running bucket.
    let mut let_go = repaired.clone();
    let_go[1]["change"]["actions"] = serde_json::json!(["forget"]);
    let_go[1]["change"]["after"] = Value::Null;
    let plan = |resources: &[Value]| {
        let bucket =
            serde_json::json!({"references": ["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"]});
        serde_json::json!({
            "format_version": "1.2", "complete": true, "errored": false, "planned_values": {},
            "resource_changes": resources,
            "configuration": {"root_module": {
                "resources": [
                    code("aws_db_instance", "main", serde_json::json!({
                        "publicly_accessible": {"references": ["terraform_data.late.output"]},
                    })),
                    code("aws_s3_bucket", "logs", serde_json::json!({})),
                    code("aws_s3_bucket_policy", "logs", serde_json::json!({"bucket": bucket})),
                ],
                "module_calls": {"guard": {
                    "source": "./guard",
                    "expressions": {"bucket": bucket},
                    "module": {"resources": [code("aws_s3_bucket_public_access_block", "this",
                        serde_json::json!({"bucket": {"references": ["var.bucket"]}, "restrict_public_buckets": {}}),
                    )]},
                }},
            }},
        })
    };
    let hidden = |name: &str| serde_json::json!({name: true});
    // Each plan with the counts of broken, undecided and in order, and the exit status.
    let plain = "aws_s3_bucket.logs.id";
    for (case, bucket, resources, counts, status) in [
        (
            "safe database",
            plain,
            vec![database(none(), none())],
            [0, 0, 3],
            0,
        ),
        (
            "public database",
            plain,
            vec![database(
                serde_json::json!({"publicly_accessible": true}),
                none(),
            )],
            [1, 0, 2],
            1,
        ),
        (
            "late value",
            plain,
            vec![database(
                serde_json::json!({"publicly_accessible": null}),
                hidden("publicly_accessible"),
            )],
            [0, 1, 2],
            0,
        ),
        (
            "blocked bucket",
            plain,
            bucket_in_module(true.into(), none()).to_vec(),
            [0, 0, 1],
            0,
        ),
        (
            "open bucket",
            plain,
            bucket_in_module(false.into(), none()).to_vec(),
            [1, 0, 0],
            1,
        ),
        (
            "late block",
            plain,
            bucket_in_module(Value::Null, hidden("restrict_public_buckets")).to_vec(),
            [0, 1, 0],
            0,
        ),
        (
            "block in another Region",
            plain,
            other_region.to_vec(),
            [0, 1, 0],
            0,
        ),
        (
            "block of another bucket",
            r#""${aws_s3_bucket.logs.id}-replica""#,
            bucket_in_module(true.into(), none()).to_vec(),
            [0, 1, 0],
            0,
        ),
        (
            "other services",
            plain,
            vec![
                resource(
                    "",
                    "aws_iam_policy",
                    "admin",
                    serde_json::json!({
                        "policy": r#"{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#,
                    }),
                    none(),
                ),
                resource(
                    "",
                    "aws_lambda_function_url",
                    "open",
                    serde_json::json!({"authorization_type": "NONE"}),
                    none(),
                ),
                resource(
                    "",
                    "aws_kms_key",
                    "late",
                    none(),
                    hidden("enable_key_rotation"),
                ),
                resource("", "aws_sqs_queue_policy", "late", none(), hidden("policy")),
                resource(
                    "",
                    "aws_efs_file_system",
                    "safe",
                    serde_json::json!({"encrypted": true}),
                    none(),
                ),
            ],
            [2, 2, 1],
            1,
        ),
        ("repaired bucket", plain, repaired.to_vec(), [0, 0, 1], 0),
        ("policy let go", plain, let_go.to_vec(), [0, 1, 0], 0),
    ] {
        write_code(bucket);
        let plan = plan(&resources);
        let (code, found) = check_plan(executable, &plan, &["--source", source]);
        let seen = ["broken", "undecided", "inOrder"].map(|count| found[count].as_u64().unwrap());
        assert_eq!((seen, code), (counts, status), "{case}");
        assert!(!found.to_string().contains(secret), "{case}");
        // The stricter switch fails on what could not be decided too.
        let strict = i32::from(counts[0] + counts[1] > 0);
        // Nor is one no test was asked about.
        let untested = check_plan(executable, &plan, &["--framework", "iso-iec-27701"]);
        assert_eq!(untested.0, 2, "{case}");
        assert_eq!(
            check_plan(executable, &plan, &["--strict", "--source", source]).0,
            strict,
            "{case}"
        );
        // A plan that covers only a part, or failed, is never a clean one. Older versions do not
        // write whether it is complete, but the code here holds more than each plan does.
        for (field, value) in [
            ("complete", Value::Bool(false)),
            ("complete", Value::Null),
            ("errored", Value::Bool(true)),
        ] {
            let mut partial = plan.clone();
            partial[field] = value;
            assert_eq!(
                check_plan(executable, &partial, &[]).0,
                2,
                "{case}, {field}"
            );
        }
    }
    // Of a policy that names a new resource the plan holds no text. The code says who it lets in,
    // and a value it does not spell out never reads as in order.
    let written = tempfile::tempdir().unwrap();
    let references = ["aws_sqs_queue.jobs.arn", "aws_sqs_queue.jobs"];
    let mut late = plan(&[resource(
        "",
        "aws_sqs_queue_policy",
        "jobs",
        none(),
        hidden("policy"),
    )]);
    late["configuration"] = serde_json::json!({"root_module": {"resources": [
        code("aws_sqs_queue", "jobs", none()),
        code("aws_sqs_queue_policy", "jobs", serde_json::json!({"policy": {"references": references}})),
    ]}});
    for (principal, result) in [
        (r#""*""#, "broken"),
        (r#"{ AWS = [aws_iam_role.app.arn] }"#, "inOrder"),
        ("{ AWS = local.callers }", "undecided"),
    ] {
        fs::write(
            written.path().join("main.tf"),
            format!(
                r#"
                resource "aws_sqs_queue" "jobs" {{}}
                resource "aws_sqs_queue_policy" "jobs" {{
                  policy = jsonencode({{
                    Statement = [{{
                      Effect    = "Allow" # who may send
                      Principal = {principal}
                      Action    = "sqs:SendMessage"
                      Resource  = aws_sqs_queue.jobs.arn
                    }}]
                  }})
                }}
                "#
            ),
        )
        .unwrap();
        let options = ["--source", written.path().to_str().unwrap()];
        let (_, found) = check_plan(executable, &late, &options);
        assert_eq!(found[result].as_u64(), Some(1), "{principal}");
    }
    // An exception lets a fault through until its last day, and the fault stays broken. Settings
    // that cannot be read are never taken for none.
    let public = plan(&[database(
        serde_json::json!({"publicly_accessible": true}),
        none(),
    )]);
    let today = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()).date_naive();
    let settings = folder.path().join("open-compliance.toml");
    for (owner, ends, times, status) in [
        ("owner", today, 1, 0),
        ("owner", today - chrono::Days::new(1), 1, 1),
        ("owner", today + chrono::Days::new(400), 1, 2),
        ("ownr", today, 1, 2),
        // Two for the same fault, where one would win unseen.
        ("owner", today, 2, 2),
    ] {
        let exception = format!(
            "[[exception]]\ntest = \"aws-rds-not-public\"\nresource = \"aws_db_instance.main\"\n\
             {owner} = \"Platform\"\nreason = \"Moves next week\"\nends = {ends}\n"
        );
        fs::write(&settings, exception.repeat(times)).unwrap();
        let (code, found) = check_plan(executable, &public, &["--source", source]);
        assert_eq!(code, status, "{owner} until {ends}");
        let broken = (status != 2).then_some(1);
        assert_eq!(found["broken"].as_u64(), broken, "{owner} until {ends}");
    }
    // A new file nearer to the plan does not switch off the one above it unnoticed.
    fs::write(&settings, "strict = true\n").unwrap();
    let near = folder.path().join("near");
    fs::create_dir_all(folder.path().join(".git")).unwrap();
    fs::create_dir(&near).unwrap();
    for (text, status) in [("", 2), ("root = true\n", 1)] {
        fs::write(near.join("open-compliance.toml"), text).unwrap();
        let options = ["--source", near.to_str().unwrap()];
        assert_eq!(check_plan(executable, &public, &options).0, status);
    }
    fs::remove_dir_all(near).unwrap();
    fs::remove_file(&settings).unwrap();
    // A name from code nobody has read yet can neither start a workflow command, in an answer or in
    // a refusal, nor put a link or a tag into the summary of a job.
    let mut named = database(serde_json::json!({"publicly_accessible": true}), none());
    named["address"] =
        "aws_db_instance.main[\"\n::error::%0A|</details>[a](https://x.example)\"]".into();
    let bracketed = named.clone();
    named["address"] = "\u{a0}::stop-commands::`##[error] a@x.example".into();
    let hostile = plan(&[named, bracketed]);
    let [summary, file] = ["summary.md", "plan.json"].map(|name| folder.path().join(name));
    fs::write(&file, hostile.to_string()).unwrap();
    let output = Command::new(executable)
        .args(["check", "plan", "--annotations", "--summary"])
        .args([&summary, &file])
        .output()
        .unwrap();
    let printed = String::from_utf8(output.stdout).unwrap();
    let commands = printed
        .lines()
        .filter(|line| line.trim_start().starts_with("::"));
    assert_eq!(commands.count(), 2, "{printed}");
    assert!(!printed.contains("##["), "{printed}");
    assert!(printed.contains("%250A"), "{printed}");
    let summary = fs::read_to_string(summary).unwrap();
    assert!(
        summary.contains("| ` aws_db_instance.main[\"::error::%0A\u{a6}</details>")
            && summary.contains("| `` \u{a0}::stop-commands::`##[error] a@x.example `` |"),
        "{summary}"
    );
    fs::write(&settings, "frameworks = [\"##[error]x\"]\n").unwrap();
    let output = Command::new(executable)
        .args(["check", "plan", "--source", source])
        .arg(&file)
        .output()
        .unwrap();
    let refused = String::from_utf8(output.stderr).unwrap();
    assert!(refused.contains("## [error]x"), "{refused}");
    fs::remove_file(settings).unwrap();
    // A fault from before the change stays broken, and `--only-new` lets it through. It does not
    // let through what the change makes worse.
    let days = |days: u8| serde_json::json!({"backup_retention_period": days});
    for (before, after, counts, status) in [
        (3, 3, [1, 0, 0], 0),
        (3, 2, [1, 1, 0], 1),
        (0, 8, [0, 0, 1], 0),
    ] {
        let mut now = database(days(after), none());
        now["change"]["actions"] = serde_json::json!(["update"]);
        now["change"]["before"] = database(days(before), none())["change"]["after"].clone();
        now["change"]["before_sensitive"] = serde_json::json!({"password": true});
        let plan = plan(&[now]);
        let (code, found) = check_plan(executable, &plan, &["--only-new", "--source", source]);
        let seen = ["broken", "brokenByThisChange", "repairedByThisChange"]
            .map(|count| found[count].as_u64().unwrap());
        assert_eq!((seen, code), (counts, status), "{before} to {after} days");
        assert!(!found.to_string().contains(secret));
        let (code, _) = check_plan(executable, &plan, &["--source", source]);
        assert_eq!(code, i32::from(counts[0] > 0), "{before} to {after} days");
    }
    // Following the advice can destroy what is running, a database with its data, so it says so.
    for (kind, setting, wrong, code) in [
        (
            "aws_db_instance",
            "storage_encrypted",
            false,
            "storage_encrypted = true",
        ),
        (
            "aws_neptune_cluster_instance",
            "publicly_accessible",
            true,
            "publicly_accessible = false",
        ),
    ] {
        let new = resource(
            "",
            kind,
            "main",
            serde_json::json!({setting: wrong}),
            none(),
        );
        let mut running = new.clone();
        running["change"]["actions"] = serde_json::json!(["update"]);
        running["change"]["before"] = new["change"]["after"].clone();
        for (database, warns) in [(new, false), (running, true)] {
            let (_, found) = check_plan(executable, &plan(&[database]), &["--source", source]);
            let findings = found["findings"].as_array().unwrap();
            let mut fixes = findings.iter().map(|finding| &finding["fix"]);
            let fix = fixes.find(|fix| fix["code"] == code).unwrap();
            let advice = fix["advice"].as_str().unwrap_or_default();
            assert_eq!(advice.contains("destroys"), warns, "{fix}");
        }
    }
    assert_eq!(
        check_plan(
            executable,
            &serde_json::json!({"format_version": "1.0"}),
            &[]
        )
        .0,
        2
    );
}

/// With `--server`, an exception approved for a running account covers that account's resource
/// alone, and an answer that is not whole stops the check.
fn only_what_the_server_approved_passes(
    executable: &str,
    listener: &TcpListener,
    origin: &str,
    secret: &str,
) {
    let file = tempfile::NamedTempFile::new().unwrap();
    let running = serde_json::json!({
        "arn": "arn:aws:rds:eu-central-1:111122223333:db:main", "identifier": "main",
        "engine": "postgres", "publicly_accessible": true, "storage_encrypted": true,
        "backup_retention_period": 7,
    });
    let plan = |actions: &[&str]| {
        serde_json::json!({
            "format_version": "1.2", "complete": true, "planned_values": {},
            "configuration": {"root_module": {"resources": []}},
            "resource_changes": [{
                "address": "aws_db_instance.main", "mode": "managed", "type": "aws_db_instance",
                "name": "main", "change": {
                    "actions": actions, "before": running, "after": running, "after_unknown": {},
                },
            }],
        })
    };
    // A server with two disks. The exception names the second one alone, which stays as it is.
    let server = |encrypted: bool, sizes: [u8; 2]| {
        let with = |size: u8| {
            serde_json::json!({
                "arn": "arn:aws:ec2:eu-central-1:111122223333:instance/i-1", "id": "i-1",
                "metadata_options": [{"http_tokens": "required"}],
                "root_block_device": [{"volume_id": "vol-1", "volume_size": size, "encrypted": encrypted}],
                "ebs_block_device": [{"volume_id": "vol-2", "device_name": "/dev/sdb", "encrypted": false}],
            })
        };
        let mut plan = plan(&["update"]);
        let resource = &mut plan["resource_changes"][0];
        resource["type"] = "aws_instance".into();
        resource["change"]["before"] = with(sizes[0]);
        resource["change"]["after"] = with(sizes[1]);
        plan
    };
    let name = "rds/eu-central-1/DB instance main (postgres)";
    let approved = |days: u8, account: &str, resources: &[&str]| {
        serde_json::json!({"backupDays": days, "exceptions": [{
            "id": "7", "test": "aws-rds-not-public", "account": account,
            "wholeTest": resources.is_empty(), "resources": resources,
            "expiresAt": "2999-01-01T00:00:00Z",
        }]})
    };
    let (here, there) = ("111122223333", "444455556666");
    let mut disk = approved(7, here, &["ebs-volume/eu-central-1/vol-2"]);
    disk["exceptions"][0]["test"] = "aws-ec2-ebs-volumes-encrypted".into();
    let mut partial = approved(7, here, &[]);
    let one = partial["exceptions"][0].as_object_mut().unwrap();
    one.remove("wholeTest");
    let (same, replaced) = (&["no-op"][..], &["delete", "create"][..]);
    for (plan, http, answer, status) in [
        (plan(same), "200 OK", approved(7, here, &[name]), 0),
        (plan(same), "200 OK", approved(7, here, &[]), 0),
        (plan(same), "200 OK", approved(7, there, &[name]), 1),
        (plan(same), "200 OK", approved(7, there, &[]), 1),
        (
            plan(same),
            "200 OK",
            approved(7, here, &["rds/eu-west-1/x"]),
            1,
        ),
        // The new one is not what somebody accepted.
        (plan(replaced), "200 OK", approved(7, here, &[name]), 1),
        (server(true, [10, 20]), "200 OK", disk.clone(), 1),
        (server(true, [10, 10]), "200 OK", disk.clone(), 0),
        (server(false, [10, 10]), "200 OK", disk.clone(), 1),
        (server(false, [10, 20]), "200 OK", disk, 1),
        // The workspace asks for longer backups than these.
        (plan(same), "200 OK", approved(14, here, &[name]), 1),
        (plan(same), "200 OK", partial, 2),
        (
            plan(same),
            "403 Forbidden",
            serde_json::json!({"message": secret}),
            2,
        ),
        (
            plan(same),
            "307 Temporary Redirect\r\nLocation: /other",
            approved(7, here, &[]),
            2,
        ),
    ] {
        fs::write(file.path(), plan.to_string()).unwrap();
        let child = Command::new(executable)
            .env("OPEN_COMPLIANCE_URL", origin)
            .env("OPEN_COMPLIANCE_API_TOKEN", secret)
            .args(["check", "plan", "--server"])
            .arg(file.path())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let headers: Vec<String> = BufReader::new(&stream)
            .lines()
            .map(Result::unwrap)
            .take_while(|line| !line.is_empty())
            .collect();
        assert_eq!(headers[0], "GET /api/v1/code-check-settings HTTP/1.1");
        let body = answer.to_string();
        write!(
            stream,
            "HTTP/1.1 {http}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let output = child.wait_with_output().unwrap();
        let printed = [output.stdout, output.stderr].map(|text| String::from_utf8(text).unwrap());
        assert_eq!(
            output.status.code(),
            Some(status),
            "{http} {body} {printed:?}"
        );
        assert!(!printed.concat().contains(secret));
    }

    // With `--report` the pull request's job sends the result and the address, nothing else of the
    // plan. An answer that did not arrive never ends as a clean check.
    let mut in_order = plan(same);
    in_order["resource_changes"][0]["change"]["before"]["publicly_accessible"] = false.into();
    in_order["resource_changes"][0]["change"]["after"]["publicly_accessible"] = false.into();
    for (plan, git_ref, http, status) in [
        (&in_order, "refs/pull/7/merge", Some("200 OK"), 0),
        (
            &in_order,
            "refs/pull/7/merge",
            Some("503 Service Unavailable"),
            2,
        ),
        (&plan(same), "refs/pull/7/merge", Some("200 OK"), 1),
        (&in_order, "refs/heads/main", None, 0),
    ] {
        fs::write(file.path(), plan.to_string()).unwrap();
        let child = Command::new(executable)
            .env("OPEN_COMPLIANCE_URL", origin)
            .env("OPEN_COMPLIANCE_API_TOKEN", secret)
            .env("GITHUB_SERVER_URL", "https://github.com")
            .env("GITHUB_REPOSITORY", "acme/infra")
            .env("GITHUB_RUN_ID", "20")
            .env("GITHUB_REF", git_ref)
            .args(["check", "plan", "--report", "production"])
            .arg(file.path())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(http) = http {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&stream);
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.trim().is_empty() {
                    break;
                }
                if let Some(value) = line.to_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let sent: Value = serde_json::from_slice(&body).unwrap();
            let failed = status == 1;
            let of = |test: &str, failed: bool| {
                serde_json::json!({
                    "test": test, "result": if failed { "failed" } else { "passed" },
                    "isNew": false, "isExcepted": false, "resourceCount": u8::from(failed),
                    "resources": if failed { vec!["aws_db_instance.main"] } else { vec![] },
                })
            };
            let results = [
                of("aws-rds-backups-enabled", false),
                of("aws-rds-encrypted", false),
                of("aws-rds-not-public", failed),
            ];
            let expected = serde_json::json!({
                "url": "https://github.com/acme/infra/pull/7", "plan": "production", "run": 20,
                "results": results,
            });
            assert_eq!(sent, expected);
            let body = r#"{"stored":true}"#;
            write!(
                stream,
                "HTTP/1.1 {http}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(status), "{http:?} {output:?}");
    }
}
