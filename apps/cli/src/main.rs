//! Scriptable client for the versioned API. Credentials never appear in argv.
use std::{
    env,
    fmt::Write as _,
    fs::File,
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
    time::Duration,
};

use reqwest::{Client, RequestBuilder, Response, header, redirect};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::{Host, Url};

mod check;
mod records;
mod table;

/// The release this command belongs to. A build from the source names none.
const VERSION: &str = match option_env!("OPEN_COMPLIANCE_VERSION") {
    Some(version) => version,
    None => "0.0.0",
};

type Result<T> = std::result::Result<T, &'static str>;

fn origin(raw: &str) -> Result<String> {
    let url = Url::parse(raw).map_err(|_| "url")?;
    let local = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain("localhost")) => true,
        _ => false,
    };
    if !(url.scheme() == "https" || local && url.scheme() == "http")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("url");
    }
    Ok(format!("{}/api/v1", url.origin().ascii_serialization()))
}

fn upload(client: &Client, api: &str, args: &[&str]) -> Result<RequestBuilder> {
    let [target, id, file, date, title, key, class, period @ ..] = args else {
        return Err("usage");
    };
    if !matches!(*target, "controls" | "evidence-requests")
        || !id.parse::<i64>().is_ok_and(|n| n > 0)
        || !(period.is_empty() || *target == "evidence-requests" && period.len() == 2)
    {
        return Err("usage");
    }
    let path = Path::new(file);
    let name = path.file_name().and_then(|n| n.to_str()).ok_or("input")?;
    let mime = match name
        .rsplit('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "pdf" => "application/pdf",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "txt" => "text/plain",
        "csv" => "text/csv",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        _ => return Err("file"),
    };
    let mut bytes = Vec::new();
    const MAX: u64 = 8 * 1024 * 1024;
    File::open(path)
        .map_err(|_| "input")?
        .take(MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "input")?;
    if bytes.is_empty() || bytes.len() as u64 > MAX {
        return Err("file");
    }
    let mut digest = String::from("sha256:");
    for byte in Sha256::digest(&bytes) {
        write!(digest, "{byte:02x}").expect("Formatting into a string cannot fail");
    }
    let mut request = client
        .post(format!("{api}/{target}/{id}/files"))
        .header("Idempotency-Key", *key)
        .header(header::CONTENT_TYPE, mime)
        .query(&[
            ("title", *title),
            ("fileName", name),
            ("sha256", &digest),
            ("classification", *class),
            ("evidenceOn", *date),
        ]);
    if let [from, to] = period {
        request = request.query(&[("coversFrom", from), ("coversTo", to)]);
    }
    Ok(request.body(bytes))
}

async fn save(mut response: Response, path: &Path) -> Result<Value> {
    if response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/zip")
    {
        return Err("response");
    }
    let mut output = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))
        .map_err(|_| "output")?;
    while let Some(chunk) = response.chunk().await.map_err(|_| "network")? {
        output.write_all(&chunk).map_err(|_| "output")?;
    }
    output.flush().map_err(|_| "output")?;
    let size = output.as_file().metadata().map_err(|_| "output")?.len();
    if size == 0 {
        return Err("response");
    }
    output.persist_noclobber(path).map_err(|_| "output")?;
    Ok(json!({"file":path,"bytes":size}))
}

fn input(file: &str, max: u64) -> Result<Value> {
    read_json(open_input(file).map_err(|_| "input")?, max)
}

fn open_input(file: &str) -> io::Result<Box<dyn Read>> {
    Ok(if file == "-" {
        Box::new(io::stdin())
    } else {
        Box::new(File::open(file)?)
    })
}

fn read_json(input: impl Read, max: u64) -> Result<Value> {
    let mut bytes = Vec::new();
    input
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "input")?;
    if bytes.len() as u64 > max {
        return Err("input");
    }
    serde_json::from_slice(&bytes).map_err(|_| "input")
}

/// How long a request may take, a download included.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

fn client(api: &str, timeout: Duration) -> Result<Client> {
    let mut client = Client::builder()
        .redirect(redirect::Policy::none())
        .timeout(timeout);
    if api.starts_with("http:") {
        // `origin` takes plain HTTP for this machine only, which needs no proxy.
        client = client.no_proxy();
    }
    client.build().map_err(|_| "network")
}

async fn run(args: &[&str], token: &str) -> Result<Value> {
    let api = origin(&env::var("OPEN_COMPLIANCE_URL").map_err(|_| "url")?)?;
    let client = client(&api, REQUEST_TIMEOUT)?;
    let mut output = None;
    let (request, scope) = match args {
        ["list", kind, options @ ..] => {
            return records::list(&client, &api, token, kind, options).await;
        }
        ["get" | "show", "evidence-requests", control, id] => (
            client.get(format!("{api}/records")).query(&[
                ("kind", "evidence-requests"),
                ("controlId", control),
                ("id", id),
            ]),
            "read_records",
        ),
        ["get" | "show", kind, id] => {
            if matches!(*kind, "evidence" | "evidence-requests") {
                return Err("usage");
            }
            records::collection(kind)?;
            (
                client
                    .get(format!("{api}/records"))
                    .query(&[("kind", kind), ("id", id)]),
                "read_records",
            )
        }
        ["create-evidence", file] | ["create", "evidence", file] => (
            client
                .post(format!("{api}/evidence"))
                .json(&input(file, 8192)?),
            "create_evidence",
        ),
        ["create", kind, file, "--idempotency-key", key] => {
            if !(1..=64).contains(&key.len())
                || !key.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                })
            {
                return Err("usage");
            }
            let scope = match *kind {
                "controls" => "write_controls",
                "risks" => "write_risks",
                "policies" => "write_policies",
                "vendors" => "write_vendors",
                "tasks" => "write_tasks",
                _ => return Err("usage"),
            };
            (
                client
                    .post(format!("{api}/{kind}"))
                    .header("Idempotency-Key", *key)
                    .json(&input(file, 2 * 1024 * 1024)?),
                scope,
            )
        }
        ["upload", rest @ ..] => (upload(&client, &api, rest)?, "upload_evidence"),
        ["run", connector] => (
            client
                .post(format!("{api}/connector-runs"))
                .json(&json!({"connector":connector})),
            "run_connector_check",
        ),
        ["export", id, file] => {
            let path = Path::new(file);
            if path.try_exists().map_err(|_| "output")? {
                return Err("output");
            }
            output = Some(path);
            (
                client
                    .post(format!("{api}/audit-handoffs"))
                    .json(&json!({"engagementId":id})),
                "export_audit_handoff",
            )
        }
        _ => return Err("usage"),
    };
    let response = send(request, token, scope).await?;
    match output {
        Some(path) => save(response, path).await,
        None => response.json().await.map_err(|_| "response"),
    }
}

async fn send(request: RequestBuilder, token: &str, scope: &str) -> Result<Response> {
    let response = request
        .bearer_auth(token)
        .send()
        .await
        .map_err(|_| "network")?;
    check_response(response, token, scope).await
}

fn retry_after(response: &Response) -> Option<u64> {
    response
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
}

/// The longest field path repeated from an answer.
const FIELD_MAX: usize = 100;

fn is_field_path(value: &str) -> bool {
    (1..=FIELD_MAX).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'[' | b']'))
}

async fn check_response(response: Response, token: &str, scope: &str) -> Result<Response> {
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let retry = retry_after(&response);
        let body = response.json::<Value>().await.unwrap_or_default();
        let code = body["error"]
            .as_str()
            .filter(|s| {
                !s.is_empty()
                    && s.len() < 100
                    && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            })
            .unwrap_or("http_error");
        let mut error = json!({"status":status,"error":code,"retryAfter":retry});
        if let Some(message) = body["message"].as_str() {
            error["message"] = json!(message.replace(char::is_control, ""));
        }
        // The API names a field and never its value; anything else is not repeated.
        if let Some(field) = body["field"].as_str().filter(|field| is_field_path(field)) {
            error["field"] = json!(field);
            if let Some(problem) = body["problem"]
                .as_str()
                .filter(|problem| ["missing", "unknown", "invalid"].contains(problem))
            {
                error["problem"] = json!(problem);
            }
        }
        if status == 403 && code == "scope_not_granted" {
            error["requiredScope"] = json!(scope);
        }
        eprintln!("{}", error.to_string().replace(token, "[REDACTED]"));
        return Err("");
    }
    Ok(response)
}

/// Prints `text` to standard output. A reader such as `head` that has enough closes the pipe: nothing failed then.
fn print_out(text: &str) -> ExitCode {
    match writeln!(io::stdout(), "{text}") {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
        _ => ExitCode::SUCCESS,
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("install the TLS provider before building any clients");
    let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(|key| env::var(key).ok())
        .find(|s| !s.trim().is_empty())
        .unwrap_or_default();
    let catalogue = if locale.starts_with("tr") {
        include_str!("tr.json")
    } else {
        include_str!("en.json")
    };
    let messages: Value = serde_json::from_str(catalogue).expect("locale");
    let argv: Vec<String> = env::args().skip(1).collect();
    let mut args: Vec<_> = argv.iter().map(String::as_str).collect();
    let output = match args.as_slice() {
        ["--json" | "--table", ..] => args.remove(0),
        [.., "--json" | "--table"] => args.pop().unwrap(),
        _ => "",
    };
    if args == ["--version"] {
        return print_out(&format!("oc {VERSION}"));
    }
    if matches!(args.as_slice(), [] | ["--help" | "-h" | "help"]) {
        return print_out(messages["usage"].as_str().unwrap_or_default());
    }
    // Works on a file alone. It asks a server only when told to, and then checks the token itself.
    if let ["check", rest @ ..] = args.as_slice() {
        return match check::run(
            rest,
            output == "--json",
            locale.starts_with("tr"),
            &messages,
        )
        .await
        {
            Ok((text, status)) => match print_out(&text) {
                ExitCode::SUCCESS => status,
                failed => failed,
            },
            Err(refused) => {
                eprintln!("{}", refused.text(&messages));
                ExitCode::from(check::EXIT_NOT_CHECKED)
            }
        };
    }
    let token = env::var("OPEN_COMPLIANCE_API_TOKEN").unwrap_or_default();
    if token.trim().is_empty() {
        eprintln!("{}", messages["token"].as_str().unwrap_or_default());
        return ExitCode::FAILURE;
    }
    if args.iter().any(|arg| arg.contains(&token)) {
        eprintln!("{}", messages["tokenArgument"].as_str().unwrap_or_default());
        return ExitCode::FAILURE;
    }
    match run(&args, &token).await {
        Ok(value) => {
            let text = match args.as_slice() {
                _ if output == "--json" => value.to_string(),
                _ if output != "--table" => format!("{value:#}"),
                ["list", kind, ..] => table::list(kind, &value, &messages),
                _ => table::detail(&value, &messages),
            };
            print_out(&text.replace(&token, "[REDACTED]"))
        }
        Err(key) => {
            if key == "usage" {
                eprintln!("{}\n", messages["command"].as_str().unwrap_or_default());
            }
            if !key.is_empty() {
                eprintln!("{}", messages[key].as_str().unwrap_or(key));
            }
            ExitCode::FAILURE
        }
    }
}
