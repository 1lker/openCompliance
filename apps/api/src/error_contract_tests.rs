use std::{
    collections::BTreeSet,
    fs, io,
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{Datelike, Days, NaiveDate};
use open_compliance_core::scratch_database::{ScratchDatabase, ScratchPool};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;
use url::Url;

use crate::{
    AppState, ErrorCode,
    access::{self, AccessPolicy, Role},
    capabilities::{PRESETS, Preset},
    evidence_store::{self, EvidenceStore},
    github_routes::Connection,
    github_transport::{AppCredentials, GitHubTransport},
    limits,
};

const ORIGIN: &str = "http://127.0.0.1:3000";

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl LogBuffer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogBuffer {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(Arc::clone(&self.0))
    }
}

fn error_log_subscriber(logs: LogBuffer) -> tracing::Dispatch {
    // Keep one dormant Dispatch registered so tracing_core never uses its single-dispatcher
    // fast path (where another thread with NoSubscriber can cache Interest::never() on a newly
    // hit callsite while a scoped `.with_subscriber(...)` is active).
    static MULTI_DISPATCH_SENTINEL: std::sync::OnceLock<tracing::Dispatch> =
        std::sync::OnceLock::new();
    let _ = MULTI_DISPATCH_SENTINEL.get_or_init(|| {
        tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(io::sink)
                .with_max_level(tracing_subscriber::filter::LevelFilter::OFF)
                .finish(),
        )
    });
    tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer(logs)
            .with_ansi(false)
            .with_max_level(tracing::Level::ERROR)
            .finish(),
    )
}

fn walk_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "tests" {
                continue;
            }
            walk_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "tests.rs" || name.ends_with("_tests.rs") {
                continue;
            }
            out.push(path);
        }
    }
}

/// Returns production `(1-based line number, line)` pairs, skipping only items annotated with
/// `#[cfg(test)]` or `#[cfg(any(test, ...))]` (whether single statements like `mod tests;` or
/// brace-delimited blocks like `mod tests { ... }`).
fn non_test_lines(source: &str) -> Vec<(usize, &str)> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Normal,
        PendingItem,
        InBlock(usize),
    }

    fn strip_comments_and_strings(line: &str) -> String {
        let mut out = String::with_capacity(line.len());
        let bytes = line.as_bytes();
        let mut i = 0;
        let mut in_string = false;
        while i < bytes.len() {
            if in_string {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }
            if bytes[i] == b'"' {
                in_string = true;
                i += 1;
                continue;
            }
            if bytes[i] == b'\'' && i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
            if bytes[i] == b'\''
                && i + 3 < bytes.len()
                && bytes[i + 1] == b'\\'
                && bytes[i + 3] == b'\''
            {
                i += 4;
                continue;
            }
            out.push(bytes[i] as char);
            i += 1;
        }
        out
    }

    fn strip_leading_test_cfg(trimmed: &str) -> Option<&str> {
        if !(trimmed.starts_with("#[cfg(test)]") || trimmed.starts_with("#[cfg(any(test,")) {
            return None;
        }
        let mut depth = 0usize;
        for (idx, byte) in trimmed.bytes().enumerate() {
            match byte {
                b'[' => depth += 1,
                b']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(trimmed[idx + 1..].trim());
                    }
                }
                _ => {}
            }
        }
        Some("")
    }

    fn pending_transition(line: &str) -> State {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("#[") || trimmed.starts_with("//") {
            return State::PendingItem;
        }
        let code = strip_comments_and_strings(line);
        let mut depth = 0usize;
        let mut saw_brace = false;
        let mut ended_stmt = false;
        for ch in code.chars() {
            match ch {
                '{' => {
                    depth += 1;
                    saw_brace = true;
                }
                '}' => depth = depth.saturating_sub(1),
                ';' if depth == 0 => ended_stmt = true,
                _ => {}
            }
        }
        if saw_brace && depth > 0 {
            State::InBlock(depth)
        } else if saw_brace || ended_stmt {
            State::Normal
        } else {
            State::PendingItem
        }
    }

    let mut out = Vec::new();
    let mut state = State::Normal;
    for (idx, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        match state {
            State::Normal => {
                if let Some(rest) = strip_leading_test_cfg(trimmed) {
                    state = if rest.is_empty() {
                        State::PendingItem
                    } else {
                        pending_transition(rest)
                    };
                } else {
                    out.push((idx + 1, line));
                }
            }
            State::PendingItem => {
                state = pending_transition(line);
            }
            State::InBlock(mut depth) => {
                let code = strip_comments_and_strings(line);
                for ch in code.chars() {
                    match ch {
                        '{' => depth += 1,
                        '}' => depth = depth.saturating_sub(1),
                        _ => {}
                    }
                }
                state = if depth == 0 {
                    State::Normal
                } else {
                    State::InBlock(depth)
                };
            }
        }
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
enum Token<'a> {
    Ident(&'a str),
    Number(&'a str),
    ColonColon,
    Punct(char),
    Other,
}

/// Tokenizes production Rust lines while skipping line comments, nested block comments,
/// normal/byte/C strings, raw strings (`r#"..."#`), and char/byte literals across line breaks.
fn lex_rust_tokens<'a>(lines: &[(usize, &'a str)]) -> Vec<(usize, Token<'a>)> {
    let mut tokens = Vec::new();
    let mut block_comment_depth = 0usize;
    let mut in_string = false;
    let mut raw_string_hashes: Option<usize> = None;

    for &(line_no, line) in lines {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if block_comment_depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_comment_depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_comment_depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_string {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == b'"' {
                    in_string = false;
                    i += 1;
                } else {
                    i += 1;
                }
                continue;
            }
            if let Some(hashes) = raw_string_hashes {
                if bytes[i] == b'"'
                    && i + 1 + hashes <= bytes.len()
                    && bytes[i + 1..i + 1 + hashes].iter().all(|&b| b == b'#')
                {
                    raw_string_hashes = None;
                    i += 1 + hashes;
                } else {
                    i += 1;
                }
                continue;
            }

            if bytes[i].is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                break;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_comment_depth = 1;
                i += 2;
                continue;
            }

            let raw_start = if bytes[i] == b'r' {
                Some(i + 1)
            } else if matches!(bytes[i], b'b' | b'c') && i + 1 < bytes.len() && bytes[i + 1] == b'r'
            {
                Some(i + 2)
            } else {
                None
            };
            if let Some(start) = raw_start {
                let mut j = start;
                while j < bytes.len() && bytes[j] == b'#' {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    tokens.push((line_no, Token::Other));
                    raw_string_hashes = Some(j - start);
                    i = j + 1;
                    continue;
                }
                if bytes[i] == b'r'
                    && j == start + 1
                    && j < bytes.len()
                    && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'_')
                {
                    let mut k = j + 1;
                    while k < bytes.len() && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'_')
                    {
                        k += 1;
                    }
                    tokens.push((line_no, Token::Ident(&line[i..k])));
                    i = k;
                    continue;
                }
            }

            if matches!(bytes[i], b'b' | b'c') && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                tokens.push((line_no, Token::Other));
                in_string = true;
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                tokens.push((line_no, Token::Other));
                in_string = true;
                i += 1;
                continue;
            }

            if bytes[i] == b'b' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                i += 1;
            }
            if bytes[i] == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                    let mut j = i + 2;
                    if j < bytes.len() {
                        j += 1;
                    }
                    while j < bytes.len() && bytes[j] != b'\'' {
                        j += 1;
                    }
                    tokens.push((line_no, Token::Other));
                    i = (j + 1).min(bytes.len());
                    continue;
                }
                if let Some(ch) = line[i + 1..].chars().next() {
                    let end = i + 1 + ch.len_utf8();
                    if ch != '\'' && end < bytes.len() && bytes[end] == b'\'' {
                        tokens.push((line_no, Token::Other));
                        i = end + 1;
                        continue;
                    }
                }
                tokens.push((line_no, Token::Punct('\'')));
                i += 1;
                continue;
            }

            if bytes[i].is_ascii_digit() {
                let mut j = i + 1;
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                tokens.push((line_no, Token::Number(&line[i..j])));
                i = j;
                continue;
            }
            if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let mut j = i + 1;
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                tokens.push((line_no, Token::Ident(&line[i..j])));
                i = j;
                continue;
            }

            if i + 1 < bytes.len() {
                match (bytes[i], bytes[i + 1]) {
                    (b':', b':') => {
                        tokens.push((line_no, Token::ColonColon));
                        i += 2;
                        continue;
                    }
                    (b'-', b'>') | (b'=', b'>') => {
                        tokens.push((line_no, Token::Other));
                        i += 2;
                        continue;
                    }
                    _ => {}
                }
            }

            let ch = line[i..].chars().next().unwrap();
            tokens.push((line_no, Token::Punct(ch)));
            i += ch.len_utf8();
        }
    }

    tokens
}

/// Scans every `DefaultBodyLimit::max(...)` occurrence across line breaks and multiple calls per
/// line, flagging any call whose argument expression contains a numeric literal instead of a named
/// constant.
fn scan_body_limit_literals(rel: &str, tokens: &[(usize, Token<'_>)]) -> (Vec<String>, usize) {
    let mut violations = Vec::new();
    let mut calls = 0usize;
    for (idx, window) in tokens.windows(4).enumerate() {
        if matches!(
            window,
            [
                (_, Token::Ident("DefaultBodyLimit")),
                (_, Token::ColonColon),
                (_, Token::Ident("max")),
                (_, Token::Punct('(')),
            ]
        ) {
            calls += 1;
            let mut depth = 1usize;
            let mut j = idx + 4;
            while j < tokens.len() && depth > 0 {
                match tokens[j].1 {
                    Token::Punct('(') => depth += 1,
                    Token::Punct(')') => depth -= 1,
                    Token::Number(lit) => {
                        violations.push(format!(
                            "{rel}:{}: literal DefaultBodyLimit::max({lit}...)",
                            window[0].0
                        ));
                        break;
                    }
                    _ => {}
                }
                j += 1;
            }
        }
    }
    (violations, calls)
}

/// Detects any `IntoResponse` trait impl regardless of path qualification, generics, or line
/// wrapping (`impl axum::response::IntoResponse for ...`, `impl<T> IntoResponse for ...`,
/// multi-line `impl\n IntoResponse\n for ...`), while ignoring return-position `impl IntoResponse`
/// and trait bounds.
fn scan_into_response_impls(rel: &str, tokens: &[(usize, Token<'_>)]) -> (Vec<String>, usize) {
    let mut violations = Vec::new();
    let mut count = 0usize;
    for (idx, (line_no, token)) in tokens.iter().enumerate() {
        if *token != Token::Ident("impl") {
            continue;
        }
        let mut j = idx + 1;
        if matches!(tokens.get(j), Some((_, Token::Punct('<')))) {
            let mut angle_depth = 1usize;
            j += 1;
            while j < tokens.len() && angle_depth > 0 {
                match tokens[j].1 {
                    Token::Punct('<') => angle_depth += 1,
                    Token::Punct('>') => angle_depth -= 1,
                    _ => {}
                }
                j += 1;
            }
        }
        if matches!(tokens.get(j), Some((_, Token::ColonColon))) {
            j += 1;
        }
        let mut last_ident = None;
        let mut path_parts = Vec::new();
        while let Some((_, Token::Ident(segment))) = tokens.get(j) {
            last_ident = Some(*segment);
            path_parts.push(*segment);
            j += 1;
            if matches!(tokens.get(j), Some((_, Token::ColonColon))) {
                j += 1;
            } else {
                break;
            }
        }
        if last_ident == Some("IntoResponse")
            && matches!(tokens.get(j), Some((_, Token::Ident("for"))))
        {
            count += 1;
            let target = match tokens.get(j + 1) {
                Some((_, Token::Ident(name))) => *name,
                _ => "",
            };
            let allowed = rel == "crates/core/src/errors.rs" && target == "AppError";
            if !allowed {
                violations.push(format!(
                    "{rel}:{line_no}: separate IntoResponse error mapping (impl {} for {target})",
                    path_parts.join("::")
                ));
            }
        }
    }
    (violations, count)
}

#[test]
fn source_uses_one_error_mapping_and_shared_helpers() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    walk_rs_files(&manifest_dir.join("src"), &mut files);
    walk_rs_files(&manifest_dir.join("crates"), &mut files);

    let mut violations = Vec::new();
    let mut valid_id_defs = Vec::new();
    let mut scanned_files = BTreeSet::new();
    let mut body_limit_files = BTreeSet::new();
    let mut body_limit_calls = 0usize;
    let mut into_response_impls = 0usize;
    let mut lib_saw_api_routes = false;

    for path in files {
        let rel = path
            .strip_prefix(manifest_dir)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        scanned_files.insert(rel.clone());
        let content = fs::read_to_string(&path).unwrap();
        let prod_lines = non_test_lines(&content);
        let tokens = lex_rust_tokens(&prod_lines);

        let (ir_violations, ir_count) = scan_into_response_impls(&rel, &tokens);
        into_response_impls += ir_count;
        violations.extend(ir_violations);

        let (limit_violations, limit_count) = scan_body_limit_literals(&rel, &tokens);
        if limit_count > 0 {
            body_limit_files.insert(rel.clone());
        }
        body_limit_calls += limit_count;
        violations.extend(limit_violations);

        for (line_no, line) in prod_lines {
            if rel == "src/lib.rs" && line.contains("pub(crate) fn api_routes(") {
                lib_saw_api_routes = true;
            }
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.contains("api_error(") {
                violations.push(format!("{rel}:{line_no}: raw api_error() call"));
            }
            if trimmed.contains("ApiFailure") {
                violations.push(format!("{rel}:{line_no}: removed ApiFailure shim"));
            }
            if trimmed.contains("into_legacy") {
                violations.push(format!("{rel}:{line_no}: removed into_legacy shim"));
            }
            // Exempt non-HTTP helpers: io::Error config constructors and AWS RDS Probe::not_found
            // (returns an AWS RDS error-code name, not an HTTP response).
            let is_non_http_helper = trimmed.contains("-> io::Error")
                || (rel == "crates/aws/src/aws_connector/sdk.rs"
                    && trimmed.contains("fn not_found(self) -> Option<&'static str>"));
            if !is_non_http_helper
                && rel != "crates/core/src/errors.rs"
                && rel != "crates/core/src/validation.rs"
                && !rel.starts_with("src/route_guard_app/presets")
            {
                for pat in [
                    "fn invalid(",
                    "fn not_found(",
                    "fn conflict(",
                    "fn positive_id(",
                    "fn wrong_role(",
                ] {
                    if trimmed.contains(pat) {
                        violations.push(format!(
                            "{rel}:{line_no}: duplicate helper `{pat}` ({trimmed})"
                        ));
                    }
                }
            }
            if trimmed.contains("fn valid_id(") {
                valid_id_defs.push(format!("{rel}:{line_no}"));
            }
        }
    }

    assert_eq!(
        valid_id_defs,
        vec!["crates/core/src/validation.rs:10".to_owned()],
        "valid_id must have one definition used by both CLI and routes"
    );
    assert!(
        lib_saw_api_routes,
        "non_test_lines must scan apps/api/src/lib.rs production code"
    );
    for required in [
        "src/approval_example/switch.rs",
        "crates/aws/src/aws_connector/routes.rs",
        "crates/azure/src/azure/routes.rs",
        "crates/entra/src/entra/routes.rs",
        "crates/google-cloud/src/google_cloud/routes.rs",
        "crates/google-workspace/src/google_workspace.rs",
        "crates/slack/src/slack_connector/routes.rs",
    ] {
        assert!(
            scanned_files.contains(required),
            "source guard must scan {required} with no excluded crates"
        );
    }
    assert!(
        body_limit_files.contains("src/lib.rs")
            && body_limit_files.contains("src/approval_example/switch.rs"),
        "DefaultBodyLimit::max scan must cover every file (saw {body_limit_files:?})"
    );
    assert!(
        body_limit_calls >= 100,
        "expected scanner to reach route DefaultBodyLimit::max calls (saw {body_limit_calls})"
    );
    assert_eq!(
        into_response_impls, 1,
        "expected exactly one IntoResponse impl across all API crates (AppError in errors.rs)"
    );

    assert!(
        violations.is_empty(),
        "API error source invariants violated:\n{}",
        violations.join("\n")
    );
}

#[test]
fn source_guard_catches_body_limit_and_into_response_blind_spots() {
    let scan_limits = |rel: &str, src: &str| {
        let lines = non_test_lines(src);
        let tokens = lex_rust_tokens(&lines);
        scan_body_limit_literals(rel, &tokens)
    };
    let scan_ir = |rel: &str, src: &str| {
        let lines = non_test_lines(src);
        let tokens = lex_rust_tokens(&lines);
        scan_into_response_impls(rel, &tokens)
    };

    // 1. Non-lib.rs file literal DefaultBodyLimit::max.
    let (viols, calls) = scan_limits(
        "src/approval_example/switch.rs",
        "fn routes() { r.layer(DefaultBodyLimit::max(1024)); }",
    );
    assert_eq!(calls, 1);
    assert_eq!(viols.len(), 1, "{viols:?}");

    // 2. rustfmt-wrapped multi-line DefaultBodyLimit::max literal (including comments).
    let (viols, calls) = scan_limits(
        "src/lib.rs",
        "fn routes() {\n    r.layer(DefaultBodyLimit::max(\n        // literal size\n        32 * 1024,\n    ));\n}",
    );
    assert_eq!(calls, 1);
    assert_eq!(viols.len(), 1, "{viols:?}");

    // 3. Multiple DefaultBodyLimit::max calls on one line where the second is a literal.
    let (viols, calls) = scan_limits(
        "crates/views/src/router.rs",
        "fn r() { a.layer(DefaultBodyLimit::max(limits::BODY_LIMIT_1K)).layer(DefaultBodyLimit::max(4096)); }",
    );
    assert_eq!(calls, 2);
    assert_eq!(viols.len(), 1, "{viols:?}");

    // 4. Multi-line named constant passes cleanly.
    let (viols, calls) = scan_limits(
        "src/lib.rs",
        "fn routes() {\n    r.layer(DefaultBodyLimit::max(\n        control_register::program_scope::BODY_LIMIT,\n    ));\n}",
    );
    assert_eq!(calls, 1);
    assert!(viols.is_empty(), "{viols:?}");

    // 5. Path-qualified, globally-qualified, generic, complex generic, and multi-line IntoResponse impls.
    for (label, snippet) in [
        (
            "path-qualified",
            "impl axum::response::IntoResponse for CustomError { fn into_response(self) -> Response { todo!() } }",
        ),
        (
            "global-path-qualified",
            "impl ::axum::response::IntoResponse for CustomError { fn into_response(self) -> Response { todo!() } }",
        ),
        (
            "generic",
            "impl<T> IntoResponse for CustomError<T> { fn into_response(self) -> Response { todo!() } }",
        ),
        (
            "complex-generic-with-arrow",
            "impl<'a, T: Fn() -> Result<(), E>, E> axum::response::IntoResponse for Wrapper<'a, T, E> {}",
        ),
        (
            "multiline-impl-trait-for",
            "impl\n    IntoResponse\nfor\n    CustomError\n{\n    fn into_response(self) -> Response { todo!() }\n}",
        ),
        (
            "multiline-for-on-next-line",
            "impl<T>\n    axum::response::IntoResponse\n    for CustomError<T> {}",
        ),
    ] {
        let (viols, count) = scan_ir("crates/views/src/custom.rs", snippet);
        assert_eq!(count, 1, "{label}: {viols:?}");
        assert_eq!(viols.len(), 1, "{label}: {viols:?}");
    }

    // 6. Second IntoResponse impl even inside errors.rs is caught; AppError is allowed.
    let (viols, count) = scan_ir(
        "crates/core/src/errors.rs",
        "impl IntoResponse for AppError {}\nimpl IntoResponse for SecondError {}",
    );
    assert_eq!(count, 2);
    assert_eq!(viols.len(), 1, "{viols:?}");

    // 7. Comments, strings, raw strings, return-position `impl IntoResponse`, bounds, and #[cfg(test)] do not false-positive.
    let benign = r##"
// impl IntoResponse for Commented
/* impl axum::response::IntoResponse for BlockCommented
   DefaultBodyLimit::max(2048) */
fn handler() -> impl IntoResponse {
    let _a = "impl IntoResponse for InString";
    let _b = r#"DefaultBodyLimit::max(1024)"#;
    let _c = "DefaultBodyLimit::max(\n 4096 \n)";
}
fn handler2() -> impl axum::response::IntoResponse + Send { todo!() }
fn bound<T>() where T: IntoResponse + 'static {}
#[cfg(test)]
mod tests {
    impl axum::response::IntoResponse for TestOnly {}
    fn test_limit() { let _ = DefaultBodyLimit::max(1024); }
}
"##;
    let (limit_viols, limit_calls) = scan_limits("crates/views/src/benign.rs", benign);
    let (ir_viols, ir_count) = scan_ir("crates/views/src/benign.rs", benign);
    assert_eq!(limit_calls, 0);
    assert!(limit_viols.is_empty(), "{limit_viols:?}");
    assert_eq!(ir_count, 0);
    assert!(ir_viols.is_empty(), "{ir_viols:?}");
}

#[test]
fn openapi_contract_lists_error_code_enum_and_shared_limits() {
    let contract = serde_json::to_value(crate::contract().unwrap()).unwrap();
    let schemas = contract["components"]["schemas"].as_object().unwrap();

    let documented_codes: Vec<&str> = schemas["ErrorCode"]["enum"]
        .as_array()
        .expect("ErrorCode enum schema must exist")
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    let expected_codes: Vec<&str> = ErrorCode::ALL.iter().map(|code| code.as_str()).collect();
    assert_eq!(documented_codes, expected_codes);

    for schema_name in [
        "ApiError",
        "ConfirmIdentityConflict",
        "ReviewErrorBody",
        "AccessEndedRefusal",
        "VersionKept",
        "CreateConflict",
        "IndependenceConflictError",
        "ManagementReviewIncompleteError",
        "PlaceholdersNotFilled",
        "InvalidControlList",
        "InvalidPack",
        "TestSettingInvalidError",
        "DigitaloceanConflictError",
        "AzureDevopsOrganizationConflictError",
        "AzureDevopsRetrospectiveApproverError",
        "BitbucketWorkspaceConflict",
        "BitbucketRetrospectiveApproverError",
        "GitlabTargetConflictError",
        "GitlabRetrospectiveApproverError",
    ] {
        assert_eq!(
            schemas[schema_name]["properties"]["error"]["$ref"].as_str(),
            Some("#/components/schemas/ErrorCode"),
            "{schema_name}.error must reference ErrorCode"
        );
    }

    let put_setting_400 = &contract["paths"]["/api/test-catalog/{ruleId}/settings/{parameter}"]["put"]
        ["responses"]["400"];
    assert_eq!(
        put_setting_400["content"]["application/json"]["schema"]["$ref"].as_str(),
        Some("#/components/schemas/TestSettingBadRequest"),
        "PUT /api/test-catalog/{{ruleId}}/settings/{{parameter}} 400 must declare both error bodies"
    );
    let setting_400_refs: BTreeSet<&str> = schemas["TestSettingBadRequest"]["oneOf"]
        .as_array()
        .expect("TestSettingBadRequest must be a oneOf union")
        .iter()
        .filter_map(|variant| variant["$ref"].as_str())
        .collect();
    assert_eq!(
        setting_400_refs,
        BTreeSet::from([
            "#/components/schemas/ApiError",
            "#/components/schemas/TestSettingInvalidError",
        ]),
        "TestSettingBadRequest must declare both ApiError (invalid_request) and TestSettingInvalidError"
    );
    assert_eq!(
        schemas["TestSettingInvalidError"]["required"],
        json!(["error", "parameter", "detail"]),
        "TestSettingInvalidError must require error, parameter, and detail"
    );
    assert_eq!(
        schemas["ApiError"]["required"],
        json!(["error"]),
        "ApiError must require error only"
    );

    let expected_limits = serde_json::to_value(limits::ApiLimits::current()).unwrap();
    assert_eq!(
        contract[limits::API_LIMITS_EXTENSION],
        expected_limits,
        "top-level x-api-limits extension must match limits::ApiLimits::current()"
    );
    let limit_props = schemas["ApiLimits"]["properties"]
        .as_object()
        .expect("ApiLimits schema must exist");
    let expected_keys: BTreeSet<&str> = expected_limits
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let actual_keys: BTreeSet<&str> = limit_props.keys().map(String::as_str).collect();
    assert_eq!(actual_keys, expected_keys);
    for (key, value) in expected_limits.as_object().unwrap() {
        assert_eq!(limit_props[key]["default"], *value, "ApiLimits.{key}");
        assert_eq!(limit_props[key]["maximum"], *value, "ApiLimits.{key}");
        assert_eq!(limit_props[key]["minimum"], *value, "ApiLimits.{key}");
    }
}

/// Dates computed relative to PostgreSQL's current UTC date so DB fixtures never expire.
struct FixtureDates {
    period_from: NaiveDate,
    period_until: NaiveDate,
    past_week: NaiveDate,
    dsr_closed_received_on: NaiveDate,
    month_start: NaiveDate,
    access_starts_on: NaiveDate,
    access_ends_on: NaiveDate,
    expires_on: NaiveDate,
    next_review_on: NaiveDate,
    planned_date: NaiveDate,
    detected_at: String,
}

impl FixtureDates {
    fn from_utc_date(today: NaiveDate) -> Self {
        let period_from = today.checked_sub_days(Days::new(90)).unwrap();
        let period_until = today.checked_sub_days(Days::new(1)).unwrap();
        let past_week = today.checked_sub_days(Days::new(7)).unwrap();
        let dsr_closed_received_on = today.checked_sub_days(Days::new(60)).unwrap();
        let month_start = NaiveDate::from_ymd_opt(today.year(), today.month(), 1).unwrap();
        let access_starts_on = today.checked_add_days(Days::new(1)).unwrap();
        let access_ends_on = today.checked_add_days(Days::new(30)).unwrap();
        let expires_on = today.checked_add_days(Days::new(30)).unwrap();
        let next_review_on = today.checked_add_days(Days::new(30)).unwrap();
        let planned_date = today.checked_add_days(Days::new(60)).unwrap();
        Self {
            period_from,
            period_until,
            past_week,
            dsr_closed_received_on,
            month_start,
            access_starts_on,
            access_ends_on,
            expires_on,
            next_review_on,
            planned_date,
            detected_at: format!("{past_week}T10:00:00Z"),
        }
    }

    async fn from_pool(pool: &PgPool) -> Self {
        let today = sqlx::query_scalar::<_, NaiveDate>(
            "SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        Self::from_utc_date(today)
    }
}

#[test]
fn fixture_dates_stay_valid_across_future_utc_dates() {
    for (year, month, day) in [(2027, 1, 1), (2027, 2, 2), (2028, 2, 29), (2035, 12, 31)] {
        let today = NaiveDate::from_ymd_opt(year, month, day).unwrap();
        let dates = FixtureDates::from_utc_date(today);
        let earliest_expiry = today.checked_add_days(Days::new(1)).unwrap();
        let latest_expiry = today.checked_add_days(Days::new(366)).unwrap();
        assert!(dates.expires_on >= earliest_expiry && dates.expires_on <= latest_expiry);
        assert!(dates.access_starts_on <= dates.access_ends_on);
        assert!(dates.access_ends_on >= today);
        assert!(dates.period_from <= dates.period_until);
        assert!(dates.past_week < today);
        assert!(dates.dsr_closed_received_on < today);
        assert!(dates.month_start <= today);
        assert_eq!(dates.month_start.day(), 1);
    }
}

async fn db_pool() -> PgPool {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .expect("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL must be set");
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect_with(crate::test_support::test_connect_options(&url))
        .await
        .unwrap();
    crate::test_support::migrate_once(&url, &pool).await;
    pool
}

fn fixture_rsa_pem() -> &'static [u8] {
    crate::test_support::rsa_private_key_pem()
}

fn fixture_github_connection(workspace: &str) -> Arc<Connection> {
    let credentials = AppCredentials::new(
        NonZeroU64::MIN,
        NonZeroU64::new(2).unwrap(),
        fixture_rsa_pem(),
    )
    .unwrap();
    let transport = GitHubTransport::with_api(Url::parse("http://127.0.0.1:9/").unwrap()).unwrap();
    Arc::new(Connection::for_test(
        workspace.to_owned(),
        credentials,
        transport,
    ))
}

async fn send_request(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Value,
) -> (StatusCode, Value) {
    let builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie);
    let request = if body.is_null() {
        builder.body(Body::empty()).unwrap()
    } else {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

async fn send_json(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Value,
) -> (StatusCode, Value) {
    send_request(app, method, path, cookie, body).await
}

async fn send_raw(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    content_type: &str,
    bytes: Vec<u8>,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, content_type)
                .body(Body::from(bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    let json = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (status, json)
}

async fn sign_in_as(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    if !presets.is_empty() {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(member)
        .bind(presets)
        .execute(pool)
        .await
        .unwrap();
    }
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

struct TestHarness {
    pool: PgPool,
    app: Router,
    workspace: String,
    operator: String,
    reviewer: String,
    dates: FixtureDates,
    _store_dir: tempfile::TempDir,
    _dist: tempfile::TempDir,
}

impl TestHarness {
    async fn new() -> Self {
        Self::from_pool(db_pool().await).await
    }

    async fn from_scratch(scratch: &ScratchPool) -> Self {
        Self::from_pool(scratch.pool().clone()).await
    }

    async fn from_pool(pool: PgPool) -> Self {
        let dates = FixtureDates::from_pool(&pool).await;
        let store_dir = tempfile::tempdir().unwrap();
        let store = EvidenceStore::create(store_dir.path().join("evidence")).unwrap();
        let dist = tempfile::tempdir().unwrap();
        fs::write(dist.path().join("index.html"), "workspace").unwrap();
        let workspace = access::random_token().unwrap();
        let secret_path = store_dir.path().join("fixture-secret");
        fs::write(
            &secret_path,
            b"synthetic-webhook-secret-of-32-bytes-or-more",
        )
        .unwrap();
        let secret_str = secret_path.to_str().unwrap().to_owned();
        let notifier_env = |key: &str| match key {
            "OPEN_COMPLIANCE_WEBHOOK_URL" => {
                Some("https://hooks.northwind.example/compliance".to_owned())
            }
            "OPEN_COMPLIANCE_WEBHOOK_SECRET_FILE" => Some(secret_str.clone()),
            _ => None,
        };
        let notifier_config =
            crate::notifications::config::configure_with(&notifier_env, ORIGIN, None)
                .unwrap()
                .unwrap();
        let synthetic_origin = Url::parse("https://127.0.0.1").unwrap();
        let access = AccessPolicy::new(ORIGIN, false, false).unwrap();
        let github = fixture_github_connection(&workspace);
        let app = crate::app(
            AppState {
                pool: pool.clone(),
                evidence_store: Some(store),
                access,
                oidc: None,
                github: Some(github as Arc<dyn std::any::Any + Send + Sync>),
            },
            dist.path(),
        )
        .layer(Extension(crate::email_domain::system_resolver()))
        .layer(Extension(Arc::new(
            crate::handoff_package::signing::SigningSecret::derive(&[9; 32]),
        )))
        .layer(Extension(notifier_config))
        .layer(Extension(crate::google_routes::Config::fixture(
            workspace.clone(),
            &secret_str,
        )))
        .layer(Extension(crate::okta_connector::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::rippling::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::heroku_connector::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::render_connector::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            secret_path.clone(),
            None,
            None,
        )))
        .layer(Extension(crate::digitalocean_connector::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::mongodb_atlas_connector::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            Some("507f1f77bcf86cd799439011"),
            Some("fixture-atlas-client"),
            secret_path.clone(),
        )))
        .layer(Extension(crate::azure_devops::Config::fixture_file(
            workspace.clone(),
            crate::azure_devops::auth::AuthKind::Pat,
            secret_path.clone(),
        )))
        .layer(Extension(crate::bitbucket::Config::fixture(
            &workspace,
            secret_path.clone(),
        )))
        .layer(Extension(crate::gitlab::Config::fixture(
            workspace.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::crowdstrike_falcon::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            "falcon-fixture-client-id",
            secret_path.clone(),
        )))
        .layer(Extension(
            crate::microsoft_defender_endpoint::Config::fixture(
                &workspace,
                "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356",
                "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340",
                synthetic_origin.clone(),
                synthetic_origin.clone(),
                crate::microsoft_defender_endpoint::FixtureCredentials::ClientSecret(
                    secret_path.clone(),
                ),
            ),
        ))
        .layer(Extension(crate::datadog::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            secret_path.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::knowbe4::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            secret_path.clone(),
        )))
        .layer(Extension(crate::onepassword::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            "WX52YXL2MVEPBK43P3R4XMWKXI",
            "onepassword-fixture-client-id",
            secret_path.clone(),
        )))
        .layer(Extension(
            crate::pagerduty_connector::Config::fixture_api_key(
                &workspace,
                crate::pagerduty_connector::auth::Region::Us,
                Some("northwind"),
                synthetic_origin.clone(),
                secret_path.clone(),
            ),
        ))
        .layer(Extension(crate::jira::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            crate::jira::test_support::CLOUD_ID,
            secret_path.clone(),
            None,
            Some(crate::jira::test_support::SITE_URL),
        )))
        .layer(Extension(crate::linear::Config::fixture(
            &workspace,
            synthetic_origin.clone(),
            crate::linear::test_support::ORGANIZATION,
            secret_path.clone(),
        )))
        .layer(Extension(crate::snyk::Config::with_origin_for_test(
            &workspace,
            crate::snyk::Region::Us01,
            Some(crate::snyk::test_support::ORG_NORTHWIND_ID),
            synthetic_origin,
            secret_path,
        )));

        let operator = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &PRESETS).await;
        let reviewer = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;
        let _tester = sign_in_as(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;

        Self {
            pool,
            app,
            workspace,
            operator,
            reviewer,
            dates,
            _store_dir: store_dir,
            _dist: dist,
        }
    }

    /// Seeds `constraint-check`, `remediation-check`, an observation, a reviewer grant, and a
    /// connector check record, returning the evidence revision digest for `constraint-check`.
    async fn seed_checks(&self) -> String {
        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES
                 ($1, 'constraint-check', 'Constraint check', 'Fixture', 'example/repo',
                  statement_timestamp() - interval '7 days', 'failed', 'Constraint rule'),
                 ($1, 'remediation-check', 'Remediation check', 'Fixture', 'example/repo',
                  statement_timestamp(), 'failed', 'Constraint rule')",
        )
        .bind(&self.workspace)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
             VALUES ($1, 'obs-1', 'constraint-check', 'Finding', 'Fixture observation',
                     statement_timestamp() - interval '7 days', 'Synthetic')",
        )
        .bind(&self.workspace)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO review_grants (workspace_id, member_id, check_id)
             VALUES ($1, 'auditor', 'constraint-check')",
        )
        .bind(&self.workspace)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO connector_check_records
                 (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
                  coverage, coverage_reasons, record)
             VALUES ($1, 'remediation-check', 'github', 'rule', '1', 'remediation-check',
                     'remediation-check', 'complete', '{}', '{}')",
        )
        .bind(&self.workspace)
        .execute(&self.pool)
        .await
        .unwrap();
        let (status, review_view) = self
            .app
            .clone()
            .oneshot(
                Request::get("/api/checks/constraint-check/review")
                    .header(header::COOKIE, &self.operator)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_parts();
        assert_eq!(status.status, StatusCode::OK);
        let review_bytes = to_bytes(review_view, 128 * 1024).await.unwrap();
        let review_json: Value = serde_json::from_slice(&review_bytes).unwrap();
        review_json["evidenceRevisionDigest"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

struct ConstraintCase<'a> {
    module: &'a str,
    table: &'a str,
    method: Method,
    path: &'a str,
    body: Value,
}

async fn assert_custom_check_constraint_returns_400(
    pool: &ScratchPool,
    workspace: &str,
    app: &Router,
    cookie: &str,
    check_expr: &str,
    case: ConstraintCase<'_>,
) {
    let tag = &workspace[..12];
    let constraint = format!("fixture_reject_{}_{tag}", case.module);
    sqlx::query(&format!(
        "ALTER TABLE {} ADD CONSTRAINT {constraint} CHECK ({check_expr}) NOT VALID",
        case.table
    ))
    .execute(pool.pool())
    .await
    .unwrap();
    let (status, answer) = send_request(app, case.method, case.path, cookie, case.body).await;
    sqlx::query(&format!(
        "ALTER TABLE {} DROP CONSTRAINT IF EXISTS {constraint}",
        case.table
    ))
    .execute(pool.pool())
    .await
    .unwrap();
    assert_eq!(
        (status, answer["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_request")),
        "module {} ({}) returned {status} {answer}",
        case.module,
        case.table
    );
}

async fn assert_check_constraint_returns_400(
    pool: &ScratchPool,
    workspace: &str,
    app: &Router,
    cookie: &str,
    case: ConstraintCase<'_>,
) {
    let check_expr = format!("workspace_id <> '{workspace}'");
    assert_custom_check_constraint_returns_400(pool, workspace, app, cookie, &check_expr, case)
        .await;
}

struct InternalConstraintCase<'a> {
    label: &'a str,
    table: &'a str,
    check_expr: String,
    method: Method,
    path: &'a str,
    cookie: &'a str,
    body: Value,
    expected_code: &'a str,
}

async fn assert_constraint_returns_500_and_logs(
    pool: &ScratchPool,
    workspace: &str,
    app: &Router,
    case: InternalConstraintCase<'_>,
) {
    let tag = &workspace[..12];
    let constraint = format!("fixture_500_{}_{tag}", case.label);
    sqlx::query(&format!(
        "ALTER TABLE {} ADD CONSTRAINT {constraint} CHECK ({}) NOT VALID",
        case.table, case.check_expr
    ))
    .execute(pool.pool())
    .await
    .unwrap();
    let logs = LogBuffer::default();
    let subscriber = error_log_subscriber(logs.clone());
    let (status, answer) = send_request(app, case.method, case.path, case.cookie, case.body)
        .with_subscriber(subscriber)
        .await;
    sqlx::query(&format!(
        "ALTER TABLE {} DROP CONSTRAINT IF EXISTS {constraint}",
        case.table
    ))
    .execute(pool.pool())
    .await
    .unwrap();
    assert_eq!(
        (status, answer["error"].as_str()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some(case.expected_code)),
        "internal case {} ({}) returned {status} {answer}",
        case.label,
        case.table
    );
    let logged = logs.text();
    assert!(
        logged.contains("ERROR") && logged.contains(case.expected_code),
        "internal case {} ({}) must emit tracing::error! with code {}; got: {logged:?}",
        case.label,
        case.table,
        case.expected_code
    );
}

async fn run_input_constraint_violations_return_4xx_across_modules() {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run_scratch_pool(&url, "oc_err_4xx", 5, |scratch| async move {
        open_compliance_migrations::MIGRATOR
            .run(scratch.pool())
            .await
            .unwrap();
        input_constraint_violations_return_4xx_across_modules_in_scratch(scratch).await;
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn input_constraint_violations_return_4xx_across_modules() {
    run_input_constraint_violations_return_4xx_across_modules().await;
}

async fn input_constraint_violations_return_4xx_across_modules_in_scratch(scratch: ScratchPool) {
    let harness = TestHarness::from_scratch(&scratch).await;
    let pool = &scratch;
    let app = &harness.app;
    let workspace = &harness.workspace;
    let operator = &harness.operator;
    let reviewer = &harness.reviewer;
    let dates = &harness.dates;
    let check_digest = harness.seed_checks().await;

    // 1. identity / members
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "members",
            table: "workspace_member_profiles",
            method: Method::POST,
            path: "/api/members",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "newMemberId": "new-member",
                "displayName": "New Member",
                "role": "operator",
                "requestId": "req-members"
            }),
        },
    )
    .await;

    // 2. identity / api_tokens
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "api_tokens",
            table: "api_tokens",
            method: Method::POST,
            path: "/api/api-tokens",
            body: json!({
                "requestId": "req-tokens",
                "name": "CI token",
                "scopes": ["read_status"],
                "expiresOn": dates.expires_on
            }),
        },
    )
    .await;

    // 3. controls / control_register
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "control_register",
            table: "program_controls",
            method: Method::POST,
            path: "/api/controls",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-control",
                "title": "Access review",
                "objective": "Verify access",
                "scope": "Production",
                "ownerMemberId": "priya",
                "applicability": "applicable",
                "nextReviewOn": dates.next_review_on
            }),
        },
    )
    .await;

    // 4. controls / check_review
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        reviewer,
        ConstraintCase {
            module: "check_review",
            table: "review_dispositions",
            method: Method::POST,
            path: "/api/checks/constraint-check/review/disposition",
            body: json!({
                "workspaceId": workspace,
                "memberId": "auditor",
                "requestId": "req-review",
                "evidenceRevisionDigest": check_digest,
                "disposition": "accepted",
                "rationale": "Checked"
            }),
        },
    )
    .await;

    // 5. controls / evidence_documents
    {
        let doc_bytes = b"%PDF-1.7\n% constraint fixture\n".to_vec();
        let digest = evidence_store::sha256(&doc_bytes);
        let tag = &workspace[..12];
        let constraint = format!("fixture_reject_evidence_documents_{tag}");
        sqlx::query(&format!(
            "ALTER TABLE evidence_documents ADD CONSTRAINT {constraint}
             CHECK (workspace_id <> '{workspace}') NOT VALID"
        ))
        .execute(pool.pool())
        .await
        .unwrap();
        let path = format!(
            "/api/documents?workspaceId={workspace}&memberId=priya&requestId=req-doc\
             &title=Policy&classification=internal&ownerMemberId=priya\
             &fileName=policy.pdf&sha256=sha256:{digest}"
        );
        let (status, answer) = send_raw(
            app,
            Method::POST,
            &path,
            operator,
            "application/pdf",
            doc_bytes,
        )
        .await;
        sqlx::query(&format!(
            "ALTER TABLE evidence_documents DROP CONSTRAINT IF EXISTS {constraint}"
        ))
        .execute(pool.pool())
        .await
        .unwrap();
        assert_eq!(
            (status, answer["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_request")),
            "module evidence_documents returned {status} {answer}"
        );
    }

    // 6. controls / external_findings
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "external_findings",
            table: "external_findings",
            method: Method::POST,
            path: "/api/external-findings",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-finding",
                "title": "Pentest finding",
                "scope": "API",
                "testerMemberId": "tester",
                "remediationOwnerMemberId": "priya"
            }),
        },
    )
    .await;

    // 7. controls / framework_packs
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "framework_packs",
            table: "framework_pack_activations",
            method: Method::POST,
            path: "/api/framework-packs/shipped/aicpa-soc2-security/2017/activation",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-pack",
                "active": true
            }),
        },
    )
    .await;

    // 8. controls / custom_rules
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "custom_rules",
            table: "custom_rules",
            method: Method::POST,
            path: "/api/custom-rules",
            body: json!({
                "requestId": "req-custom-rule",
                "id": "custom-backup-check",
                "title": "Backup verification",
                "description": "Nightly restore verification",
                "passesWhen": "Restore succeeds",
                "failsWhen": "Restore fails",
                "cadenceHours": 24
            }),
        },
    )
    .await;

    // 9. controls / change_records
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "change_records",
            table: "change_records",
            method: Method::POST,
            path: "/api/changes",
            body: json!({
                "requestId": "req-change",
                "title": "Rotate IAM policy",
                "category": "cloud-console-and-iam",
                "changeType": "normal",
                "description": "Tighten read policy"
            }),
        },
    )
    .await;

    // 10. controls / vulnerabilities
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "vulnerabilities",
            table: "vulnerabilities",
            method: Method::POST,
            path: "/api/vulnerabilities",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-vuln",
                "source": "manual",
                "title": "Outdated TLS cipher",
                "description": "Disable CBC",
                "severity": "high",
                "foundAt": dates.past_week,
                "ownerMemberId": "priya"
            }),
        },
    )
    .await;

    // 11. remediation / remediation_tasks
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "remediation_tasks",
            table: "remediation_tasks",
            method: Method::POST,
            path: "/api/remediations",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-remediation",
                "sourceKind": "connector_check",
                "sourceId": "remediation-check",
                "ownerMemberId": "priya",
                "severity": "high"
            }),
        },
    )
    .await;

    // 12. audit / audit_engagement
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "audit_engagement",
            table: "audit_engagements",
            method: Method::POST,
            path: "/api/audit-engagements",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-engagement",
                "title": "Annual audit",
                "reviewerMemberId": "auditor",
                "periodFrom": dates.period_from,
                "periodUntil": dates.period_until,
                "accessStartsOn": dates.access_starts_on,
                "accessEndsOn": dates.access_ends_on,
                "selections": [{
                    "kind": "check",
                    "checkId": "constraint-check",
                    "evidenceRevisionDigest": check_digest
                }]
            }),
        },
    )
    .await;

    // 13. audit / vendors
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "vendors",
            table: "vendors",
            method: Method::POST,
            path: "/api/vendors",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-vendor",
                "name": "Acme Cloud",
                "service": "Managed storage",
                "ownerMemberId": "priya",
                "dataShared": "internal",
                "processingRole": "processor",
                "country": "United States"
            }),
        },
    )
    .await;

    // 14. audit / governance
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "governance",
            table: "internal_audits",
            method: Method::POST,
            path: "/api/internal-audits",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-audit",
                "title": "Q1 internal audit",
                "scope": "Core controls",
                "criteria": "ISO 27001",
                "plannedDate": dates.planned_date,
                "auditorName": "External Assessor",
                "independenceNote": "Independent third party"
            }),
        },
    )
    .await;

    // 15. audit / incidents
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "incidents",
            table: "incidents",
            method: Method::POST,
            path: "/api/incidents",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-incident",
                "title": "Suspicious login",
                "description": "Blocked token replay",
                "kind": "security",
                "severity": "medium",
                "detectedAt": dates.detected_at,
                "ownerMemberId": "priya"
            }),
        },
    )
    .await;

    // 16. audit / data_subject_requests
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "data_subject_requests",
            table: "data_subject_requests",
            method: Method::POST,
            path: "/api/data-subject-requests",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-dsr",
                "receivedOn": dates.past_week,
                "intakeChannel": "email",
                "processingRole": "controller",
                "requesterType": "customer_user",
                "requestTypes": ["access"],
                "summary": "Copy of personal data",
                "ownerMemberId": "priya"
            }),
        },
    )
    .await;

    // 17. audit / processing_activities
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "processing_activities",
            table: "processing_activities",
            method: Method::POST,
            path: "/api/processing-activities",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-ropa",
                "name": "Customer billing",
                "purpose": "Invoice processing",
                "role": "controller",
                "legalBasis": "contract",
                "ownerMemberId": "priya",
                "reviewIntervalDays": 365
            }),
        },
    )
    .await;

    // 18. audit / trust_center
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "trust_center",
            table: "trust_center_settings",
            method: Method::PUT,
            path: "/api/trust-center/settings",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "subprocessorsEnabled": true,
                "title": "Trust Center"
            }),
        },
    )
    .await;

    // 19. email_domain
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "email_domain",
            table: "email_domains",
            method: Method::POST,
            path: "/api/email-domains",
            body: json!({
                "name": "example.org",
                "sendsMail": true,
                "selectors": ["default"]
            }),
        },
    )
    .await;

    // 20. views / test_settings
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "test_settings",
            table: "test_settings",
            method: Method::PUT,
            path: "/api/test-catalog/google-workspace.all-users-2sv/settings/excluded_accounts",
            body: json!({
                "state": "operator",
                "value": { "kind": "names", "names": ["service-account-1"] }
            }),
        },
    )
    .await;

    // 21. controls / check_drafts
    let draft_id: i64 = sqlx::query_scalar(
        "INSERT INTO check_drafts
             (workspace_id, check_id, requested_by_member_id, request_id, request_digest,
              evidence_revision_digest, model, prompt_version, sources, citations)
         VALUES ($1, 'constraint-check', 'priya', 'req-seed-draft', $2, $3,
                 'fixture-model', 'follow-up-request-v1', '[]'::jsonb, '[]'::jsonb)
         RETURNING id",
    )
    .bind(workspace)
    .bind(&[7u8; 32][..])
    .bind(&check_digest)
    .fetch_one(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO check_draft_events
             (workspace_id, check_id, draft_id, version, action, text,
              actor_member_id, request_id, request_digest)
         VALUES ($1, 'constraint-check', $2, 1, 'generated', 'Follow up on missing evidence',
                 'priya', 'req-seed-draft', $3)",
    )
    .bind(workspace)
    .bind(draft_id)
    .bind(&[7u8; 32][..])
    .execute(pool.pool())
    .await
    .unwrap();
    let draft_decision_path = format!("/api/checks/constraint-check/drafts/{draft_id}/decisions");
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "check_drafts",
            table: "check_draft_events",
            method: Method::POST,
            path: &draft_decision_path,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-draft-dismiss",
                "version": 1,
                "decision": "dismiss"
            }),
        },
    )
    .await;

    // 22. audit / handoff_package
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "handoff_package",
            table: "handoff_signing_keys",
            method: Method::POST,
            path: "/api/handoff-signing-keys/rotate",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-handoff-rotate"
            }),
        },
    )
    .await;

    // 23. audit / platform_migration
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "platform_migration",
            table: "migration_upload_sessions",
            method: Method::POST,
            path: "/api/migrations/uploads",
            body: json!({
                "sourcePlatform": "drata",
                "fileName": "export.zip"
            }),
        },
    )
    .await;

    // 24. views / connector_inventory_routes (real client-input write: scope update)
    // Constrain only the client-supplied resource value so the server bootstrap `store::lock`
    // succeeds and `store::set_resources` hits the client-input write violation (400).
    let scope_check =
        format!("workspace_id <> '{workspace}' OR NOT ('example/rejected' = ANY(resources))");
    assert_custom_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        &scope_check,
        ConstraintCase {
            module: "connector_inventory",
            table: "connector_inventory",
            method: Method::PUT,
            path: "/api/connectors/inventory/github/scope",
            body: json!({
                "resources": ["example/rejected"]
            }),
        },
    )
    .await;

    // 25. github / github_schedule
    sqlx::query(
        "INSERT INTO github_check_schedules
             (workspace_id, installation_id, repository_id, start_at, interval_hours, enabled, next_due_at)
         VALUES ($1, 1, 1, statement_timestamp(), 24, true,
                 statement_timestamp() + interval '24 hours')",
    )
    .bind(workspace)
    .execute(pool.pool())
    .await
    .unwrap();
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "github",
            table: "github_check_schedules",
            method: Method::POST,
            path: "/api/connectors/github/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 26. google / google_routes
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "google",
            table: "google_workspace_schedules",
            method: Method::PUT,
            path: "/api/connectors/google-workspace/schedule",
            body: json!({
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 27. okta / okta_connector
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "okta",
            table: "okta_check_schedules",
            method: Method::POST,
            path: "/api/connectors/okta/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28. hr / rippling
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "hr",
            table: "rippling_check_schedules",
            method: Method::POST,
            path: "/api/connectors/rippling/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28a-d. heroku, render, digitalocean, mongodb_atlas: client-input schedule writes return 400.
    sqlx::query(
        "INSERT INTO heroku_connections
             (workspace_id, target_id, target_name, plan, sealed_token, connected_by_member_id)
         VALUES ($1, 'acc-constraint', 'Northwind Heroku', 'teams', $2, 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&b"fixture-sealed"[..])
    .execute(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO render_connections
             (workspace_id, target_id, target_name, plan, sealed_token, connected_by_member_id)
         VALUES ($1, 'tea-constraint', 'Northwind Render', 'pro', $2, 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&b"fixture-sealed"[..])
    .execute(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO digitalocean_connections
             (workspace_id, target_id, target_name, plan, sealed_token, connected_by_member_id)
         VALUES ($1, 'team-constraint', 'Northwind DO', 'standard', $2, 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&b"fixture-sealed"[..])
    .execute(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO mongodb_atlas_connections
             (workspace_id, target_id, target_name, client_id, sealed_client_secret, connected_by_member_id)
         VALUES ($1, '507f1f77bcf86cd799439011', 'Northwind Atlas', 'client-constraint', $2, 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&b"fixture-sealed"[..])
    .execute(pool.pool())
    .await
    .unwrap();
    for (module, table, path) in [
        (
            "heroku",
            "heroku_check_schedules",
            "/api/connectors/heroku/schedule",
        ),
        (
            "render",
            "render_check_schedules",
            "/api/connectors/render/schedule",
        ),
        (
            "digitalocean",
            "digitalocean_check_schedules",
            "/api/connectors/digitalocean/schedule",
        ),
        (
            "mongodb_atlas",
            "mongodb_atlas_check_schedules",
            "/api/connectors/mongodb-atlas/schedule",
        ),
    ] {
        assert_check_constraint_returns_400(
            pool,
            workspace,
            app,
            operator,
            ConstraintCase {
                module,
                table,
                method: Method::POST,
                path,
                body: json!({
                    "intervalHours": 24,
                    "enabled": false
                }),
            },
        )
        .await;
    }

    // 28e. crowdstrike-falcon / crowdstrike_falcon
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "crowdstrike_falcon",
            table: "crowdstrike_falcon_check_schedules",
            method: Method::POST,
            path: "/api/connectors/crowdstrike-falcon/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28f. microsoft-defender-endpoint / microsoft_defender_endpoint
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "microsoft_defender_endpoint",
            table: "microsoft_defender_endpoint_check_schedules",
            method: Method::POST,
            path: "/api/connectors/microsoft-defender-endpoint/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28g. datadog
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "datadog",
            table: "datadog_check_schedules",
            method: Method::POST,
            path: "/api/connectors/datadog/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28h. knowbe4 / knowbe4
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "knowbe4",
            table: "knowbe4_check_schedules",
            method: Method::POST,
            path: "/api/connectors/knowbe4/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28i. onepassword
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "onepassword",
            table: "onepassword_check_schedules",
            method: Method::POST,
            path: "/api/connectors/onepassword/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28j. pagerduty / pagerduty_connector
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "pagerduty_connector",
            table: "pagerduty_check_schedules",
            method: Method::POST,
            path: "/api/connectors/pagerduty/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28k. jira
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "jira",
            table: "jira_check_schedules",
            method: Method::POST,
            path: "/api/connectors/jira/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28l. linear
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "linear",
            table: "linear_check_schedules",
            method: Method::POST,
            path: "/api/connectors/linear/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28m. snyk
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "snyk",
            table: "snyk_check_schedules",
            method: Method::POST,
            path: "/api/connectors/snyk/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 29. azure_devops
    let sealed_placeholder: &[u8] = &[1u8];
    sqlx::query(
        "INSERT INTO azure_devops_connections
             (workspace_id, organization, auth_kind, sealed_secret, connected_by_member_id)
         VALUES ($1, 'northwind', 'pat', $2, 'priya')",
    )
    .bind(workspace)
    .bind(sealed_placeholder)
    .execute(pool.pool())
    .await
    .unwrap();
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "azure_devops",
            table: "azure_devops_connections",
            method: Method::POST,
            path: "/api/connectors/azure-devops/schedule",
            body: json!({
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 30. bitbucket
    sqlx::query(
        "INSERT INTO bitbucket_connections
             (workspace_id, bb_workspace, sealed_token, connected_by_member_id)
         VALUES ($1, 'northwind', $2, 'priya')",
    )
    .bind(workspace)
    .bind(sealed_placeholder)
    .execute(pool.pool())
    .await
    .unwrap();
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "bitbucket",
            table: "bitbucket_connections",
            method: Method::POST,
            path: "/api/connectors/bitbucket/schedule",
            body: json!({
                "intervalHours": 24,
                "scheduleEnabled": false
            }),
        },
    )
    .await;

    // 31. gitlab
    sqlx::query(
        "INSERT INTO gitlab_connections
             (workspace_id, base_url, sealed_token, connected_by_member_id)
         VALUES ($1, 'https://gitlab.northwind.example', $2, 'priya')",
    )
    .bind(workspace)
    .bind(sealed_placeholder)
    .execute(pool.pool())
    .await
    .unwrap();
    assert_check_constraint_returns_400(
        pool,
        workspace,
        app,
        operator,
        ConstraintCase {
            module: "gitlab",
            table: "gitlab_connections",
            method: Method::POST,
            path: "/api/connectors/gitlab/schedule",
            body: json!({
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 31a-e. aws, azure, entra, google-cloud, and slack: client-input schedule and choice
    //        writes turn PostgreSQL CHECK violations into 400 invalid_request.
    let migrated_app = layer_migrated_connectors(app.clone(), workspace);
    assert_check_constraint_returns_400(
        pool,
        workspace,
        &migrated_app,
        operator,
        ConstraintCase {
            module: "aws",
            table: "aws_check_schedules",
            method: Method::POST,
            path: "/api/connectors/aws/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;
    for (module, table, path) in [
        (
            "azure",
            "azure_check_schedules",
            "/api/connectors/azure/schedule",
        ),
        (
            "entra",
            "entra_check_schedules",
            "/api/connectors/entra/schedule",
        ),
        (
            "google_cloud",
            "google_cloud_schedules",
            "/api/connectors/google-cloud/schedule",
        ),
    ] {
        assert_check_constraint_returns_400(
            pool,
            workspace,
            &migrated_app,
            operator,
            ConstraintCase {
                module,
                table,
                method: Method::PUT,
                path,
                body: json!({
                    "intervalHours": 24,
                    "enabled": false
                }),
            },
        )
        .await;
    }
    sqlx::query(
        "INSERT INTO slack_connections
             (workspace_id, team_id, read_team_id, team_name, plan, sealed_token, granted_scopes,
              interval_hours, enterprise_install, sso_enforces_mfa, next_due_at,
              connected_by_member_id)
         VALUES ($1, 'T0NORTHWIND', 'T0NORTHWIND', 'Northwind', 'not_enterprise', $2,
                 ARRAY['users:read']::text[], 24, false, false,
                 statement_timestamp() + interval '24 hours', 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(sealed_placeholder)
    .execute(pool.pool())
    .await
    .unwrap();
    assert_check_constraint_returns_400(
        pool,
        workspace,
        &migrated_app,
        operator,
        ConstraintCase {
            module: "slack_schedule",
            table: "slack_connections",
            method: Method::POST,
            path: "/api/connectors/slack/schedule",
            body: json!({
                "intervalHours": 24,
                "maxOwnersAndAdmins": null
            }),
        },
    )
    .await;

    // 32. Unique constraint violation (SQLSTATE 23505) returns 409 Conflict instead of 500.
    {
        let tag = &workspace[..12];
        let index = format!("fixture_unique_controls_{tag}");
        let create_control = |req_id: &str| {
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": req_id,
                "title": "Unique title check",
                "objective": "Verify unique mapping",
                "scope": "Production",
                "ownerMemberId": "priya",
                "applicability": "applicable",
                "nextReviewOn": dates.next_review_on
            })
        };
        let (first_status, first_body) = send_json(
            app,
            Method::POST,
            "/api/controls",
            operator,
            create_control("req-uniq-1"),
        )
        .await;
        assert_eq!(first_status, StatusCode::CREATED, "{first_body}");
        sqlx::query(&format!(
            "CREATE UNIQUE INDEX {index} ON program_controls (workspace_id)
             WHERE workspace_id = '{workspace}'"
        ))
        .execute(pool.pool())
        .await
        .unwrap();
        let (dup_status, dup_body) = send_json(
            app,
            Method::POST,
            "/api/controls",
            operator,
            create_control("req-uniq-2"),
        )
        .await;
        sqlx::query(&format!("DROP INDEX IF EXISTS {index}"))
            .execute(pool.pool())
            .await
            .unwrap();
        assert_eq!(
            (dup_status, dup_body["error"].as_str()),
            (StatusCode::CONFLICT, Some("conflict")),
            "unique violation returned {dup_status} {dup_body}"
        );
    }
}

async fn run_not_null_violation_returns_500_and_logs_error() {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run_scratch_pool(&url, "oc_err_notnull", 5, |scratch| async move {
        open_compliance_migrations::MIGRATOR
            .run(scratch.pool())
            .await
            .unwrap();
        not_null_violation_returns_500_and_logs_error_in_scratch(scratch).await;
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn not_null_violation_returns_500_and_logs_error() {
    run_not_null_violation_returns_500_and_logs_error().await;
}

async fn not_null_violation_returns_500_and_logs_error_in_scratch(scratch: ScratchPool) {
    let harness = TestHarness::from_scratch(&scratch).await;
    let pool = &harness.pool;
    let workspace = &harness.workspace;
    let tag = &workspace[..12];
    let trigger_fn = format!("fixture_null_title_{tag}");
    let trigger = format!("fixture_null_title_trg_{tag}");

    // A BEFORE INSERT trigger scoped strictly to this workspace nulls a NOT NULL column so
    // PostgreSQL itself raises genuine SQLSTATE 23502 (not_null_violation) on a client-input write.
    sqlx::query(&format!(
        "CREATE OR REPLACE FUNCTION {trigger_fn}() RETURNS trigger AS $$
         BEGIN
             NEW.title := NULL;
             RETURN NEW;
         END;
         $$ LANGUAGE plpgsql"
    ))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(&format!(
        "CREATE TRIGGER {trigger}
         BEFORE INSERT ON program_controls
         FOR EACH ROW
         WHEN (NEW.workspace_id = '{workspace}')
         EXECUTE FUNCTION {trigger_fn}()"
    ))
    .execute(pool)
    .await
    .unwrap();

    let logs = LogBuffer::default();
    let subscriber = error_log_subscriber(logs.clone());
    let (status, answer) = send_json(
        &harness.app,
        Method::POST,
        "/api/controls",
        &harness.operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "req-not-null-23502",
            "title": "Trigger nulls this",
            "objective": "Verify 23502 maps to 500 and logs",
            "scope": "Production",
            "ownerMemberId": "priya",
            "applicability": "applicable",
            "nextReviewOn": harness.dates.next_review_on
        }),
    )
    .with_subscriber(subscriber)
    .await;

    sqlx::query(&format!(
        "DROP TRIGGER IF EXISTS {trigger} ON program_controls"
    ))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(&format!("DROP FUNCTION IF EXISTS {trigger_fn}()"))
        .execute(pool)
        .await
        .unwrap();

    assert_eq!(
        (status, answer["error"].as_str()),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Some("access_unavailable")
        ),
        "SQLSTATE 23502 returned {status} {answer}"
    );
    let logged = logs.text();
    assert!(
        logged.contains("ERROR") && logged.contains("access_unavailable"),
        "SQLSTATE 23502 must log tracing::error! with fallback code; got: {logged:?}"
    );
}

async fn run_internal_write_and_read_constraint_failures_return_500_and_log() {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run_scratch_pool(&url, "oc_err_500", 5, |scratch| async move {
        open_compliance_migrations::MIGRATOR
            .run(scratch.pool())
            .await
            .unwrap();
        internal_write_and_read_constraint_failures_return_500_and_log_in_scratch(scratch).await;
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn internal_write_and_read_constraint_failures_return_500_and_log() {
    run_internal_write_and_read_constraint_failures_return_500_and_log().await;
}

async fn internal_write_and_read_constraint_failures_return_500_and_log_in_scratch(
    scratch: ScratchPool,
) {
    let harness = TestHarness::from_scratch(&scratch).await;
    let pool = &scratch;
    let app = &harness.app;
    let workspace = &harness.workspace;
    let operator = &harness.operator;
    let reviewer = &harness.reviewer;
    let dates = &harness.dates;
    let ws_reject = format!("workspace_id <> '{workspace}'");
    let check_digest = harness.seed_checks().await;

    // --- Finding 323-2: internal writes & read queries in the six separated mappers ---

    // 1. members: internal access_events insert during POST /api/members.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "members_events",
            table: "access_events",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/members",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "newMemberId": "member-500-events",
                "displayName": "Events Failure",
                "role": "operator",
                "requestId": "req-member-500-events"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 2. members: internal access_codes insert during POST /api/members.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "members_codes",
            table: "access_codes",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/members",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "newMemberId": "member-500-codes",
                "displayName": "Codes Failure",
                "role": "operator",
                "requestId": "req-member-500-codes"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 3. github_remediation: internal access_events insert during POST /api/remediations/github.
    let gh_check_id = format!("github-approval-{}", "0".repeat(64));
    sqlx::query(
        "INSERT INTO github_check_schedules
             (workspace_id, installation_id, repository_id, start_at, interval_hours, enabled, next_due_at)
         VALUES ($1, 1, 1, statement_timestamp(), 24, true,
                 statement_timestamp() + interval '24 hours')",
    )
    .bind(workspace)
    .execute(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_scheduled_check_runs
             (workspace_id, id, installation_id, repository_id, due_at, window_from,
              rule_version, outcome, complete)
         VALUES ($1, 1, 1, 1, statement_timestamp(), statement_timestamp() - interval '1 hour',
                 '1', 'failed', true)",
    )
    .bind(workspace)
    .execute(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, 'GitHub failed check', 'Fixture', 'example/repo',
                 statement_timestamp(), 'failed', 'GitHub approval rule')",
    )
    .bind(workspace)
    .bind(&gh_check_id)
    .execute(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_scheduled_check_run_checks (workspace_id, run_id, check_id)
         VALUES ($1, 1, $2)",
    )
    .bind(workspace)
    .bind(&gh_check_id)
    .execute(pool.pool())
    .await
    .unwrap();
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "gh_rem_events",
            table: "access_events",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/remediations/github",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-gh-rem-500",
                "failureRunId": "1",
                "failureCheckId": gh_check_id,
                "ownerMemberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 4. handoff_package: internal access_events insert during key rotation.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "handoff_rotate_events",
            table: "access_events",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/handoff-signing-keys/rotate",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-rotate-500"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 5. audit_engagement / handoff_package: server-only `signing::active` key creation during
    //    `POST /api/audit-engagements/{id}/export`.
    let (eng_status, eng_body) = send_json(
        app,
        Method::POST,
        "/api/audit-engagements",
        operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "req-eng-500",
            "title": "Handoff export test",
            "reviewerMemberId": "auditor",
            "periodFrom": dates.period_from,
            "periodUntil": dates.period_until,
            "accessStartsOn": dates.access_starts_on,
            "accessEndsOn": dates.access_ends_on,
            "selections": [{
                "kind": "check",
                "checkId": "constraint-check",
                "evidenceRevisionDigest": check_digest
            }]
        }),
    )
    .await;
    assert_eq!(eng_status, StatusCode::CREATED, "{eng_body}");
    let engagement_id = eng_body["id"].as_str().unwrap();
    let release_path = format!("/api/audit-engagements/{engagement_id}/release");
    let (rel_status, rel_body) = send_json(
        app,
        Method::POST,
        &release_path,
        operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya"
        }),
    )
    .await;
    assert_eq!(rel_status, StatusCode::OK, "{rel_body}");
    let export_path = format!("/api/audit-engagements/{engagement_id}/export");
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "handoff_active_key",
            table: "handoff_signing_keys",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: &export_path,
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 6. check_review: internal access_events insert uses module fallback `review_unavailable`.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "check_review_events",
            table: "access_events",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/checks/constraint-check/review/disposition",
            cookie: reviewer,
            body: json!({
                "workspaceId": workspace,
                "memberId": "auditor",
                "requestId": "req-review-500",
                "evidenceRevisionDigest": check_digest,
                "disposition": "accepted",
                "rationale": "Checked"
            }),
            expected_code: "review_unavailable",
        },
    )
    .await;

    // 7. evidence_schedule/periods: class-22 (22P02) DB error inside PeriodPlan read CTE returns
    //    500 access_unavailable and logs (never 400 invalid_request).
    {
        let (ctrl_status, ctrl_body) = send_json(
            app,
            Method::POST,
            "/api/controls",
            operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-period-ctrl",
                "title": "Periodic read check",
                "objective": "Verify read CTE errors map to 500",
                "scope": "Production",
                "ownerMemberId": "priya",
                "applicability": "applicable",
                "nextReviewOn": dates.next_review_on
            }),
        )
        .await;
        assert_eq!(ctrl_status, StatusCode::CREATED, "{ctrl_body}");
        let control_id = ctrl_body["control"]["id"].as_str().unwrap();
        let control_id_num: i64 = control_id.parse().unwrap();
        let rev_path = format!("/api/controls/{control_id}/revisions");
        let (rev_status, rev_body) = send_json(
            app,
            Method::POST,
            &rev_path,
            operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-period-rev2",
                "expectedRevision": 1,
                "title": "Periodic read check",
                "objective": "Verify read CTE errors map to 500",
                "scope": "Production",
                "ownerMemberId": "priya",
                "applicability": "applicable",
                "nextReviewOn": dates.next_review_on,
                "evidenceCadence": "periodic_manual",
                "evidenceInterval": "monthly",
                "evidenceGraceDays": 5
            }),
        )
        .await;
        assert_eq!(rev_status, StatusCode::CREATED, "{rev_body}");
        let updated = sqlx::query(
            "UPDATE program_control_revisions
             SET definition = definition || '{\"evidenceGraceDays\":\"not-an-int\"}'::jsonb
             WHERE workspace_id = $1 AND control_id = $2 AND revision = 2",
        )
        .bind(workspace)
        .bind(control_id_num)
        .execute(pool.pool())
        .await
        .unwrap()
        .rows_affected();
        assert_eq!(updated, 1);

        let logs = LogBuffer::default();
        let subscriber = error_log_subscriber(logs.clone());
        let period_path = format!("/api/controls/{control_id}/evidence-periods");
        let (status, answer) = send_json(
            app,
            Method::POST,
            &period_path,
            operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-period-read-500",
                "expectedRevision": 2,
                "periodStart": dates.month_start
            }),
        )
        .with_subscriber(subscriber)
        .await;
        assert_eq!(
            (status, answer["error"].as_str()),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("access_unavailable")
            ),
            "periods read CTE 22P02 returned {status} {answer}"
        );
        let logged = logs.text();
        assert!(
            logged.contains("ERROR") && logged.contains("access_unavailable"),
            "periods read CTE 22P02 must log tracing::error!; got: {logged:?}"
        );
    }

    // 8. remediation_tasks: server-computed `store::verify` update returns 500 and logs
    //    (completing 6/6 separated mappers in Finding 323-2).
    {
        let (ef_status, ef_body) = send_json(
            app,
            Method::POST,
            "/api/external-findings",
            operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-rem-finding-500",
                "title": "Remediation verify finding",
                "scope": "API",
                "testerMemberId": "tester",
                "remediationOwnerMemberId": "priya"
            }),
        )
        .await;
        assert_eq!(ef_status, StatusCode::CREATED, "{ef_body}");
        let finding_id = ef_body["id"].as_str().unwrap();

        let (rem_status, rem_body) = send_json(
            app,
            Method::POST,
            "/api/remediations",
            operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-rem-open-500",
                "sourceKind": "external_finding",
                "sourceId": finding_id,
                "ownerMemberId": "priya",
                "severity": "high"
            }),
        )
        .await;
        assert_eq!(rem_status, StatusCode::OK, "{rem_body}");
        let task_id = rem_body["id"].as_str().unwrap();

        let fix_bytes = b"%PDF-1.7\n% remediation fix fixture\n".to_vec();
        let fix_digest = evidence_store::sha256(&fix_bytes);
        let fix_doc_path = format!(
            "/api/remediations/{task_id}/documents?workspaceId={workspace}&memberId=priya\
             &requestId=req-rem-doc-500&title=Fix&classification=internal\
             &fileName=fix.pdf&sha256=sha256:{fix_digest}"
        );
        let (doc_status, doc_body) = send_raw(
            app,
            Method::POST,
            &fix_doc_path,
            operator,
            "application/pdf",
            fix_bytes,
        )
        .await;
        assert_eq!(doc_status, StatusCode::CREATED, "{doc_body}");
        let doc_id = doc_body["document"]["id"].as_str().unwrap();

        let fix_path = format!("/api/remediations/{task_id}/fix");
        let (fix_status, fix_body) = send_json(
            app,
            Method::POST,
            &fix_path,
            operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "documentId": doc_id,
                "documentVersion": 1
            }),
        )
        .await;
        assert_eq!(fix_status, StatusCode::OK, "{fix_body}");

        let verify_path = format!("/api/remediations/{task_id}/verify");
        assert_constraint_returns_500_and_logs(
            pool,
            workspace,
            app,
            InternalConstraintCase {
                label: "rem_task_verify",
                table: "remediation_tasks",
                check_expr: ws_reject.clone(),
                method: Method::POST,
                path: &verify_path,
                cookie: operator,
                body: json!({
                    "workspaceId": workspace,
                    "memberId": "priya"
                }),
                expected_code: "access_unavailable",
            },
        )
        .await;
    }

    // --- Finding 323-3: server-computed and bodyless writes return 500 and log ---

    // 8. notifications: bodyless POST /api/notifications/test.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "notif_test",
            table: "notification_deliveries",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/notifications/test",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 9. connector_inventory: bodyless disconnect hitting bootstrap `store::lock`.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "inv_disconnect_lock",
            table: "connector_inventory",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/inventory/rippling/disconnect",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 10. connector_inventory: scope change hitting bootstrap `store::lock`.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "inv_scope_lock",
            table: "connector_inventory",
            check_expr: ws_reject.clone(),
            method: Method::PUT,
            path: "/api/connectors/inventory/github/scope",
            cookie: operator,
            body: json!({
                "resources": ["example/other"]
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 11. connector_inventory: bodyless disconnect hitting `store::set_connected` after `store::lock`.
    sqlx::query(
        "INSERT INTO connector_inventory (workspace_id, provider, resources, updated_by_member_id)
         VALUES ($1, 'rippling', ARRAY['rippling'], 'priya')
         ON CONFLICT (workspace_id, provider) DO NOTHING",
    )
    .bind(workspace)
    .execute(pool.pool())
    .await
    .unwrap();
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "inv_disconnect_set",
            table: "connector_inventory",
            check_expr: format!("disconnected_at IS NULL OR workspace_id <> '{workspace}'"),
            method: Method::POST,
            path: "/api/connectors/inventory/rippling/disconnect",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 12. google_routes: bodyless disconnect hitting `begin_ending`.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "google_disconnect_begin",
            table: "connector_inventory",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/google-workspace/disconnect",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 13. connector_inventory_routes: Google Workspace disconnect hitting `forget` (`access_events`).
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "google_disconnect_forget",
            table: "access_events",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/inventory/google_workspace/disconnect",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 14 & 15. api_tokens: bodyless `revoke` and server-minted idempotent replay update.
    let token_payload = json!({
        "requestId": "req-token-500",
        "name": "Server write token",
        "scopes": ["read_status"],
        "expiresOn": dates.expires_on
    });
    let (tok_status, tok_body) = send_json(
        app,
        Method::POST,
        "/api/api-tokens",
        operator,
        token_payload.clone(),
    )
    .await;
    assert_eq!(tok_status, StatusCode::OK, "{tok_body}");
    let token_id = tok_body["token"]["id"].as_str().unwrap();
    let revoke_path = format!("/api/api-tokens/{token_id}/revoke");
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "token_revoke",
            table: "api_tokens",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: &revoke_path,
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "token_replay",
            table: "api_tokens",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/api-tokens",
            cookie: operator,
            body: token_payload,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 16 & 17. email_domain: bodyless `clear_schedule` and `claim_now`.
    let (dom_status, dom_body) = send_json(
        app,
        Method::POST,
        "/api/email-domains",
        operator,
        json!({
            "name": "example.org",
            "sendsMail": true,
            "selectors": ["default"]
        }),
    )
    .await;
    assert!(dom_status.is_success(), "{dom_status} {dom_body}");
    sqlx::query(
        "INSERT INTO email_domain_schedules (workspace_id, interval_hours, next_due_at)
         VALUES ($1, 24, statement_timestamp() + interval '24 hours')
         ON CONFLICT (workspace_id) DO UPDATE
         SET interval_hours = 24, next_due_at = statement_timestamp() + interval '24 hours'",
    )
    .bind(workspace)
    .execute(pool.pool())
    .await
    .unwrap();
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "email_clear_schedule",
            table: "email_domain_schedules",
            check_expr: ws_reject.clone(),
            method: Method::DELETE,
            path: "/api/email-domains/schedule",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "email_claim_now",
            table: "email_domain_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/email-domains/run",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 18 & 19. rippling & okta: `claim_now` leases.
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "rippling_claim_now",
            table: "rippling_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/rippling/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "okta_claim_now",
            table: "okta_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/okta/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "crowdstrike_falcon_claim_now",
            table: "crowdstrike_falcon_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/crowdstrike-falcon/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "microsoft_defender_endpoint_claim_now",
            table: "microsoft_defender_endpoint_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/microsoft-defender-endpoint/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "datadog_claim_now",
            table: "datadog_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/datadog/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "knowbe4_claim_now",
            table: "knowbe4_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/knowbe4/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "onepassword_claim_now",
            table: "onepassword_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/onepassword/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "pagerduty_claim_now",
            table: "pagerduty_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/pagerduty/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "jira_claim_now",
            table: "jira_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/jira/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "linear_claim_now",
            table: "linear_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/linear/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "snyk_claim_now",
            table: "snyk_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/snyk/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 19a-d. heroku, render, digitalocean, mongodb_atlas: `claim_now` leases return 500 and log.
    sqlx::query(
        "INSERT INTO heroku_connections
             (workspace_id, target_id, target_name, plan, sealed_token, connected_by_member_id)
         VALUES ($1, 'acc-500', 'Northwind Heroku', 'teams', $2, 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&b"fixture-sealed"[..])
    .execute(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO render_connections
             (workspace_id, target_id, target_name, plan, sealed_token, connected_by_member_id)
         VALUES ($1, 'tea-500', 'Northwind Render', 'pro', $2, 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&b"fixture-sealed"[..])
    .execute(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO digitalocean_connections
             (workspace_id, target_id, target_name, plan, sealed_token, connected_by_member_id)
         VALUES ($1, 'team-500', 'Northwind DO', 'standard', $2, 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&b"fixture-sealed"[..])
    .execute(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO mongodb_atlas_connections
             (workspace_id, target_id, target_name, client_id, sealed_client_secret, connected_by_member_id)
         VALUES ($1, '507f1f77bcf86cd799439011', 'Northwind Atlas', 'client-500', $2, 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&b"fixture-sealed"[..])
    .execute(pool.pool())
    .await
    .unwrap();
    for (label, table, path) in [
        (
            "heroku_claim_now",
            "heroku_check_schedules",
            "/api/connectors/heroku/runs",
        ),
        (
            "render_claim_now",
            "render_check_schedules",
            "/api/connectors/render/runs",
        ),
        (
            "digitalocean_claim_now",
            "digitalocean_check_schedules",
            "/api/connectors/digitalocean/runs",
        ),
        (
            "mongodb_atlas_claim_now",
            "mongodb_atlas_check_schedules",
            "/api/connectors/mongodb-atlas/runs",
        ),
    ] {
        assert_constraint_returns_500_and_logs(
            pool,
            workspace,
            app,
            InternalConstraintCase {
                label,
                table,
                check_expr: ws_reject.clone(),
                method: Method::POST,
                path,
                cookie: operator,
                body: Value::Null,
                expected_code: "access_unavailable",
            },
        )
        .await;
    }

    // 19e-k. aws, azure, entra, google-cloud, and slack: internal run-claim, install-state,
    //        store-connection, and disconnect-health writes stay 500 access_unavailable and
    //        emit tracing::error!.
    let migrated_app = layer_migrated_connectors(app.clone(), workspace);
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        &migrated_app,
        InternalConstraintCase {
            label: "aws_claim_now",
            table: "aws_check_schedules",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/aws/runs",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    for (label, table, path) in [
        (
            "azure_claim_now",
            "azure_runs",
            "/api/connectors/azure/runs",
        ),
        (
            "entra_claim_now",
            "entra_runs",
            "/api/connectors/entra/runs",
        ),
        (
            "google_cloud_claim_now",
            "google_cloud_runs",
            "/api/connectors/google-cloud/runs",
        ),
    ] {
        assert_constraint_returns_500_and_logs(
            pool,
            workspace,
            &migrated_app,
            InternalConstraintCase {
                label,
                table,
                check_expr: ws_reject.clone(),
                method: Method::POST,
                path,
                cookie: operator,
                body: Value::Null,
                expected_code: "access_unavailable",
            },
        )
        .await;
    }
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        &migrated_app,
        InternalConstraintCase {
            label: "slack_save_install_state",
            table: "slack_install_states",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/slack/start",
            cookie: operator,
            body: json!({
                "intervalHours": 24,
                "maxOwnersAndAdmins": null
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    let (token_file_slack, _) = start_mock_slack(vec![(
        "auth.test",
        json!({
            "ok": true,
            "team_id": "T0NORTHWIND",
            "team": "Northwind"
        }),
    )])
    .await;
    let slack_token_file_config = crate::slack_connector::Config::fixture(
        workspace.to_owned(),
        crate::slack_connector::Install::TokenFile(
            crate::slack_connector::client::UserToken::parse("xoxp-1111-2222-3333-northwind")
                .unwrap(),
        ),
        token_file_slack,
    );
    let slack_token_file_app = app.clone().layer(Extension(slack_token_file_config));
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        &slack_token_file_app,
        InternalConstraintCase {
            label: "slack_store_connection",
            table: "slack_connections",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/slack/start",
            cookie: operator,
            body: json!({
                "intervalHours": 24,
                "maxOwnersAndAdmins": null
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    sqlx::query(
        "INSERT INTO slack_connections
             (workspace_id, team_id, read_team_id, team_name, plan, sealed_token, granted_scopes,
              interval_hours, enterprise_install, sso_enforces_mfa, next_due_at,
              connected_by_member_id)
         VALUES ($1, 'T0NORTHWIND', 'T0NORTHWIND', 'Northwind', 'not_enterprise', $2,
                 ARRAY['users:read']::text[], 24, false, false,
                 statement_timestamp() + interval '24 hours', 'priya')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&b"fixture-sealed"[..])
    .execute(pool.pool())
    .await
    .unwrap();
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        &migrated_app,
        InternalConstraintCase {
            label: "slack_disconnect_health",
            table: "connector_health_events",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/connectors/slack/disconnect",
            cookie: operator,
            body: Value::Null,
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 20. check_drafts: server-computed `store::close` uses module fallback `draft_unavailable`.
    let draft_id: i64 = sqlx::query_scalar(
        "INSERT INTO check_drafts
             (workspace_id, check_id, requested_by_member_id, request_id, request_digest,
              evidence_revision_digest, model, prompt_version, sources, citations)
         VALUES ($1, 'constraint-check', 'priya', 'req-seed-draft-500', $2, $3,
                 'fixture-model', 'follow-up-request-v1', '[]'::jsonb, '[]'::jsonb)
         RETURNING id",
    )
    .bind(workspace)
    .bind(&[8u8; 32][..])
    .bind(&check_digest)
    .fetch_one(pool.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO check_draft_events
             (workspace_id, check_id, draft_id, version, action, text,
              actor_member_id, request_id, request_digest)
         VALUES ($1, 'constraint-check', $2, 1, 'generated', 'Follow up on missing evidence',
                 'priya', 'req-seed-draft-500', $3)",
    )
    .bind(workspace)
    .bind(draft_id)
    .bind(&[8u8; 32][..])
    .execute(pool.pool())
    .await
    .unwrap();
    let draft_decision_path = format!("/api/checks/constraint-check/drafts/{draft_id}/decisions");
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "check_drafts_close",
            table: "check_drafts",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: &draft_decision_path,
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-draft-close-500",
                "version": 1,
                "decision": "dismiss"
            }),
            expected_code: "draft_unavailable",
        },
    )
    .await;

    // 21 & 22. data_subject_requests: zero-input `anonymise_one` and `run_retention`.
    let (dsr_status, dsr_body) = send_json(
        app,
        Method::POST,
        "/api/data-subject-requests",
        operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "req-dsr-500",
            "receivedOn": dates.dsr_closed_received_on,
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "customer_user",
            "requestTypes": ["access"],
            "summary": "Copy of personal data",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(dsr_status, StatusCode::CREATED, "{dsr_body}");
    let dsr_id = dsr_body["request"]["id"].as_str().unwrap();
    let dsr_id_num: i64 = dsr_id.parse().unwrap();
    sqlx::query(
        "UPDATE data_subject_requests
         SET closed_at = statement_timestamp(),
             closed_by_member_id = 'priya',
             outcome = 'fulfilled',
             responded_on = received_on,
             effective_due_on_at_close = initial_due_on,
             answered_late = false
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(dsr_id_num)
    .execute(pool.pool())
    .await
    .unwrap();
    let (set_status, set_body) = send_json(
        app,
        Method::PUT,
        "/api/data-subject-requests/settings",
        operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "retentionDays": 30
        }),
    )
    .await;
    assert_eq!(set_status, StatusCode::OK, "{set_body}");
    let anonymise_path = format!("/api/data-subject-requests/{dsr_id}/anonymise");
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "dsr_anonymise",
            table: "data_subject_requests",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: &anonymise_path,
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;
    assert_constraint_returns_500_and_logs(
        pool,
        workspace,
        app,
        InternalConstraintCase {
            label: "dsr_retention",
            table: "data_subject_requests",
            check_expr: ws_reject.clone(),
            method: Method::POST,
            path: "/api/data-subject-requests/retention/run",
            cookie: operator,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya"
            }),
            expected_code: "access_unavailable",
        },
    )
    .await;

    // 23. vulnerabilities: `materialize_expired_acceptance_if_needed` writing `vulnerability_history`.
    {
        let (vuln_status, vuln_body) = send_json(
            app,
            Method::POST,
            "/api/vulnerabilities",
            operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-vuln-exp-500",
                "source": "manual",
                "title": "Expired acceptance fixture",
                "description": "Triggers materialize_expired_acceptance_if_needed",
                "severity": "high",
                "foundAt": dates.past_week,
                "ownerMemberId": "priya"
            }),
        )
        .await;
        assert_eq!(vuln_status, StatusCode::CREATED, "{vuln_body}");
        let vuln_id = vuln_body["vulnerability"]["id"].as_str().unwrap();
        let vuln_id_num: i64 = vuln_id.parse().unwrap();
        sqlx::query(
            "UPDATE vulnerabilities
             SET status = 'accepted',
                 accepted_expires_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 1
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(vuln_id_num)
        .execute(pool.pool())
        .await
        .unwrap();

        let vuln_fix_path = format!("/api/vulnerabilities/{vuln_id}/fix");
        assert_constraint_returns_500_and_logs(
            pool,
            workspace,
            app,
            InternalConstraintCase {
                label: "vuln_expired_history",
                table: "vulnerability_history",
                check_expr: ws_reject,
                method: Method::POST,
                path: &vuln_fix_path,
                cookie: operator,
                body: json!({
                    "workspaceId": workspace,
                    "memberId": "priya",
                    "requestId": "req-vuln-fix-500",
                    "evidenceNote": "Patched"
                }),
                expected_code: "access_unavailable",
            },
        )
        .await;
    }
}

async fn send_token_upload(
    app: &Router,
    control_id: &str,
    token: &str,
    evidence_on: NaiveDate,
    (key, title, bytes): (&str, &str, &[u8]),
) -> (StatusCode, Value) {
    let digest = evidence_store::sha256(bytes);
    let uri = format!(
        "/api/v1/controls/{control_id}/files?title={title}&classification=internal\
         &fileName={key}.pdf&sha256=sha256:{digest}&evidenceOn={evidence_on}"
    );
    let response = app
        .clone()
        .oneshot(
            Request::post(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/pdf")
                .header("Idempotency-Key", key)
                .body(Body::from(bytes.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (status, json)
}

async fn run_evidence_upload_preserves_non_idempotency_409_conflicts() {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run_scratch_pool(&url, "oc_err_upload", 5, |scratch| async move {
        open_compliance_migrations::MIGRATOR
            .run(scratch.pool())
            .await
            .unwrap();
        evidence_upload_preserves_non_idempotency_409_conflicts_in_scratch(scratch).await;
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn evidence_upload_preserves_non_idempotency_409_conflicts() {
    run_evidence_upload_preserves_non_idempotency_409_conflicts().await;
}

async fn evidence_upload_preserves_non_idempotency_409_conflicts_in_scratch(scratch: ScratchPool) {
    let harness = TestHarness::from_scratch(&scratch).await;
    let pool = &harness.pool;
    let app = &harness.app;
    let workspace = &harness.workspace;
    let operator = &harness.operator;
    let dates = &harness.dates;

    let (ctrl_status, ctrl_body) = send_json(
        app,
        Method::POST,
        "/api/controls",
        operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "req-upload-ctrl",
            "title": "Evidence upload conflict test",
            "objective": "Verify non-idempotency 409 conflicts keep ErrorCode::Conflict",
            "scope": "Production",
            "ownerMemberId": "priya",
            "applicability": "applicable",
            "nextReviewOn": dates.next_review_on
        }),
    )
    .await;
    assert_eq!(ctrl_status, StatusCode::CREATED, "{ctrl_body}");
    let control_id = ctrl_body["control"]["id"].as_str().unwrap();

    let (tok_status, tok_body) = send_json(
        app,
        Method::POST,
        "/api/api-tokens",
        operator,
        json!({
            "requestId": "req-upload-token",
            "name": "Upload conflict token",
            "scopes": ["upload_evidence"],
            "controls": [control_id],
            "expiresOn": dates.expires_on
        }),
    )
    .await;
    assert_eq!(tok_status, StatusCode::OK, "{tok_body}");
    let token = tok_body["value"].as_str().unwrap();

    // First upload succeeds and creates one evidence_documents row in this workspace.
    let (first_status, first_body) = send_token_upload(
        app,
        control_id,
        token,
        dates.past_week,
        (
            "upload-key-1",
            "First",
            b"%PDF-1.7\n% first upload fixture\n".as_slice(),
        ),
    )
    .await;
    assert_eq!(first_status, StatusCode::CREATED, "{first_body}");

    // Trigger a non-idempotency 23505 conflict on evidence_documents for a fresh idempotency key.
    let tag = &workspace[..12];
    let index = format!("fixture_unique_ev_docs_{tag}");
    sqlx::query(&format!(
        "CREATE UNIQUE INDEX {index} ON evidence_documents (workspace_id)
         WHERE workspace_id = '{workspace}'"
    ))
    .execute(pool)
    .await
    .unwrap();
    let (db_conflict_status, db_conflict_body) = send_token_upload(
        app,
        control_id,
        token,
        dates.past_week,
        (
            "upload-key-2",
            "Second",
            b"%PDF-1.7\n% second upload fixture\n".as_slice(),
        ),
    )
    .await;
    sqlx::query(&format!("DROP INDEX IF EXISTS {index}"))
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(
        (db_conflict_status, db_conflict_body["error"].as_str()),
        (StatusCode::CONFLICT, Some("conflict")),
        "non-idempotency DB 409 must keep conflict, got {db_conflict_status} {db_conflict_body}"
    );

    // Genuine key reuse with a different payload still returns 409 idempotency_key_reused.
    let (reused_status, reused_body) = send_token_upload(
        app,
        control_id,
        token,
        dates.past_week,
        (
            "upload-key-1",
            "Changed",
            b"%PDF-1.7\n% mismatched replay fixture\n".as_slice(),
        ),
    )
    .await;
    assert_eq!(
        (reused_status, reused_body["error"].as_str()),
        (StatusCode::CONFLICT, Some("idempotency_key_reused")),
        "genuine key reuse must return idempotency_key_reused, got {reused_status} {reused_body}"
    );
}

fn layer_migrated_connectors(app: Router, workspace: &str) -> Router {
    let aws_values = std::collections::HashMap::from([
        ("OPEN_COMPLIANCE_AWS_WORKSPACE", workspace.to_owned()),
        ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", "111122223333".to_owned()),
    ]);
    let aws_config = crate::aws_connector::Config::from_settings(
        |key| aws_values.get(key).cloned(),
        false,
        true,
    )
    .unwrap()
    .unwrap();
    let azure_config = Arc::new(crate::azure::Config {
        workspace: workspace.to_owned(),
        tenant_id: "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356".to_owned(),
        subscriptions: vec!["0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01".to_owned()],
        credentials: crate::azure::Credentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".to_owned(),
            file: PathBuf::from("/nonexistent/open-compliance-azure-secret"),
        },
        parameters: crate::azure::Parameters::default(),
    });
    let entra_config = Arc::new(crate::entra::Config {
        workspace: workspace.to_owned(),
        tenant_id: "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356".to_owned(),
        accounts: vec!["0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01".to_owned()],
        credentials: crate::entra::Credentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".to_owned(),
            file: PathBuf::from("/nonexistent/open-compliance-entra-secret"),
        },
    });
    let gcp_config = Arc::new(crate::google_cloud::Config {
        workspace: workspace.to_owned(),
        scope: crate::google_cloud::Scope::Projects(vec!["northwind-prod-421".to_owned()]),
        credentials: crate::google_cloud::auth::Credentials::KeyFile(PathBuf::from(
            "/nonexistent/open-compliance-gcp.json",
        )),
        parameters: crate::google_cloud::Parameters::default(),
    });
    let slack_client =
        crate::slack_connector::client::Slack::new(Url::parse("http://127.0.0.1/").unwrap())
            .unwrap();
    let slack_config = crate::slack_connector::Config::fixture(
        workspace.to_owned(),
        crate::slack_connector::Install::OAuth {
            client_id: "1111.2222".to_owned(),
            client_secret: crate::slack_connector::ClientSecret::new(
                "northwind-client-secret".to_owned(),
            ),
            redirect_uri: "https://compliance.northwind.example/api/connectors/slack/callback"
                .to_owned(),
        },
        slack_client,
    );
    app.layer(Extension(aws_config))
        .layer(Extension(azure_config))
        .layer(Extension(entra_config))
        .layer(Extension(gcp_config))
        .layer(Extension(slack_config))
}

async fn start_mock_slack(
    replies: Vec<(&'static str, Value)>,
) -> (
    crate::slack_connector::client::Slack,
    Arc<Mutex<Vec<String>>>,
) {
    let mut map: std::collections::HashMap<String, std::collections::VecDeque<Value>> =
        std::collections::HashMap::new();
    for (method, body) in replies {
        map.entry(method.to_owned()).or_default().push_back(body);
    }
    let queue = Arc::new(Mutex::new(map));
    let calls = Arc::new(Mutex::new(Vec::<String>::new()));
    let q = Arc::clone(&queue);
    let c = Arc::clone(&calls);
    let server = Router::new().route(
        "/api/{method}",
        axum::routing::post(
            move |axum::extract::Path(method): axum::extract::Path<String>| {
                let q = Arc::clone(&q);
                let c = Arc::clone(&c);
                async move {
                    c.lock().unwrap().push(method.clone());
                    let reply = q
                        .lock()
                        .unwrap()
                        .get_mut(&method)
                        .and_then(|list| list.pop_front())
                        .unwrap_or_else(|| json!({ "ok": true }));
                    axum::Json(reply)
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, server).await.unwrap();
    });
    let slack = crate::slack_connector::client::Slack::new(
        Url::parse(&format!("http://{address}/api/")).unwrap(),
    )
    .unwrap();
    (slack, calls)
}

async fn send_form_redirect(
    app: &Router,
    path: &str,
    cookie: &str,
    form: &str,
) -> (StatusCode, Option<String>) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    (status, location)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn aws_connector_real_router_error_paths() {
    let harness = TestHarness::new().await;
    let aws_values = std::collections::HashMap::from([
        ("OPEN_COMPLIANCE_AWS_WORKSPACE", harness.workspace.clone()),
        ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", "111122223333".to_owned()),
    ]);
    let aws_config = crate::aws_connector::Config::from_settings(
        |key| aws_values.get(key).cloned(),
        false,
        true,
    )
    .unwrap()
    .unwrap();
    let app = harness.app.clone().layer(Extension(aws_config));

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/aws/schedule",
        &harness.operator,
        json!({
            "workspaceId": harness.workspace,
            "memberId": "priya",
            "intervalHours": 0,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_schedule_interval" }));

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/aws/schedule",
        &harness.operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_request" }));

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/aws/runs",
        &harness.operator,
        json!({
            "workspaceId": harness.workspace,
            "memberId": "someone-else"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({ "error": "permission_denied" }));

    sqlx::query(
        "INSERT INTO aws_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, lease_until, claim_fence,
              updated_by_member_id)
         VALUES ($1, 24, true, statement_timestamp() + interval '24 hours',
                 statement_timestamp() + interval '170 seconds', 1, 'priya')",
    )
    .bind(&harness.workspace)
    .execute(&harness.pool)
    .await
    .unwrap();
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/aws/runs",
        &harness.operator,
        json!({
            "workspaceId": harness.workspace,
            "memberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({ "error": "aws_run_in_progress" }));

    let (status, body) = send_json(
        &harness.app,
        Method::POST,
        "/api/connectors/aws/schedule",
        &harness.operator,
        json!({
            "workspaceId": harness.workspace,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "not_found" }));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn azure_connector_real_router_error_paths() {
    let harness = TestHarness::new().await;
    let azure_config = Arc::new(crate::azure::Config {
        workspace: harness.workspace.clone(),
        tenant_id: "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356".to_owned(),
        subscriptions: vec!["0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01".to_owned()],
        credentials: crate::azure::Credentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".to_owned(),
            file: PathBuf::from("/nonexistent/open-compliance-azure-secret"),
        },
        parameters: crate::azure::Parameters::default(),
    });
    let app = harness.app.clone().layer(Extension(azure_config.clone()));

    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/connectors/azure/schedule",
        &harness.operator,
        json!({ "intervalHours": 0, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_schedule_interval" }));

    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/connectors/azure/schedule",
        &harness.operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_request" }));

    let mut tx = harness.pool.begin().await.unwrap();
    crate::azure::schedule::claim_requested(&mut tx, &azure_config, "priya")
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/azure/runs",
        &harness.operator,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({ "error": "azure_run_in_progress" }));

    let (status, body) = send_json(
        &harness.app,
        Method::PUT,
        "/api/connectors/azure/schedule",
        &harness.operator,
        json!({ "intervalHours": 24, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "not_found" }));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn entra_connector_real_router_error_paths() {
    let harness = TestHarness::new().await;
    let entra_config = Arc::new(crate::entra::Config {
        workspace: harness.workspace.clone(),
        tenant_id: "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356".to_owned(),
        accounts: vec!["0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01".to_owned()],
        credentials: crate::entra::Credentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".to_owned(),
            file: PathBuf::from("/nonexistent/open-compliance-entra-secret"),
        },
    });
    let app = harness.app.clone().layer(Extension(entra_config.clone()));

    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/connectors/entra/schedule",
        &harness.operator,
        json!({ "intervalHours": 0, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_schedule_interval" }));

    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/connectors/entra/schedule",
        &harness.operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_request" }));

    let mut tx = harness.pool.begin().await.unwrap();
    crate::entra::schedule::claim_requested(&mut tx, &entra_config, "priya")
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/entra/runs",
        &harness.operator,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({ "error": "entra_run_in_progress" }));

    let (status, body) = send_json(
        &harness.app,
        Method::POST,
        "/api/connectors/entra/runs",
        &harness.operator,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "not_found" }));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn google_cloud_connector_real_router_error_paths() {
    let harness = TestHarness::new().await;
    let gcp_config = Arc::new(crate::google_cloud::Config {
        workspace: harness.workspace.clone(),
        scope: crate::google_cloud::Scope::Projects(vec!["northwind-prod-421".to_owned()]),
        credentials: crate::google_cloud::auth::Credentials::KeyFile(PathBuf::from(
            "/nonexistent/open-compliance-gcp.json",
        )),
        parameters: crate::google_cloud::Parameters::default(),
    });
    let app = harness.app.clone().layer(Extension(gcp_config.clone()));

    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/connectors/google-cloud/schedule",
        &harness.operator,
        json!({ "intervalHours": 0, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_schedule_interval" }));

    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/connectors/google-cloud/schedule",
        &harness.operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_request" }));

    let mut tx = harness.pool.begin().await.unwrap();
    crate::google_cloud::schedule::claim_requested(&mut tx, &gcp_config, "priya")
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/google-cloud/runs",
        &harness.operator,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({ "error": "google_cloud_run_in_progress" }));

    let (status, body) = send_json(
        &harness.app,
        Method::POST,
        "/api/connectors/google-cloud/runs",
        &harness.operator,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "not_found" }));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn slack_connector_real_router_error_paths() {
    let harness = TestHarness::new().await;
    let slack_client =
        crate::slack_connector::client::Slack::new(Url::parse("http://127.0.0.1/").unwrap())
            .unwrap();
    let slack_config = crate::slack_connector::Config::fixture(
        harness.workspace.clone(),
        crate::slack_connector::Install::OAuth {
            client_id: "1111.2222".to_owned(),
            client_secret: crate::slack_connector::ClientSecret::new(
                "northwind-client-secret".to_owned(),
            ),
            redirect_uri: "https://compliance.northwind.example/api/connectors/slack/callback"
                .to_owned(),
        },
        slack_client,
    );
    let app = harness.app.clone().layer(Extension(slack_config));

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/schedule",
        &harness.operator,
        json!({ "intervalHours": 0, "maxOwnersAndAdmins": null }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_slack_schedule" }));

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/schedule",
        &harness.operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_slack_connection" }));

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/start",
        &harness.operator,
        json!({
            "intervalHours": 24,
            "maxOwnersAndAdmins": null,
            "enterpriseInstall": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body,
        json!({ "error": "slack_enterprise_install_unavailable" })
    );

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/run",
        &harness.operator,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "not_found" }));

    // Real-router OAuth /complete error forwarding: malformed callback, mismatched team, and
    // upstream Slack identity violating a slack_connections CHECK constraint (must stay
    // access_unavailable and log tracing::error!, never silently map to invalid_request).
    let (status, location) = send_form_redirect(
        &app,
        "/api/connectors/slack/complete",
        &harness.operator,
        "state=not-a-valid-state&code=1111.2222.abcdef",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/slack?slackError=invalid_slack_connection")
    );

    let (mock_slack, slack_calls) = start_mock_slack(vec![
        (
            "oauth.v2.access",
            json!({
                "ok": true,
                "authed_user": {
                    "access_token": "xoxp-1111-2222-3333-northwind",
                    "scope": "users:read,users:read.email"
                },
                "team": { "id": "T0OTHER" },
                "enterprise": null,
                "is_enterprise_install": false
            }),
        ),
        ("auth.revoke", json!({ "ok": true })),
        (
            "oauth.v2.access",
            json!({
                "ok": true,
                "authed_user": {
                    "access_token": "xoxp-1111-2222-3333-northwind",
                    "scope": "users:read,users:read.email"
                },
                "team": { "id": "T0NORTHWIND" },
                "enterprise": null,
                "is_enterprise_install": false
            }),
        ),
        (
            "auth.test",
            json!({
                "ok": true,
                "team_id": "T0NORTHWIND",
                "team": "A".repeat(300)
            }),
        ),
        ("auth.revoke", json!({ "ok": true })),
    ])
    .await;
    let oauth_config = crate::slack_connector::Config::fixture(
        harness.workspace.clone(),
        crate::slack_connector::Install::OAuth {
            client_id: "1111.2222".to_owned(),
            client_secret: crate::slack_connector::ClientSecret::new(
                "northwind-client-secret".to_owned(),
            ),
            redirect_uri: "https://compliance.northwind.example/api/connectors/slack/callback"
                .to_owned(),
        },
        mock_slack,
    );
    let oauth_app = harness.app.clone().layer(Extension(oauth_config));

    let start_oauth = || async {
        let (start_status, start_body) = send_json(
            &oauth_app,
            Method::POST,
            "/api/connectors/slack/start",
            &harness.operator,
            json!({ "intervalHours": 24, "maxOwnersAndAdmins": null }),
        )
        .await;
        assert_eq!(start_status, StatusCode::OK, "{start_body}");
        let url = Url::parse(start_body["authorizationUrl"].as_str().unwrap()).unwrap();
        url.query_pairs()
            .find(|(key, _)| key == "state")
            .unwrap()
            .1
            .into_owned()
    };

    let state_mismatch = start_oauth().await;
    let (status, location) = send_form_redirect(
        &oauth_app,
        "/api/connectors/slack/complete",
        &harness.operator,
        &format!("state={state_mismatch}&code=1111.2222.abcdef"),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/slack?slackError=slack_team_mismatch")
    );

    let state_oversized_team = start_oauth().await;
    let logs = LogBuffer::default();
    let subscriber = error_log_subscriber(logs.clone());
    let (status, location) = send_form_redirect(
        &oauth_app,
        "/api/connectors/slack/complete",
        &harness.operator,
        &format!("state={state_oversized_team}&code=1111.2222.abcdef"),
    )
    .with_subscriber(subscriber)
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/slack?slackError=access_unavailable"),
        "OAuth complete DB constraint from Slack identity must report access_unavailable"
    );
    let logged = logs.text();
    assert!(
        logged.contains("ERROR") && logged.contains("access_unavailable"),
        "OAuth complete DB constraint failure must log tracing::error!; got: {logged:?}"
    );
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM slack_connections WHERE workspace_id = $1")
            .bind(&harness.workspace)
            .fetch_one(&harness.pool)
            .await
            .unwrap();
    assert_eq!(stored, 0);
    let revokes = slack_calls
        .lock()
        .unwrap()
        .iter()
        .filter(|method| method.as_str() == "auth.revoke")
        .count();
    assert_eq!(revokes, 2);

    // Real-router TokenFile /start when upstream Slack identity violates the slack_connections
    // team_name length CHECK constraint: must return 500 access_unavailable and log
    // tracing::error!, never silently map to 400 invalid_request.
    let (token_file_slack, _) = start_mock_slack(vec![(
        "auth.test",
        json!({
            "ok": true,
            "team_id": "T0NORTHWIND",
            "team": "A".repeat(300)
        }),
    )])
    .await;
    let token_file_config = crate::slack_connector::Config::fixture(
        harness.workspace.clone(),
        crate::slack_connector::Install::TokenFile(
            crate::slack_connector::client::UserToken::parse("xoxp-1111-2222-3333-northwind")
                .unwrap(),
        ),
        token_file_slack,
    );
    let token_file_app = harness.app.clone().layer(Extension(token_file_config));
    let logs = LogBuffer::default();
    let subscriber = error_log_subscriber(logs.clone());
    let (status, body) = send_json(
        &token_file_app,
        Method::POST,
        "/api/connectors/slack/start",
        &harness.operator,
        json!({ "intervalHours": 24, "maxOwnersAndAdmins": null }),
    )
    .with_subscriber(subscriber)
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body, json!({ "error": "access_unavailable" }));
    let logged = logs.text();
    assert!(
        logged.contains("ERROR") && logged.contains("access_unavailable"),
        "TokenFile start DB constraint from Slack identity must log tracing::error!; got: {logged:?}"
    );
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM slack_connections WHERE workspace_id = $1")
            .bind(&harness.workspace)
            .fetch_one(&harness.pool)
            .await
            .unwrap();
    assert_eq!(stored, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ddl_isolation_error_contract_4xx_does_not_block_shared_main_readers() {
    crate::test_support::ddl_isolation_tests::assert_isolated_from_shared_table_reader(
        "audit_engagements",
        run_input_constraint_violations_return_4xx_across_modules,
        "SELECT count(*) FROM pg_constraint con
         JOIN pg_class c ON c.oid = con.conrelid
         WHERE c.relnamespace = 'public'::regnamespace
           AND c.relname = 'audit_engagements'
           AND con.conname LIKE 'fixture_reject_%'",
    )
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ddl_isolation_error_contract_not_null_does_not_block_shared_main_readers() {
    crate::test_support::ddl_isolation_tests::assert_isolated_from_shared_table_reader(
        "program_controls",
        run_not_null_violation_returns_500_and_logs_error,
        "SELECT count(*) FROM pg_trigger t
         JOIN pg_class c ON c.oid = t.tgrelid
         WHERE c.relnamespace = 'public'::regnamespace
           AND c.relname = 'program_controls'
           AND t.tgname LIKE 'fixture_null_title_trg_%'",
    )
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ddl_isolation_error_contract_500_does_not_block_shared_main_readers() {
    crate::test_support::ddl_isolation_tests::assert_isolated_from_shared_table_reader(
        "access_events",
        run_internal_write_and_read_constraint_failures_return_500_and_log,
        "SELECT count(*) FROM pg_constraint con
         JOIN pg_class c ON c.oid = con.conrelid
         WHERE c.relnamespace = 'public'::regnamespace
           AND c.relname = 'access_events'
           AND con.conname LIKE 'fixture_500_%'",
    )
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ddl_isolation_error_contract_upload_conflict_does_not_block_shared_main_readers() {
    crate::test_support::ddl_isolation_tests::assert_isolated_from_shared_table_reader(
        "evidence_documents",
        run_evidence_upload_preserves_non_idempotency_409_conflicts,
        "SELECT count(*) FROM pg_indexes
         WHERE schemaname = 'public'
           AND tablename = 'evidence_documents'
           AND indexname LIKE 'fixture_unique_ev_docs_%'",
    )
    .await;
}
