use super::*;

fn walk_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            // Skip test directories; crates/github/src/github_tests is production code.
            if name == "tests" || name == "error_contract_tests" {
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
            if rel == "src/router.rs" && line.contains("pub(crate) fn api_routes(") {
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
        vec!["crates/core/src/validation.rs:12".to_owned()],
        "valid_id must have one definition used by both CLI and routes"
    );
    assert!(
        lib_saw_api_routes,
        "non_test_lines must scan apps/api/src/router.rs production code"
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
        body_limit_files.contains("src/router/system.rs")
            && body_limit_files.contains("crates/controls/src/routes/controls.rs")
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
