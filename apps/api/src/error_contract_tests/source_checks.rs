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
        vec!["crates/core/src/validation.rs:10".to_owned()],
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
