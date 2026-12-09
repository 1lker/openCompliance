//! Regression tests and source guards for IAN-600: shared-database DDL isolation and bounded
//! PostgreSQL `lock_timeout` on test pools.

use std::{
    collections::BTreeSet,
    fs,
    future::Future,
    path::{Path, PathBuf},
    time::Instant,
};

use open_compliance_core::scratch_database::{ScratchDatabase, default_lock_timeout};
use sqlx::PgPool;

const MAIN_DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

/// Preexisting shared-DB DDL test files deferred to avoid conflicting with in-flight PRs
/// (IAN-586 and IAN-563 both modify `error_contract_tests.rs`). Once those tests are moved onto
/// `ScratchDatabase::run`, the stale-entry check below fails until this entry is removed.
const PREEXISTING_SHARED_DB_DDL_FILES: &[&str] = &["src/error_contract_tests.rs"];

const KNOWN_SCANNED_FILES: &[&str] = &[
    "src/evidence_documents/tests.rs",
    "src/external_findings/report_files/tests.rs",
    "src/control_register/tests/activity.rs",
    "src/error_contract_tests.rs",
    "src/github_routes/tests/writer_policy_lock.rs",
    "tests/cli/check_deployment.rs",
    "tests/cli/recovery_script_fixes.rs",
];

/// Acquires an `AccessShareLock` on `table` in the shared `_main` database, holds that
/// transaction open while running `run_test(url)` under a bounded timeout
/// (`default_lock_timeout()`), verifies a second `_main` reader on `table` is not blocked behind a
/// queued DDL lock and that `leftover_check_sql` returns `0`, and ALWAYS rolls back the holder
/// transaction before asserting so a failing check never wedges `_main`.
pub(crate) async fn assert_isolated_from_shared_table_reader<F, Fut>(
    table: &str,
    run_test: F,
    leftover_check_sql: &str,
) where
    F: FnOnce(String) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let url = std::env::var(MAIN_DATABASE).unwrap();
    let pool = crate::test_support::connect_and_migrate_env(MAIN_DATABASE).await;
    let bound = default_lock_timeout();

    let mut tx_holder = pool.begin().await.unwrap();
    sqlx::query(&format!("SELECT 1 FROM {table} LIMIT 1"))
        .fetch_optional(&mut *tx_holder)
        .await
        .unwrap();

    let mut handle = tokio::spawn(run_test(url));
    let run_outcome = tokio::time::timeout(bound, &mut handle).await;
    if run_outcome.is_err() {
        handle.abort();
    }

    let (second_reader, leftovers) = if matches!(&run_outcome, Ok(Ok(()))) {
        let reader = tokio::time::timeout(
            bound,
            sqlx::query(&format!("SELECT 1 FROM {table} LIMIT 1")).fetch_optional(&pool),
        )
        .await;
        let leftover_count: Result<i64, sqlx::Error> = sqlx::query_scalar(leftover_check_sql)
            .fetch_one(&pool)
            .await;
        (Some(reader), Some(leftover_count))
    } else {
        (None, None)
    };

    tx_holder.rollback().await.unwrap();

    let join_result = run_outcome.unwrap_or_else(|_| {
        panic!("test blocked on shared `{table}` AccessShareLock past lock timeout ({bound:?})")
    });
    join_result.unwrap_or_else(|err| {
        panic!("test failed while shared `{table}` AccessShareLock was held: {err}")
    });
    second_reader
        .unwrap()
        .expect("second shared reader timed out")
        .expect("second shared reader failed");
    assert_eq!(
        leftovers.unwrap().expect("leftover DDL query failed"),
        0,
        "found leftover fixture DDL objects on shared `_main` table `{table}`"
    );
}

fn walk_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            walk_rs_files(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn is_test_file(rel: &str) -> bool {
    rel.starts_with("tests/")
        || rel.contains("/tests/")
        || rel.ends_with("/tests.rs")
        || rel == "tests.rs"
        || rel.ends_with("_tests.rs")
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

fn line_brace_summary(line: &str, block_comment_depth: &mut usize) -> (usize, usize, bool) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_string = false;
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut has_semi = false;

    while i < bytes.len() {
        if *block_comment_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                *block_comment_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *block_comment_depth -= 1;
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
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            *block_comment_depth = 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if bytes[i] == b'\'' {
            if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                i += 4;
                continue;
            }
            if i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
        }
        match bytes[i] {
            b'{' => opens += 1,
            b'}' => closes += 1,
            b';' => has_semi = true,
            _ => {}
        }
        i += 1;
    }

    (opens, closes, has_semi)
}

fn test_scope_lines<'a>(rel: &str, source: &'a str) -> Vec<(usize, &'a str)> {
    if is_test_file(rel) {
        return source
            .lines()
            .enumerate()
            .map(|(idx, line)| (idx + 1, line))
            .collect();
    }

    #[derive(Clone, Copy)]
    enum State {
        Normal,
        PendingItem,
        InBlock(usize),
    }

    let mut out = Vec::new();
    let mut state = State::Normal;
    let mut block_comment_depth = 0usize;

    for (idx, line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        match state {
            State::Normal => {
                if let Some(rest) = strip_leading_test_cfg(trimmed) {
                    if rest.is_empty() {
                        state = State::PendingItem;
                    } else {
                        out.push((line_no, rest));
                        let (opens, closes, has_semi) =
                            line_brace_summary(rest, &mut block_comment_depth);
                        let depth = opens.saturating_sub(closes);
                        if opens > 0 && depth > 0 {
                            state = State::InBlock(depth);
                        } else if opens > 0 || has_semi {
                            state = State::Normal;
                        } else {
                            state = State::PendingItem;
                        }
                    }
                } else {
                    let _ = line_brace_summary(line, &mut block_comment_depth);
                }
            }
            State::PendingItem => {
                out.push((line_no, line));
                if trimmed.is_empty() || trimmed.starts_with("#[") || trimmed.starts_with("//") {
                    continue;
                }
                let (opens, closes, has_semi) = line_brace_summary(line, &mut block_comment_depth);
                let depth = opens.saturating_sub(closes);
                if opens > 0 && depth > 0 {
                    state = State::InBlock(depth);
                } else if opens > 0 || has_semi {
                    state = State::Normal;
                }
            }
            State::InBlock(depth) => {
                out.push((line_no, line));
                let (opens, closes, _) = line_brace_summary(line, &mut block_comment_depth);
                let next = (depth + opens).saturating_sub(closes);
                state = if next == 0 {
                    State::Normal
                } else {
                    State::InBlock(next)
                };
            }
        }
    }

    out
}

#[derive(Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    StringLit(String),
    ColonColon,
    Punct(char),
}

fn lex_rust(lines: &[(usize, &str)]) -> Vec<(usize, Tok)> {
    let mut tokens = Vec::new();
    let mut block_comment_depth = 0usize;
    let mut in_string: Option<(usize, String)> = None;
    let mut raw_string: Option<(usize, usize, String)> = None;

    for &(line_no, line) in lines {
        if let Some((_, ref mut buf)) = in_string {
            buf.push('\n');
        }
        if let Some((_, _, ref mut buf)) = raw_string {
            buf.push('\n');
        }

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
            if let Some((start_line, ref mut buf)) = in_string {
                if bytes[i] == b'\\' {
                    if i + 1 < bytes.len() {
                        match bytes[i + 1] {
                            b'n' => buf.push('\n'),
                            b't' => buf.push('\t'),
                            b'r' => buf.push('\r'),
                            other => buf.push(other as char),
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                } else if bytes[i] == b'"' {
                    let text = std::mem::take(buf);
                    in_string = None;
                    tokens.push((start_line, Tok::StringLit(text)));
                    i += 1;
                } else {
                    let ch = line[i..].chars().next().unwrap();
                    buf.push(ch);
                    i += ch.len_utf8();
                }
                continue;
            }
            if let Some((start_line, hashes, ref mut buf)) = raw_string {
                if bytes[i] == b'"'
                    && i + 1 + hashes <= bytes.len()
                    && bytes[i + 1..i + 1 + hashes].iter().all(|&b| b == b'#')
                {
                    let text = std::mem::take(buf);
                    raw_string = None;
                    tokens.push((start_line, Tok::StringLit(text)));
                    i += 1 + hashes;
                } else {
                    let ch = line[i..].chars().next().unwrap();
                    buf.push(ch);
                    i += ch.len_utf8();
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
                    raw_string = Some((line_no, j - start, String::new()));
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
                    tokens.push((line_no, Tok::Ident(line[i..k].to_owned())));
                    i = k;
                    continue;
                }
            }

            if matches!(bytes[i], b'b' | b'c') && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                in_string = Some((line_no, String::new()));
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_string = Some((line_no, String::new()));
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
                    i = (j + 1).min(bytes.len());
                    continue;
                }
                if let Some(ch) = line[i + 1..].chars().next() {
                    let end = i + 1 + ch.len_utf8();
                    if ch != '\'' && end < bytes.len() && bytes[end] == b'\'' {
                        i = end + 1;
                        continue;
                    }
                }
                tokens.push((line_no, Tok::Punct('\'')));
                i += 1;
                continue;
            }

            if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let mut j = i + 1;
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                tokens.push((line_no, Tok::Ident(line[i..j].to_owned())));
                i = j;
                continue;
            }
            if bytes[i].is_ascii_digit() {
                let mut j = i + 1;
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                i = j;
                continue;
            }

            if i + 1 < bytes.len() && bytes[i] == b':' && bytes[i + 1] == b':' {
                tokens.push((line_no, Tok::ColonColon));
                i += 2;
                continue;
            }

            let ch = line[i..].chars().next().unwrap();
            tokens.push((line_no, Tok::Punct(ch)));
            i += ch.len_utf8();
        }
    }

    tokens
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn contains_word_phrase(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut offset = 0usize;
    while let Some(pos) = haystack[offset..].find(needle) {
        let start = offset + pos;
        let end = start + needle.len();
        let before_ok = start == 0 || !is_word_byte(bytes[start - 1]);
        let after_ok = end == bytes.len() || !is_word_byte(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn find_table_locking_ddl(text: &str) -> Option<&'static str> {
    let mut normalized = String::with_capacity(text.len());
    let mut prev_space = true;
    for ch in text.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_space {
                normalized.push(' ');
                prev_space = true;
            }
        } else {
            normalized.push(ch.to_ascii_uppercase());
            prev_space = false;
        }
    }
    for pattern in [
        "DROP TRIGGER",
        "CREATE TRIGGER",
        "CREATE CONSTRAINT TRIGGER",
        "CREATE OR REPLACE TRIGGER",
        "CREATE OR REPLACE CONSTRAINT TRIGGER",
        "ALTER TABLE",
        "LOCK TABLE",
    ] {
        if contains_word_phrase(&normalized, pattern) {
            return Some(pattern);
        }
    }
    None
}

fn file_uses_only_dedicated_test_databases(source: &str) -> bool {
    let all_lines: Vec<(usize, &str)> = source
        .lines()
        .enumerate()
        .map(|(idx, line)| (idx + 1, line))
        .collect();
    let tokens = lex_rust(&all_lines);
    let mut saw_dedicated = false;
    for (_, tok) in &tokens {
        match tok {
            Tok::Ident(ident) if ident == "MAIN_DATABASE" => return false,
            Tok::StringLit(lit) if lit == MAIN_DATABASE => return false,
            Tok::StringLit(lit)
                if lit.starts_with("OPEN_COMPLIANCE_") && lit.ends_with("_TEST_DATABASE_URL") =>
            {
                saw_dedicated = true;
            }
            _ => {}
        }
    }
    saw_dedicated
}

fn is_scratch_database_call(tokens: &[(usize, Tok)], open_paren_idx: usize) -> bool {
    if open_paren_idx >= 3
        && let ((_, Tok::Ident(ty)), (_, Tok::ColonColon), (_, Tok::Ident(method))) = (
            &tokens[open_paren_idx - 3],
            &tokens[open_paren_idx - 2],
            &tokens[open_paren_idx - 1],
        )
        && ty == "ScratchDatabase"
        && matches!(
            method.as_str(),
            "run" | "run_with_max_connections" | "run_with_options"
        )
    {
        return true;
    }
    open_paren_idx >= 1
        && matches!(&tokens[open_paren_idx - 1].1, Tok::Ident(name) if name == "with_isolated_db")
}

fn is_scratch_dbs_create_call(tokens: &[(usize, Tok)], open_paren_idx: usize) -> bool {
    open_paren_idx >= 3
        && matches!(
            (
                &tokens[open_paren_idx - 3].1,
                &tokens[open_paren_idx - 2].1,
                &tokens[open_paren_idx - 1].1,
            ),
            (Tok::Ident(ty), Tok::ColonColon, Tok::Ident(method))
                if ty == "ScratchDbs" && method == "create"
        )
}

fn scan_unisolated_shared_db_ddl(rel: &str, source: &str) -> Vec<String> {
    if file_uses_only_dedicated_test_databases(source) {
        return Vec::new();
    }

    let test_lines = test_scope_lines(rel, source);
    if test_lines.is_empty() {
        return Vec::new();
    }
    let tokens = lex_rust(&test_lines);

    struct FnScope {
        open_depth: usize,
        uses_sql: bool,
        uses_scratch_dbs: bool,
        ddl_hits: Vec<(usize, &'static str, bool)>,
    }

    let mut violations = Vec::new();
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut scratch_paren_depths: Vec<usize> = Vec::new();
    let mut fn_stack: Vec<FnScope> = Vec::new();
    let mut pending_fn = false;
    let mut module_uses_sql = false;
    let mut module_ddl_hits: Vec<(usize, &'static str)> = Vec::new();

    for (idx, (line_no, tok)) in tokens.iter().enumerate() {
        match tok {
            Tok::Ident(ident) if ident == "fn" => {
                let prev_is_path =
                    idx > 0 && matches!(tokens[idx - 1].1, Tok::ColonColon | Tok::Punct('.'));
                let next_is_name = matches!(tokens.get(idx + 1), Some((_, Tok::Ident(_))));
                if !prev_is_path && next_is_name {
                    pending_fn = true;
                }
            }
            Tok::Ident(ident) => {
                if matches!(
                    ident.as_str(),
                    "sqlx"
                        | "PgPool"
                        | "PgConnection"
                        | "PgPoolOptions"
                        | "connect_and_migrate_env"
                        | "execute"
                ) {
                    module_uses_sql = true;
                    if let Some(scope) = fn_stack.last_mut() {
                        scope.uses_sql = true;
                    }
                }
            }
            Tok::Punct('(') => {
                if is_scratch_database_call(&tokens, idx) {
                    scratch_paren_depths.push(paren_depth);
                }
                if is_scratch_dbs_create_call(&tokens, idx)
                    && let Some(scope) = fn_stack.last_mut()
                {
                    scope.uses_scratch_dbs = true;
                }
                paren_depth += 1;
            }
            Tok::Punct(')') => {
                paren_depth = paren_depth.saturating_sub(1);
                if scratch_paren_depths.last() == Some(&paren_depth) {
                    scratch_paren_depths.pop();
                }
            }
            Tok::Punct('{') => {
                if pending_fn {
                    let inherited_scratch_dbs =
                        fn_stack.last().is_some_and(|parent| parent.uses_scratch_dbs);
                    fn_stack.push(FnScope {
                        open_depth: brace_depth,
                        uses_sql: false,
                        uses_scratch_dbs: inherited_scratch_dbs,
                        ddl_hits: Vec::new(),
                    });
                    pending_fn = false;
                }
                brace_depth += 1;
            }
            Tok::Punct(';') => {
                pending_fn = false;
            }
            Tok::Punct('}') => {
                brace_depth = brace_depth.saturating_sub(1);
                while fn_stack
                    .last()
                    .is_some_and(|scope| scope.open_depth == brace_depth)
                {
                    let scope = fn_stack.pop().unwrap();
                    if scope.uses_sql && !scope.uses_scratch_dbs {
                        for (hit_line, ddl, in_scratch) in scope.ddl_hits {
                            if !in_scratch {
                                violations.push(format!(
                                    "{rel}:{hit_line}: unisolated `{ddl}` outside ScratchDatabase::run or a dedicated test DB"
                                ));
                            }
                        }
                    }
                }
            }
            Tok::StringLit(text) => {
                if let Some(ddl) = find_table_locking_ddl(text) {
                    let in_scratch = !scratch_paren_depths.is_empty();
                    if let Some(scope) = fn_stack.last_mut() {
                        scope.ddl_hits.push((*line_no, ddl, in_scratch));
                    } else if !in_scratch {
                        module_ddl_hits.push((*line_no, ddl));
                    }
                }
            }
            Tok::ColonColon | Tok::Punct(_) => {}
        }
    }

    if module_uses_sql {
        for (hit_line, ddl) in module_ddl_hits {
            violations.push(format!(
                "{rel}:{hit_line}: unisolated `{ddl}` outside ScratchDatabase::run or a dedicated test DB"
            ));
        }
    }

    violations
}

async fn assert_pool_lock_timeout(pool: &PgPool, expected_ms: i64, label: &str) {
    let (setting, unit): (String, Option<String>) =
        sqlx::query_as("SELECT setting, unit FROM pg_settings WHERE name = 'lock_timeout'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(unit.as_deref(), Some("ms"), "{label}: unexpected unit");
    assert_eq!(
        setting.parse::<i64>().unwrap(),
        expected_ms,
        "{label}: lock_timeout must match default_lock_timeout()"
    );
    let shown: String = sqlx::query_scalar("SHOW lock_timeout")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_ne!(shown, "0", "{label}: SHOW lock_timeout must be non-zero");
}

#[test]
fn shared_db_ddl_guard_catches_unisolated_ddl() {
    for (label, snippet) in [
        (
            "drop trigger on shared DB",
            r#"
            async fn bad() {
                let pool = crate::test_support::connect_and_migrate_env(
                    "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
                ).await;
                sqlx::query("DROP TRIGGER refuse_x ON evidence_document_versions")
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            "#,
        ),
        (
            "create constraint trigger on shared DB",
            r#"
            async fn bad() {
                let pool = crate::test_support::connect_and_migrate_env(
                    "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
                ).await;
                sqlx::query("CREATE CONSTRAINT TRIGGER refuse_x AFTER INSERT ON evidence_document_versions")
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            "#,
        ),
        (
            "multiline alter table on shared DB",
            r#"
            async fn bad() {
                let pool = crate::test_support::connect_and_migrate_env(
                    "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
                ).await;
                sqlx::query("ALTER\n  TABLE access_events DROP CONSTRAINT foo")
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            "#,
        ),
        (
            "lock table on shared DB",
            r#"
            async fn bad() {
                let pool = crate::test_support::connect_and_migrate_env(
                    "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
                ).await;
                sqlx::query("LOCK TABLE checks IN ACCESS EXCLUSIVE MODE")
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            "#,
        ),
        (
            "ddl after ScratchDatabase::run closes",
            r#"
            async fn sneaky() {
                let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
                ScratchDatabase::run(&url, "oc_fake", |_p| async move {}).await;
                let pool = crate::test_support::connect_and_migrate_env(
                    "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
                ).await;
                sqlx::query("DROP TRIGGER sneaky ON checks").execute(&pool).await.unwrap();
            }
            "#,
        ),
    ] {
        let hits = scan_unisolated_shared_db_ddl("src/example/tests.rs", snippet);
        assert!(
            !hits.is_empty(),
            "guard must reject synthetic case `{label}`, got no hits"
        );
    }

    for (label, rel, snippet) in [
        (
            "ScratchDatabase::run isolated trigger DDL",
            "src/example/tests.rs",
            r#"
            async fn good() {
                let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
                ScratchDatabase::run(&url, "oc_good", |pool| async move {
                    sqlx::query("CREATE TRIGGER t BEFORE INSERT ON checks")
                        .execute(&pool)
                        .await
                        .unwrap();
                    sqlx::query("DROP TRIGGER t ON checks")
                        .execute(&pool)
                        .await
                        .unwrap();
                })
                .await;
            }
            "#,
        ),
        (
            "dedicated per-run database env var",
            "src/example/tests.rs",
            r#"
            const POLICY_DB: &str = "OPEN_COMPLIANCE_WRITER_POLICY_TEST_DATABASE_URL";
            async fn good_dedicated() {
                let pool = PgPool::connect(&std::env::var(POLICY_DB).unwrap()).await.unwrap();
                sqlx::query("LOCK TABLE checks IN ACCESS EXCLUSIVE MODE")
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            "#,
        ),
        (
            "comments and non-DB migration text search",
            "crates/views/src/labels.rs",
            r#"
            #[cfg(test)]
            mod tests {
                // DROP TRIGGER in comment
                /* ALTER TABLE in block comment */
                #[test]
                fn inspect_migration_text() {
                    let sql = "ALTER TABLE access_events ADD CHECK (kind IN ('a'))";
                    assert!(sql.find("ALTER TABLE access_events").is_some());
                }
            }
            "#,
        ),
    ] {
        let hits = scan_unisolated_shared_db_ddl(rel, snippet);
        assert!(
            hits.is_empty(),
            "guard must accept safe case `{label}`, got: {hits:?}"
        );
    }
}

#[test]
fn rust_tests_do_not_run_ddl_on_shared_database() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for subdir in ["src", "crates", "tests"] {
        walk_rs_files(&manifest_dir.join(subdir), &mut files);
    }
    files.sort();

    let allowed: BTreeSet<&str> = PREEXISTING_SHARED_DB_DDL_FILES.iter().copied().collect();
    let mut visited = BTreeSet::new();
    let mut unexpected = Vec::new();
    let mut matched_allowlisted = BTreeSet::new();

    for path in files {
        let rel = path
            .strip_prefix(manifest_dir)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        visited.insert(rel.clone());
        if rel == "src/test_support/ddl_isolation_tests.rs" {
            continue;
        }
        let source = fs::read_to_string(&path).unwrap();
        let hits = scan_unisolated_shared_db_ddl(&rel, &source);
        if hits.is_empty() {
            continue;
        }
        if allowed.contains(rel.as_str()) {
            matched_allowlisted.insert(rel);
        } else {
            unexpected.extend(hits);
        }
    }

    for required in KNOWN_SCANNED_FILES {
        assert!(
            visited.contains(*required),
            "DDL isolation scanner missed expected file `{required}`"
        );
    }

    let stale: Vec<&str> = allowed
        .iter()
        .copied()
        .filter(|entry| !matched_allowlisted.contains(*entry))
        .collect();

    assert!(
        unexpected.is_empty() && stale.is_empty(),
        "shared-DB DDL isolation violations:\n{}\nstale PREEXISTING_SHARED_DB_DDL_FILES entries:\n{}",
        unexpected.join("\n"),
        stale.join("\n")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn shared_and_scratch_test_pools_enforce_bounded_lock_timeout() {
    let url = std::env::var(MAIN_DATABASE).unwrap();
    let bound = default_lock_timeout();
    let expected_ms = i64::try_from(bound.as_millis()).unwrap();
    assert!(expected_ms > 0, "default_lock_timeout must be non-zero");

    let pool = crate::test_support::connect_and_migrate_env(MAIN_DATABASE).await;
    assert_pool_lock_timeout(&pool, expected_ms, "connect_and_migrate_env").await;

    ScratchDatabase::run(&url, "oc_lock_timeout", |scratch_pool| async move {
        assert_pool_lock_timeout(&scratch_pool, expected_ms, "ScratchDatabase::run").await;
    })
    .await;

    let key = format!("b600-lock-timeout-{}", crate::access::random_token().unwrap());
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(&key)
        .execute(&mut *holder)
        .await
        .unwrap();

    let waiter_pool = pool.clone();
    let waiter_key = key.clone();
    let mut waiter = tokio::spawn(async move {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(&waiter_key)
            .execute(&waiter_pool)
            .await
    });

    let started = Instant::now();
    let wait_outcome = tokio::time::timeout(bound * 2, &mut waiter).await;
    if wait_outcome.is_err() {
        waiter.abort();
    }

    holder.rollback().await.unwrap();

    let query_result = wait_outcome
        .unwrap_or_else(|_| {
            panic!(
                "lock wait did not fail with SQLSTATE 55P03 within {:?} (elapsed {:?})",
                bound * 2,
                started.elapsed()
            )
        })
        .expect("waiter task panicked");
    let err = query_result.expect_err("contended advisory lock must fail on lock_timeout");
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55P03"),
        "expected PostgreSQL SQLSTATE 55P03 (lock_not_available), got: {err}"
    );
}
