//! Regression tests and source guards for shared-database DDL isolation and bounded PostgreSQL
//! `lock_timeout` enforcement across test pools.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    future::Future,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use open_compliance_core::scratch_database::{
    DEFAULT_TEST_LOCK_TIMEOUT, ScratchDatabase, default_lock_timeout,
};
use sqlx::{PgPool, postgres::PgPoolOptions};

const MAIN_DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

/// Dedicated per-run databases owned by a single test file (never shared across concurrent test
/// modules), so DDL inside tests that exclusively target these databases cannot block `_main` or
/// sibling modules.
const EXCLUSIVE_PER_RUN_DATABASES: &[&str] = &[
    "OPEN_COMPLIANCE_WRITER_POLICY_TEST_DATABASE_URL",
    "OPEN_COMPLIANCE_DEPLOYMENT_TEST_DATABASE_URL",
    "OPEN_COMPLIANCE_PREFLIGHT_TEST_DATABASE_URL",
];

const KNOWN_SCANNED_FILES: &[&str] = &[
    "src/evidence_documents/tests.rs",
    "src/external_findings/report_files/tests.rs",
    "src/control_register/tests/activity.rs",
    "src/error_contract_tests/harness.rs",
    "src/error_contract_tests/input_constraints.rs",
    "src/error_contract_tests/internal_errors.rs",
    "src/error_contract_tests/token_and_connectors.rs",
    "src/github_routes/tests/writer_policy_lock.rs",
    "src/test_support.rs",
    "src/route_guard_app/presets.rs",
    "src/route_guard_app/presets/fix_verification.rs",
    "src/handoff_package/signed_app.rs",
    "crates/core/src/scratch_database.rs",
    "crates/core/src/oidc_store.rs",
    "crates/aws/src/aws_connector/tests.rs",
    "crates/github/src/github_store.rs",
    "crates/views/src/workspace_activity/labels.rs",
    "tests/cli/check_deployment.rs",
    "tests/cli/recovery_script_fixes.rs",
];

/// Holds an `AccessShareLock` on `public.{table}` in the shared `_main` database while running
/// `run_test()` (the target test's real entry path) concurrently with a live reader probe on
/// `public.{table}`.
///
/// Verifies that:
/// 1. `run_test()` completes within the outer watchdog (`4 * default_lock_timeout()`, while
///    PostgreSQL's own `lock_timeout` stays at `default_lock_timeout()`).
/// 2. Concurrent readers on `public.{table}` in `_main` keep succeeding *while* `run_test()` is
///    actively executing (catching any queued `AccessExclusiveLock` in real time).
/// 3. `leftover_check_sql` returns `0` on `_main` before the holder transaction rolls back.
///
/// Always stops the reader probe and rolls back the holder transaction before asserting.
pub(crate) async fn assert_isolated_from_shared_table_reader<F, Fut>(
    table: &str,
    run_test: F,
    leftover_check_sql: &str,
) where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let pool = crate::test_support::connect_and_migrate_env(MAIN_DATABASE).await;
    let bound = default_lock_timeout();
    let probe_timeout = bound / 2;
    let watchdog = bound * 4;
    if let Err(err) = check_isolated_reader_on_pool(
        pool,
        table,
        run_test,
        leftover_check_sql,
        probe_timeout,
        watchdog,
    )
    .await
    {
        panic!("{err}");
    }
}

async fn check_isolated_reader_on_pool<F, Fut>(
    pool: PgPool,
    table: &str,
    run_test: F,
    leftover_check_sql: &str,
    probe_timeout: Duration,
    watchdog: Duration,
) -> Result<(), String>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut tx_holder = pool.begin().await.map_err(|err| err.to_string())?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT 1 FROM {table} LIMIT 1"
    )))
    .fetch_optional(&mut *tx_holder)
    .await
    .map_err(|err| format!("failed to acquire AccessShareLock on `{table}`: {err}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let probe_count = Arc::new(AtomicUsize::new(0));
    let reader_pool = pool.clone();
    let reader_table = table.to_owned();
    let reader_stop = Arc::clone(&stop);
    let reader_probes = Arc::clone(&probe_count);
    let mut reader_handle = tokio::spawn(async move {
        let query = format!("SELECT 1 FROM {reader_table} LIMIT 1");
        loop {
            let read = tokio::time::timeout(
                probe_timeout,
                sqlx::query(sqlx::AssertSqlSafe(&query[..])).fetch_optional(&reader_pool),
            )
            .await;
            match read {
                Ok(Ok(_)) => {
                    reader_probes.fetch_add(1, Ordering::Relaxed);
                }
                Ok(Err(err)) => {
                    return Err(format!(
                        "concurrent shared reader on `{reader_table}` failed: {err}"
                    ));
                }
                Err(_) => {
                    return Err(format!(
                        "concurrent shared reader on `{reader_table}` blocked past {probe_timeout:?}"
                    ));
                }
            }
            if reader_stop.load(Ordering::Acquire) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    let mut test_handle = tokio::spawn(run_test());
    let mut failure: Option<String> = None;

    tokio::select! {
        run_outcome = tokio::time::timeout(watchdog, &mut test_handle) => {
            stop.store(true, Ordering::Release);
            match run_outcome {
                Ok(Ok(())) => {
                    match tokio::time::timeout(probe_timeout, &mut reader_handle).await {
                        Ok(Ok(Ok(()))) => {
                            if probe_count.load(Ordering::Relaxed) == 0 {
                                failure = Some(format!(
                                    "concurrent shared reader completed zero probes on `{table}`"
                                ));
                            }
                        }
                        Ok(Ok(Err(msg))) => failure = Some(msg),
                        Ok(Err(err)) => {
                            failure =
                                Some(format!("concurrent shared reader task panicked: {err}"));
                        }
                        Err(_) => {
                            reader_handle.abort();
                            let _ = reader_handle.await;
                            failure = Some(format!(
                                "concurrent shared reader on `{table}` did not finish within {probe_timeout:?}"
                            ));
                        }
                    }
                }
                Ok(Err(err)) => {
                    reader_handle.abort();
                    let _ = reader_handle.await;
                    failure = Some(format!(
                        "test failed while shared `{table}` AccessShareLock was held: {err}"
                    ));
                }
                Err(_) => {
                    test_handle.abort();
                    let _ = test_handle.await;
                    reader_handle.abort();
                    let _ = reader_handle.await;
                    failure = Some(format!(
                        "test blocked on shared `{table}` AccessShareLock past watchdog ({watchdog:?})"
                    ));
                }
            }
        }
        reader_outcome = &mut reader_handle => {
            test_handle.abort();
            let _ = test_handle.await;
            failure = Some(match reader_outcome {
                Ok(Err(msg)) => msg,
                Ok(Ok(())) => format!(
                    "concurrent shared reader on `{table}` exited unexpectedly before test finished"
                ),
                Err(err) => format!("concurrent shared reader task panicked: {err}"),
            });
        }
    }

    let leftovers: Option<Result<i64, sqlx::Error>> = if failure.is_none() {
        Some(
            sqlx::query_scalar(sqlx::AssertSqlSafe(leftover_check_sql))
                .fetch_one(&pool)
                .await,
        )
    } else {
        None
    };

    tx_holder
        .rollback()
        .await
        .map_err(|err| format!("failed to roll back holder transaction on `{table}`: {err}"))?;

    if let Some(err) = failure {
        return Err(err);
    }
    let leftover_count = leftovers
        .unwrap()
        .map_err(|err| format!("leftover DDL query failed on `{table}`: {err}"))?;
    if leftover_count != 0 {
        return Err(format!(
            "found {leftover_count} leftover fixture DDL object(s) on shared table `{table}`"
        ));
    }
    Ok(())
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

fn is_path_test_file(rel: &str) -> bool {
    rel.starts_with("tests/")
        || rel.contains("/tests/")
        || rel.ends_with("/tests.rs")
        || rel == "tests.rs"
        || rel.ends_with("_tests.rs")
        || rel.contains("_tests/")
        || rel.contains("/test_support")
        || rel.ends_with("_test_support.rs")
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    StringLit(String),
    ColonColon,
    Punct(char),
}

fn lex_rust(source: &str) -> Vec<(usize, Tok)> {
    let mut tokens = Vec::new();
    let mut block_comment_depth = 0usize;
    let mut in_string: Option<(usize, String)> = None;
    let mut raw_string: Option<(usize, usize, String)> = None;

    for (idx, line) in source.lines().enumerate() {
        let line_no = idx + 1;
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

fn match_bracket_end(tokens: &[(usize, Tok)], open_bracket_idx: usize) -> Option<usize> {
    if open_bracket_idx >= tokens.len() || tokens[open_bracket_idx].1 != Tok::Punct('[') {
        return None;
    }
    let mut depth = 0usize;
    for (idx, (_, tok)) in tokens.iter().enumerate().skip(open_bracket_idx) {
        match tok {
            Tok::Punct('[') => depth += 1,
            Tok::Punct(']') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn attribute_end(tokens: &[(usize, Tok)], hash_idx: usize) -> Option<usize> {
    if hash_idx + 1 >= tokens.len() || tokens[hash_idx].1 != Tok::Punct('#') {
        return None;
    }
    match_bracket_end(tokens, hash_idx + 1)
}

fn inner_attribute_end(tokens: &[(usize, Tok)], hash_idx: usize) -> Option<usize> {
    if hash_idx + 2 >= tokens.len()
        || tokens[hash_idx].1 != Tok::Punct('#')
        || tokens[hash_idx + 1].1 != Tok::Punct('!')
    {
        return None;
    }
    match_bracket_end(tokens, hash_idx + 2)
}

fn split_top_level_commas(tokens: &[(usize, Tok)]) -> Vec<&[(usize, Tok)]> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, (_, tok)) in tokens.iter().enumerate() {
        match tok {
            Tok::Punct('(' | '[' | '{') => depth += 1,
            Tok::Punct(')' | ']' | '}') => depth = depth.saturating_sub(1),
            Tok::Punct(',') if depth == 0 => {
                if idx > start {
                    parts.push(&tokens[start..idx]);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < tokens.len() {
        parts.push(&tokens[start..]);
    }
    parts
}

fn cfg_predicate_targets_test(expr: &[(usize, Tok)]) -> bool {
    if expr.len() == 1 && matches!(&expr[0].1, Tok::Ident(name) if name == "test") {
        return true;
    }
    if expr.len() == 3
        && matches!(&expr[0].1, Tok::Ident(name) if name == "feature")
        && expr[1].1 == Tok::Punct('=')
        && matches!(&expr[2].1, Tok::StringLit(val) if val == "test-support")
    {
        return true;
    }
    if expr.len() >= 4
        && expr[1].1 == Tok::Punct('(')
        && matches!(expr.last(), Some((_, Tok::Punct(')'))))
        && let Tok::Ident(op) = &expr[0].1
    {
        match op.as_str() {
            "not" => return false,
            "any" | "all" => {
                return split_top_level_commas(&expr[2..expr.len() - 1])
                    .into_iter()
                    .any(cfg_predicate_targets_test);
            }
            _ => {}
        }
    }
    false
}

fn is_cfg_test_attribute(inner: &[(usize, Tok)]) -> bool {
    if inner.len() < 4
        || !matches!(&inner[0].1, Tok::Ident(name) if name == "cfg")
        || inner[1].1 != Tok::Punct('(')
        || !matches!(inner.last(), Some((_, Tok::Punct(')'))))
    {
        return false;
    }
    cfg_predicate_targets_test(&inner[2..inner.len() - 1])
}

fn extract_path_attribute(inner: &[(usize, Tok)]) -> Option<&str> {
    if inner.len() == 3
        && matches!(&inner[0].1, Tok::Ident(name) if name == "path")
        && inner[1].1 == Tok::Punct('=')
        && let Tok::StringLit(path) = &inner[2].1
    {
        return Some(path.as_str());
    }
    None
}

fn has_top_level_cfg_test_inner_attribute(tokens: &[(usize, Tok)]) -> bool {
    let mut brace_depth = 0usize;
    let mut i = 0usize;
    while i < tokens.len() {
        match tokens[i].1 {
            Tok::Punct('{') => brace_depth += 1,
            Tok::Punct('}') => brace_depth = brace_depth.saturating_sub(1),
            _ => {}
        }
        if brace_depth == 0
            && let Some(attr_close) = inner_attribute_end(tokens, i)
        {
            if is_cfg_test_attribute(&tokens[i + 3..attr_close]) {
                return true;
            }
            i = attr_close + 1;
            continue;
        }
        i += 1;
    }
    false
}

fn resolve_submodule_candidates(
    parent_rel: &str,
    inline_mods: &[String],
    mod_name: &str,
    explicit_path: Option<&str>,
) -> Vec<String> {
    let parent = Path::new(parent_rel);
    let dir = parent.parent().unwrap_or_else(|| Path::new(""));
    let stem = parent
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let is_dir_root = matches!(stem, "lib" | "main" | "mod");
    let mut sub_dir = if is_dir_root {
        dir.to_path_buf()
    } else {
        dir.join(stem)
    };
    for inline_mod in inline_mods {
        sub_dir = sub_dir.join(inline_mod);
    }
    let mut candidates = Vec::new();
    if let Some(explicit) = explicit_path {
        candidates.push(dir.join(explicit));
        if !is_dir_root || !inline_mods.is_empty() {
            candidates.push(sub_dir.join(explicit));
        }
    } else {
        candidates.push(sub_dir.join(format!("{mod_name}.rs")));
        candidates.push(sub_dir.join(mod_name).join("mod.rs"));
    }
    candidates
        .into_iter()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .collect()
}

/// Discovers every file that is compiled as test or `test-support` code, both by path convention
/// and structurally by following `#[cfg(test | any(test, ...) | all(test, ...) | feature = "test-support")]`
/// and child `mod <name>;` declarations across the walked source tree.
fn discover_always_test_files(
    sources_by_rel: &BTreeMap<String, Vec<(usize, Tok)>>,
) -> BTreeSet<String> {
    let mut test_files: BTreeSet<String> = sources_by_rel
        .iter()
        .filter(|(rel, tokens)| {
            is_path_test_file(rel) || has_top_level_cfg_test_inner_attribute(tokens)
        })
        .map(|(rel, _)| rel.clone())
        .collect();

    loop {
        let mut newly_found = Vec::new();
        for (rel, tokens) in sources_by_rel {
            let file_is_test = test_files.contains(rel);
            let mut brace_depth = 0usize;
            let mut cfg_test_block_depths: Vec<usize> = Vec::new();
            let mut inline_mod_stack: Vec<(usize, String)> = Vec::new();
            let mut i = 0usize;
            while i < tokens.len() {
                if let Some(attr_close) = inner_attribute_end(tokens, i) {
                    if is_cfg_test_attribute(&tokens[i + 3..attr_close]) && brace_depth > 0 {
                        cfg_test_block_depths.push(brace_depth - 1);
                    }
                    i = attr_close + 1;
                    continue;
                }
                let mut item_cfg_test = false;
                let mut explicit_path: Option<&str> = None;
                let mut scan = i;
                while let Some(attr_close) = attribute_end(tokens, scan) {
                    let inner = &tokens[scan + 2..attr_close];
                    if is_cfg_test_attribute(inner) {
                        item_cfg_test = true;
                    }
                    if let Some(path) = extract_path_attribute(inner) {
                        explicit_path = Some(path);
                    }
                    scan = attr_close + 1;
                }

                // Skip optional visibility (`pub`, `pub(crate)`, `pub(super)`, `pub(in ...)`).
                let mut after_vis = scan;
                if matches!(tokens.get(after_vis), Some((_, Tok::Ident(id))) if id == "pub") {
                    after_vis += 1;
                    if matches!(tokens.get(after_vis), Some((_, Tok::Punct('(')))) {
                        let mut pdepth = 0usize;
                        while after_vis < tokens.len() {
                            match tokens[after_vis].1 {
                                Tok::Punct('(') => pdepth += 1,
                                Tok::Punct(')') => {
                                    pdepth = pdepth.saturating_sub(1);
                                    after_vis += 1;
                                    if pdepth == 0 {
                                        break;
                                    }
                                    continue;
                                }
                                _ => {}
                            }
                            after_vis += 1;
                        }
                    }
                }

                let in_cfg_test_context =
                    file_is_test || item_cfg_test || !cfg_test_block_depths.is_empty();
                if matches!(tokens.get(after_vis), Some((_, Tok::Ident(id))) if id == "mod")
                    && let Some((_, Tok::Ident(mod_name))) = tokens.get(after_vis + 1)
                {
                    match tokens.get(after_vis + 2) {
                        Some((_, Tok::Punct(';'))) => {
                            if in_cfg_test_context {
                                let inline_mods: Vec<String> = inline_mod_stack
                                    .iter()
                                    .map(|(_, name)| name.clone())
                                    .collect();
                                for candidate in resolve_submodule_candidates(
                                    rel,
                                    &inline_mods,
                                    mod_name,
                                    explicit_path,
                                ) {
                                    if sources_by_rel.contains_key(&candidate)
                                        && !test_files.contains(&candidate)
                                    {
                                        newly_found.push(candidate);
                                    }
                                }
                            }
                            i = after_vis + 3;
                            continue;
                        }
                        Some((_, Tok::Punct('{'))) => {
                            inline_mod_stack.push((brace_depth, mod_name.clone()));
                            if item_cfg_test {
                                cfg_test_block_depths.push(brace_depth);
                            }
                            brace_depth += 1;
                            i = after_vis + 3;
                            continue;
                        }
                        _ => {}
                    }
                }

                if scan > i {
                    i = scan;
                    continue;
                }

                match tokens[i].1 {
                    Tok::Punct('{') => brace_depth += 1,
                    Tok::Punct('}') => {
                        brace_depth = brace_depth.saturating_sub(1);
                        while cfg_test_block_depths.last() == Some(&brace_depth) {
                            cfg_test_block_depths.pop();
                        }
                        while inline_mod_stack
                            .last()
                            .is_some_and(|(depth, _)| *depth == brace_depth)
                        {
                            inline_mod_stack.pop();
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
        }
        if newly_found.is_empty() {
            break;
        }
        for found in newly_found {
            test_files.insert(found);
        }
    }

    test_files
}

/// Extracts only token slices guarded by test or `test-support` `#[cfg(...)]` / `#![cfg(...)]`
/// directly from lexed tokens, keeping unbalanced braces inside strings and `{ ... }` inside
/// `(...)`/`[...]` balanced.
fn extract_cfg_test_tokens(tokens: &[(usize, Tok)]) -> Vec<(usize, Tok)> {
    let mut out = Vec::new();
    let mut outer_brace_depth = 0usize;
    let mut i = 0usize;
    while i < tokens.len() {
        if let Some(attr_close) = inner_attribute_end(tokens, i)
            && is_cfg_test_attribute(&tokens[i + 3..attr_close])
        {
            if outer_brace_depth == 0 {
                return tokens.to_vec();
            }
            // Inner `#![cfg(test)]` inside a nested submodule applies only to that enclosing block.
            i = attr_close + 1;
            let mut local_depth = 1usize;
            while i < tokens.len() && local_depth > 0 {
                let token = tokens[i].clone();
                match token.1 {
                    Tok::Punct('{') => {
                        local_depth += 1;
                        outer_brace_depth += 1;
                        out.push(token);
                    }
                    Tok::Punct('}') => {
                        local_depth -= 1;
                        outer_brace_depth = outer_brace_depth.saturating_sub(1);
                        if local_depth > 0 {
                            out.push(token);
                        }
                    }
                    _ => out.push(token),
                }
                i += 1;
            }
            continue;
        }
        if let Some(attr_close) = attribute_end(tokens, i)
            && is_cfg_test_attribute(&tokens[i + 2..attr_close])
        {
            i = attr_close + 1;
            while let Some(next_close) = attribute_end(tokens, i) {
                // Keep sibling attributes (like `#[ignore = "..."]`) visible to per-function scans.
                out.extend_from_slice(&tokens[i..=next_close]);
                i = next_close + 1;
            }
            let mut brace_depth = 0usize;
            let mut paren_depth = 0usize;
            let mut bracket_depth = 0usize;
            while i < tokens.len() {
                let token = tokens[i].clone();
                match token.1 {
                    Tok::Punct('{') => {
                        brace_depth += 1;
                        out.push(token);
                        i += 1;
                    }
                    Tok::Punct('}') => {
                        brace_depth = brace_depth.saturating_sub(1);
                        out.push(token);
                        i += 1;
                        if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 {
                            break;
                        }
                    }
                    Tok::Punct('(') => {
                        paren_depth += 1;
                        out.push(token);
                        i += 1;
                    }
                    Tok::Punct(')') => {
                        paren_depth = paren_depth.saturating_sub(1);
                        out.push(token);
                        i += 1;
                    }
                    Tok::Punct('[') => {
                        bracket_depth += 1;
                        out.push(token);
                        i += 1;
                    }
                    Tok::Punct(']') => {
                        bracket_depth = bracket_depth.saturating_sub(1);
                        out.push(token);
                        i += 1;
                    }
                    Tok::Punct(';')
                        if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 =>
                    {
                        out.push(token);
                        i += 1;
                        break;
                    }
                    _ => {
                        out.push(token);
                        i += 1;
                    }
                }
            }
            continue;
        }
        match tokens[i].1 {
            Tok::Punct('{') => outer_brace_depth += 1,
            Tok::Punct('}') => outer_brace_depth = outer_brace_depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    out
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

fn normalize_sql_whitespace_upper(text: &str) -> String {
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
    if normalized.ends_with(' ') {
        normalized.pop();
    }
    normalized
}

fn has_parenthesized_keyword_option(
    normalized: &str,
    command: &str,
    required_opt: Option<&str>,
) -> bool {
    let bytes = normalized.as_bytes();
    let mut offset = 0usize;
    while let Some(pos) = normalized[offset..].find(command) {
        let start = offset + pos;
        let after = start + command.len();
        let before_ok = start == 0 || !is_word_byte(bytes[start - 1]);
        let after_ok = after == bytes.len() || !is_word_byte(bytes[after]);
        if before_ok && after_ok {
            let rest = normalized[after..].trim_start();
            if let Some(after_open) = rest.strip_prefix('(')
                && let Some(close_idx) = after_open.find(')')
            {
                let inside = &after_open[..close_idx];
                match required_opt {
                    None => return true,
                    Some(opt) if contains_word_phrase(inside, opt) => return true,
                    _ => {}
                }
            }
        }
        offset = start + 1;
    }
    false
}

fn has_lock_relation_in_mode(normalized: &str) -> bool {
    const PG_LOCK_MODES: &[&str] = &[
        "IN ACCESS SHARE MODE",
        "IN ROW SHARE MODE",
        "IN ROW EXCLUSIVE MODE",
        "IN SHARE UPDATE EXCLUSIVE MODE",
        "IN SHARE MODE",
        "IN SHARE ROW EXCLUSIVE MODE",
        "IN EXCLUSIVE MODE",
        "IN ACCESS EXCLUSIVE MODE",
    ];
    for statement in normalized.split(';') {
        let bytes = statement.as_bytes();
        let mut offset = 0usize;
        while let Some(pos) = statement[offset..].find("LOCK") {
            let start = offset + pos;
            let after = start + 4;
            let before_ok = start == 0 || !is_word_byte(bytes[start - 1]);
            let after_ok = after == bytes.len() || !is_word_byte(bytes[after]);
            if before_ok && after_ok {
                let tail = &statement[after..];
                for mode in PG_LOCK_MODES {
                    if let Some(mode_pos) = tail.find(mode) {
                        let mode_end = mode_pos + mode.len();
                        let mode_before_ok =
                            mode_pos == 0 || !is_word_byte(tail.as_bytes()[mode_pos - 1]);
                        let mode_after_ok =
                            mode_end == tail.len() || !is_word_byte(tail.as_bytes()[mode_end]);
                        if mode_before_ok && mode_after_ok {
                            let target = tail[..mode_pos].trim();
                            if !target.is_empty()
                                && target.bytes().all(|b| {
                                    b.is_ascii_alphanumeric()
                                        || matches!(
                                            b,
                                            b'_' | b'.' | b',' | b'"' | b'{' | b'}' | b' '
                                        )
                                })
                            {
                                return true;
                            }
                        }
                    }
                }
            }
            offset = start + 1;
        }
    }
    false
}

fn has_truncate_statement(normalized: &str) -> bool {
    for statement in normalized.split(';') {
        let trimmed = statement.trim();
        let Some(rest) = trimmed.strip_prefix("TRUNCATE") else {
            continue;
        };
        let Some(first) = rest.chars().next() else {
            continue;
        };
        if !first.is_ascii_whitespace() {
            continue;
        }
        let target = rest.trim_start();
        let target = target.strip_prefix("ONLY ").unwrap_or(target).trim_start();
        if target
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'"' | b'{'))
        {
            return true;
        }
    }
    false
}

fn has_cluster_statement(raw: &str, normalized: &str) -> bool {
    if contains_word_phrase(normalized, "CLUSTER VERBOSE")
        || has_parenthesized_keyword_option(normalized, "CLUSTER", Some("VERBOSE"))
    {
        return true;
    }
    // `CLUSTER <rel> USING <index>` (any casing).
    for statement in normalized.split(';') {
        let trimmed = statement.trim();
        if let Some(rest) = trimmed.strip_prefix("CLUSTER ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 3 && parts[1] == "USING" {
                return true;
            }
        }
    }
    // Statement-leading uppercase `CLUSTER;` or `CLUSTER <relation>` without English prose.
    for statement in raw.split(';') {
        let trimmed = statement.trim();
        if trimmed == "CLUSTER" && raw.contains(';') {
            return true;
        }
        if let Some(rest) = trimmed.strip_prefix("CLUSTER")
            && rest.chars().next().is_some_and(|c| c.is_ascii_whitespace())
        {
            let target = rest.trim();
            if !target.is_empty()
                && !target.contains(char::is_whitespace)
                && target.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'"' | b'{' | b'}')
                })
            {
                return true;
            }
        }
    }
    false
}

fn has_placeholder_ddl_verb(raw: &str) -> Option<&'static str> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{'
            && let Some(close_rel) = raw[i + 1..].find('}')
        {
            let after = i + 1 + close_rel + 1;
            let rest = raw[after..].trim_start();
            for (kw, label) in [
                ("TABLE", "{...} TABLE"),
                ("TRIGGER", "{...} TRIGGER"),
                ("INDEX", "{...} INDEX"),
            ] {
                if let Some(tail) = rest.strip_prefix(kw)
                    && tail.bytes().next().is_none_or(|b| !is_word_byte(b))
                {
                    return Some(label);
                }
            }
            i = after;
            continue;
        }
        i += 1;
    }
    None
}

fn find_table_locking_ddl(text: &str) -> Option<&'static str> {
    let normalized = normalize_sql_whitespace_upper(text);
    const PHRASES: &[&str] = &[
        "DROP TRIGGER",
        "CREATE TRIGGER",
        "CREATE CONSTRAINT TRIGGER",
        "CREATE OR REPLACE TRIGGER",
        "CREATE OR REPLACE CONSTRAINT TRIGGER",
        "ALTER TRIGGER",
        "ALTER TABLE",
        "DROP TABLE",
        "CREATE INDEX",
        "CREATE UNIQUE INDEX",
        "DROP INDEX",
        "ALTER INDEX",
        "CREATE POLICY",
        "DROP POLICY",
        "ALTER POLICY",
        "CREATE RULE",
        "CREATE OR REPLACE RULE",
        "DROP RULE",
        "LOCK TABLE",
        "VACUUM FULL",
        "TRUNCATE TABLE",
        "REINDEX TABLE",
        "REINDEX INDEX",
        "REINDEX SCHEMA",
        "REINDEX DATABASE",
        "REINDEX SYSTEM",
    ];
    if let Some(matched) = PHRASES
        .iter()
        .copied()
        .find(|pattern| contains_word_phrase(&normalized, pattern))
    {
        return Some(matched);
    }
    if has_parenthesized_keyword_option(&normalized, "VACUUM", Some("FULL")) {
        return Some("VACUUM FULL");
    }
    if has_parenthesized_keyword_option(&normalized, "REINDEX", None) {
        return Some("REINDEX");
    }
    if has_lock_relation_in_mode(&normalized) {
        return Some("LOCK ... IN ... MODE");
    }
    if has_truncate_statement(&normalized) {
        return Some("TRUNCATE");
    }
    if has_cluster_statement(text, &normalized) {
        return Some("CLUSTER");
    }
    if let Some(dynamic) = has_placeholder_ddl_verb(text) {
        return Some(dynamic);
    }
    None
}

fn extract_test_db_env_vars(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut vars = Vec::new();
    let mut offset = 0usize;
    while let Some(pos) = text[offset..].find("OPEN_COMPLIANCE_") {
        let start = offset + pos;
        let mut end = start;
        while end < bytes.len()
            && (bytes[end].is_ascii_uppercase()
                || bytes[end].is_ascii_digit()
                || bytes[end] == b'_')
        {
            end += 1;
        }
        let candidate = &text[start..end];
        if candidate.ends_with("_TEST_DATABASE_URL") {
            vars.push(candidate);
        }
        offset = end.max(start + 1);
    }
    vars
}

/// Checks whether the `(` at `open_paren_idx` belongs to `ScratchDatabase::<run*>` (including
/// optional generic turbofish `ScratchDatabase::run::<...>(...)`).
fn is_scratch_database_call(tokens: &[(usize, Tok)], open_paren_idx: usize) -> bool {
    if open_paren_idx == 0 {
        return false;
    }
    let mut method_idx = open_paren_idx - 1;
    // Skip optional turbofish `::< ... >`.
    if tokens[method_idx].1 == Tok::Punct('>') {
        let mut angle_depth = 0usize;
        let mut cursor = method_idx;
        loop {
            match tokens[cursor].1 {
                Tok::Punct('>') => angle_depth += 1,
                Tok::Punct('<') => {
                    angle_depth = angle_depth.saturating_sub(1);
                    if angle_depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            if cursor == 0 {
                return false;
            }
            cursor -= 1;
        }
        if cursor < 2 || tokens[cursor - 1].1 != Tok::ColonColon {
            return false;
        }
        method_idx = cursor - 2;
    }
    method_idx >= 2
        && matches!(
            (
                &tokens[method_idx - 2].1,
                &tokens[method_idx - 1].1,
                &tokens[method_idx].1,
            ),
            (Tok::Ident(ty), Tok::ColonColon, Tok::Ident(method))
                if ty == "ScratchDatabase"
                    && matches!(
                        method.as_str(),
                        "run"
                            | "run_with_max_connections"
                            | "run_with_options"
                            | "run_scratch_pool"
                    )
        )
}

/// Extracts the first closure parameter name inside `ScratchDatabase::run*(..., |<param>[, ...]| ...)`
/// so we can detect DDL executed against a captured outer shared pool.
fn extract_scratch_closure_param(tokens: &[(usize, Tok)], open_paren_idx: usize) -> Option<String> {
    let mut depth = 0usize;
    let mut i = open_paren_idx;
    while i < tokens.len() {
        match &tokens[i].1 {
            Tok::Punct('(') => depth += 1,
            Tok::Punct(')') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return None;
                }
            }
            Tok::Punct('|') if depth == 1 => {
                // Skip optional `mut` before parameter ident.
                let mut p = i + 1;
                if matches!(tokens.get(p), Some((_, Tok::Ident(kw))) if kw == "mut") {
                    p += 1;
                }
                if let Some((_, Tok::Ident(name))) = tokens.get(p) {
                    return Some(name.clone());
                }
                return None;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_non_sql_string_search_call(tokens: &[(usize, Tok)], lit_idx: usize) -> bool {
    lit_idx >= 3
        && tokens[lit_idx - 3].1 == Tok::Punct('.')
        && matches!(
            &tokens[lit_idx - 2].1,
            Tok::Ident(method)
                if matches!(method.as_str(), "find" | "contains" | "starts_with" | "ends_with")
        )
        && tokens[lit_idx - 1].1 == Tok::Punct('(')
        && matches!(tokens.get(lit_idx + 1), Some((_, Tok::Punct(')'))))
}

fn collect_module_string_consts(
    tokens: &[(usize, Tok)],
) -> (BTreeMap<String, String>, BTreeSet<String>) {
    let mut const_strings = BTreeMap::new();
    let mut exclusive_consts = BTreeSet::new();
    let mut i = 0usize;
    while i + 5 < tokens.len() {
        if matches!(&tokens[i].1, Tok::Ident(kw) if kw == "const")
            && let (_, Tok::Ident(name)) = &tokens[i + 1]
        {
            let mut j = i + 2;
            while j < tokens.len()
                && tokens[j].1 != Tok::Punct('=')
                && tokens[j].1 != Tok::Punct(';')
            {
                j += 1;
            }
            if j + 1 < tokens.len()
                && tokens[j].1 == Tok::Punct('=')
                && let (_, Tok::StringLit(val)) = &tokens[j + 1]
            {
                const_strings.insert(name.clone(), val.clone());
                if EXCLUSIVE_PER_RUN_DATABASES.contains(&val.as_str()) {
                    exclusive_consts.insert(name.clone());
                }
            }
        }
        i += 1;
    }
    (const_strings, exclusive_consts)
}

fn try_fold_concat_macro(tokens: &[(usize, Tok)], ident_idx: usize) -> Option<(usize, String)> {
    if !matches!(&tokens[ident_idx].1, Tok::Ident(name) if name == "concat")
        || !matches!(tokens.get(ident_idx + 1), Some((_, Tok::Punct('!'))))
        || !matches!(tokens.get(ident_idx + 2), Some((_, Tok::Punct('('))))
    {
        return None;
    }
    let mut combined = String::new();
    let mut depth = 0usize;
    let mut i = ident_idx + 2;
    while i < tokens.len() {
        match &tokens[i].1 {
            Tok::Punct('(') => depth += 1,
            Tok::Punct(')') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some((i, combined));
                }
            }
            Tok::StringLit(part) if depth == 1 => combined.push_str(part),
            _ => {}
        }
        i += 1;
    }
    None
}

fn try_expand_format_macro(
    tokens: &[(usize, Tok)],
    ident_idx: usize,
    bindings: &BTreeMap<String, String>,
) -> Option<(usize, String)> {
    if !matches!(&tokens[ident_idx].1, Tok::Ident(name) if name == "format")
        || !matches!(tokens.get(ident_idx + 1), Some((_, Tok::Punct('!'))))
        || !matches!(tokens.get(ident_idx + 2), Some((_, Tok::Punct('('))))
    {
        return None;
    }
    let open = ident_idx + 2;
    let mut depth = 0usize;
    let mut close = None;
    for (idx, (_, tok)) in tokens.iter().enumerate().skip(open) {
        match tok {
            Tok::Punct('(') => depth += 1,
            Tok::Punct(')') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close?;
    let args = split_top_level_commas(&tokens[open + 1..close]);
    let fmt = match args.first() {
        Some([(_, Tok::StringLit(s))]) => s.as_str(),
        _ => return None,
    };

    let mut positional: Vec<Option<String>> = Vec::new();
    let mut named: BTreeMap<String, String> = bindings.clone();
    for arg in args.iter().skip(1) {
        if arg.len() >= 3
            && let (_, Tok::Ident(k)) = &arg[0]
            && arg[1].1 == Tok::Punct('=')
        {
            if let [(_, Tok::StringLit(v))] = &arg[2..] {
                named.insert(k.clone(), v.clone());
            } else if let [(_, Tok::Ident(v))] = &arg[2..]
                && let Some(resolved) = bindings.get(v)
            {
                named.insert(k.clone(), resolved.clone());
            }
            continue;
        }
        let resolved = match arg {
            [(_, Tok::StringLit(v))] => Some(v.clone()),
            [(_, Tok::Ident(v))] => bindings.get(v).cloned(),
            _ => None,
        };
        positional.push(resolved);
    }

    // Substitute known named/positional string values into `fmt`.
    let mut expanded = String::with_capacity(fmt.len());
    let mut pos_idx = 0usize;
    let bytes = fmt.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                expanded.push('{');
                i += 2;
                continue;
            }
            if let Some(rel_close) = fmt[i + 1..].find('}') {
                let inner = &fmt[i + 1..i + 1 + rel_close];
                let key = inner.split(':').next().unwrap_or("");
                if key.is_empty() {
                    if let Some(Some(val)) = positional.get(pos_idx) {
                        expanded.push_str(val);
                    } else {
                        expanded.push_str(&fmt[i..=i + 1 + rel_close]);
                    }
                    pos_idx += 1;
                } else if let Some(val) = named.get(key) {
                    expanded.push_str(val);
                } else {
                    expanded.push_str(&fmt[i..=i + 1 + rel_close]);
                }
                i = i + 1 + rel_close + 1;
                continue;
            }
        }
        let ch = fmt[i..].chars().next().unwrap();
        expanded.push(ch);
        i += ch.len_utf8();
    }
    Some((close, expanded))
}

fn is_pool_acquisition_ident(ident: &str) -> bool {
    matches!(
        ident,
        "connect_and_migrate_env"
            | "connect_test_pool"
            | "connect_test_pool_result"
            | "db_pool"
            | "scratch_pool"
            | "skewed_pool"
            | "database_pool"
            | "PgPool"
            | "PgPoolOptions"
            | "PgConnection"
    )
}

fn is_sql_indicator_ident(ident: &str) -> bool {
    matches!(
        ident,
        "sqlx"
            | "PgPool"
            | "PgConnection"
            | "PgPoolOptions"
            | "ScratchDatabase"
            | "ScratchPool"
            | "TestHarness"
            | "connect_and_migrate_env"
            | "connect_test_pool"
            | "execute"
            | "query"
            | "query_scalar"
            | "query_as"
            | "raw_sql"
    )
}

/// Checks if the tokens immediately following a DDL expression up to `;` execute against an
/// explicit `.execute(...)` / `.fetch_*(...)` targeting `scratch_param`.
fn ddl_executes_directly_on_scratch_param(
    tokens: &[(usize, Tok)],
    from_idx: usize,
    scratch_param: &str,
) -> bool {
    let mut i = from_idx;
    while i < tokens.len() && tokens[i].1 != Tok::Punct(';') {
        if tokens[i].1 == Tok::Punct('.')
            && matches!(
                tokens.get(i + 1),
                Some((_, Tok::Ident(m)))
                    if matches!(
                        m.as_str(),
                        "execute" | "fetch_one" | "fetch_optional" | "fetch_all"
                    )
            )
            && matches!(tokens.get(i + 2), Some((_, Tok::Punct('('))))
        {
            let mut arg = i + 3;
            while matches!(tokens.get(arg), Some((_, Tok::Punct('&' | '*'))))
                || matches!(tokens.get(arg), Some((_, Tok::Ident(kw))) if kw == "mut")
            {
                arg += 1;
            }
            return matches!(
                tokens.get(arg),
                Some((_, Tok::Ident(target))) if target == scratch_param
            );
        }
        i += 1;
    }
    false
}

fn scan_unisolated_shared_db_ddl_tokens(rel: &str, tokens: &[(usize, Tok)]) -> Vec<String> {
    if tokens.is_empty() {
        return Vec::new();
    }

    let (module_const_strings, exclusive_consts) = collect_module_string_consts(tokens);

    struct ScratchFrame {
        paren_depth: usize,
        param: Option<String>,
        outer_had_pool: bool,
    }

    struct FnScope {
        open_depth: usize,
        has_scratch_pool_param: bool,
        has_raw_pool_param: bool,
        has_non_scratch_pool_in_body: bool,
        references_shared_db: bool,
        references_exclusive_db: bool,
        has_sql_indicator: bool,
        local_strings: BTreeMap<String, String>,
        ddl_hits: Vec<DdlHit>,
    }

    struct DdlHit {
        line: usize,
        ddl: &'static str,
        isolated_by_scratch: bool,
        in_non_sql_search: bool,
    }

    struct ConstDdl {
        name: String,
        line: usize,
        ddl: &'static str,
        is_pub: bool,
    }

    let mut violations = Vec::new();
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut scratch_frames: Vec<ScratchFrame> = Vec::new();
    let mut fn_stack: Vec<FnScope> = Vec::new();
    let mut module_const_ddls: Vec<ConstDdl> = Vec::new();
    let mut const_ref_isolated: BTreeMap<String, usize> = BTreeMap::new();
    let mut const_ref_unisolated: BTreeMap<String, usize> = BTreeMap::new();

    // Pending function metadata collected from attributes + signature before `{`.
    let mut pending_fn = false;
    let mut pending_attr_shared_db = false;
    let mut pending_sig_scratch_pool = false;
    let mut pending_sig_raw_pool = false;
    let mut pending_sig_sql = false;

    // Track current module-level `const` declaration (outside functions).
    let mut active_const: Option<(String, bool)> = None;

    let mut i = 0usize;
    while i < tokens.len() {
        let (line_no, ref tok) = tokens[i];

        // Inspect attributes right before items (e.g., `#[ignore = "requires ..."]`).
        if let Some(attr_close) = attribute_end(tokens, i) {
            for (_, atok) in &tokens[i + 2..attr_close] {
                if let Tok::StringLit(lit) = atok
                    && (lit.contains(MAIN_DATABASE)
                        || extract_test_db_env_vars(lit)
                            .iter()
                            .any(|v| !EXCLUSIVE_PER_RUN_DATABASES.contains(v)))
                {
                    pending_attr_shared_db = true;
                }
            }
            i = attr_close + 1;
            continue;
        }

        // Track module-level `const NAME: ... = ...;` declarations.
        if fn_stack.is_empty()
            && matches!(tok, Tok::Ident(kw) if kw == "const")
            && let Some((_, Tok::Ident(name))) = tokens.get(i + 1)
        {
            let is_pub = i > 0
                && (matches!(&tokens[i - 1].1, Tok::Ident(p) if p == "pub")
                    || (tokens[i - 1].1 == Tok::Punct(')') && {
                        // `pub(...) const`
                        let mut k = i - 1;
                        while k > 0 && tokens[k].1 != Tok::Punct('(') {
                            k -= 1;
                        }
                        k > 0 && matches!(&tokens[k - 1].1, Tok::Ident(p) if p == "pub")
                    }));
            active_const = Some((name.clone(), is_pub));
            pending_attr_shared_db = false;
            i += 2;
            continue;
        }

        // Track simple `let ident = "lit";` bindings inside functions for `format!` expansion.
        if let Some(scope) = fn_stack.last_mut()
            && matches!(tok, Tok::Ident(kw) if kw == "let")
            && let Some((_, Tok::Ident(var))) = tokens.get(i + 1)
            && matches!(tokens.get(i + 2), Some((_, Tok::Punct('='))))
            && let Some((_, Tok::StringLit(val))) = tokens.get(i + 3)
        {
            scope.local_strings.insert(var.clone(), val.clone());
        }

        // Fold `concat!(...)` or expand `format!(...)` before inspecting individual literals.
        let mut macro_hit: Option<(usize, String, usize)> = None;
        if let Some((end_idx, combined)) = try_fold_concat_macro(tokens, i) {
            macro_hit = Some((line_no, combined, end_idx));
        } else if matches!(tok, Tok::Ident(name) if name == "format") {
            let mut bindings = module_const_strings.clone();
            if let Some(scope) = fn_stack.last() {
                for (k, v) in &scope.local_strings {
                    bindings.insert(k.clone(), v.clone());
                }
            }
            if let Some((end_idx, expanded)) = try_expand_format_macro(tokens, i, &bindings) {
                macro_hit = Some((line_no, expanded, end_idx));
            }
        }
        if let Some((hit_line, text, end_idx)) = macro_hit {
            if let Some(ddl) = find_table_locking_ddl(&text) {
                let isolated_by_scratch = match scratch_frames.last() {
                    Some(frame) if !frame.outer_had_pool => true,
                    Some(frame) => frame.param.as_deref().is_some_and(|p| {
                        ddl_executes_directly_on_scratch_param(tokens, end_idx + 1, p)
                    }),
                    None => false,
                };
                if let Some(scope) = fn_stack.last_mut() {
                    scope.ddl_hits.push(DdlHit {
                        line: hit_line,
                        ddl,
                        isolated_by_scratch,
                        in_non_sql_search: false,
                    });
                } else if let Some((ref cname, is_pub)) = active_const {
                    module_const_ddls.push(ConstDdl {
                        name: cname.clone(),
                        line: hit_line,
                        ddl,
                        is_pub,
                    });
                } else {
                    violations.push(format!(
                        "{rel}:{hit_line}: unisolated `{ddl}` outside ScratchDatabase::run or a dedicated test DB"
                    ));
                }
            }
            i = end_idx + 1;
            continue;
        }

        match tok {
            Tok::Ident(ident) if ident == "fn" => {
                let prev_is_path =
                    i > 0 && matches!(tokens[i - 1].1, Tok::ColonColon | Tok::Punct('.'));
                let next_is_name = matches!(tokens.get(i + 1), Some((_, Tok::Ident(_))));
                if !prev_is_path && next_is_name {
                    pending_fn = true;
                    pending_sig_scratch_pool = false;
                    pending_sig_raw_pool = false;
                    pending_sig_sql = false;
                }
            }
            Tok::Ident(ident) => {
                if pending_fn {
                    if ident == "ScratchPool" {
                        pending_sig_scratch_pool = true;
                        pending_sig_sql = true;
                    } else if matches!(ident.as_str(), "PgPool" | "PgConnection") {
                        pending_sig_raw_pool = true;
                        pending_sig_sql = true;
                    }
                }
                if let Some(scope) = fn_stack.last_mut() {
                    if is_sql_indicator_ident(ident) {
                        scope.has_sql_indicator = true;
                    }
                    if ident == "MAIN_DATABASE" {
                        scope.references_shared_db = true;
                    }
                    if exclusive_consts.contains(ident) {
                        scope.references_exclusive_db = true;
                    }
                    // Track non-scratch pool creation outside `ScratchDatabase::run*`.
                    if scratch_frames.is_empty() {
                        if is_pool_acquisition_ident(ident) {
                            scope.has_non_scratch_pool_in_body = true;
                        }
                        if ident == "TestHarness"
                            && matches!(tokens.get(i + 1), Some((_, Tok::ColonColon)))
                            && matches!(tokens.get(i + 2), Some((_, Tok::Ident(m))) if m == "new")
                        {
                            scope.has_non_scratch_pool_in_body = true;
                            scope.references_shared_db = true;
                        }
                        if matches!(ident.as_str(), "database" | "db_pool" | "test_pool")
                            && matches!(tokens.get(i + 1), Some((_, Tok::Punct('('))))
                        {
                            scope.has_non_scratch_pool_in_body = true;
                            scope.references_shared_db = true;
                        }
                    }
                    // Track references to module-level constants so private scratch-only DDL
                    // constants do not produce false positives.
                    if module_const_strings.contains_key(ident) {
                        let isolated = !scratch_frames.is_empty()
                            || (scope.has_scratch_pool_param && !scope.has_raw_pool_param)
                            || (scope.references_exclusive_db
                                && !scope.references_shared_db
                                && !scope.has_raw_pool_param);
                        if isolated {
                            *const_ref_isolated.entry(ident.clone()).or_default() += 1;
                        } else {
                            *const_ref_unisolated.entry(ident.clone()).or_default() += 1;
                        }
                    }
                }
            }
            Tok::Punct('(') => {
                if is_scratch_database_call(tokens, i) {
                    let outer_had_pool = fn_stack.last().is_some_and(|scope| {
                        scope.has_raw_pool_param || scope.has_non_scratch_pool_in_body
                    });
                    let param = extract_scratch_closure_param(tokens, i);
                    scratch_frames.push(ScratchFrame {
                        paren_depth,
                        param,
                        outer_had_pool,
                    });
                }
                paren_depth += 1;
            }
            Tok::Punct(')') => {
                paren_depth = paren_depth.saturating_sub(1);
                if scratch_frames
                    .last()
                    .is_some_and(|frame| frame.paren_depth == paren_depth)
                {
                    scratch_frames.pop();
                }
            }
            Tok::Punct('[') => {
                bracket_depth += 1;
            }
            Tok::Punct(']') => {
                bracket_depth = bracket_depth.saturating_sub(1);
            }
            Tok::Punct('{') => {
                if pending_fn && paren_depth == 0 && bracket_depth == 0 {
                    fn_stack.push(FnScope {
                        open_depth: brace_depth,
                        has_scratch_pool_param: pending_sig_scratch_pool,
                        has_raw_pool_param: pending_sig_raw_pool,
                        has_non_scratch_pool_in_body: false,
                        references_shared_db: pending_attr_shared_db,
                        references_exclusive_db: false,
                        has_sql_indicator: pending_sig_sql,
                        local_strings: BTreeMap::new(),
                        ddl_hits: Vec::new(),
                    });
                    pending_fn = false;
                    pending_attr_shared_db = false;
                    pending_sig_scratch_pool = false;
                    pending_sig_raw_pool = false;
                    pending_sig_sql = false;
                } else if fn_stack.is_empty() && paren_depth == 0 && bracket_depth == 0 {
                    pending_attr_shared_db = false;
                }
                brace_depth += 1;
            }
            Tok::Punct(';') => {
                if paren_depth == 0 && bracket_depth == 0 {
                    pending_fn = false;
                    if fn_stack.is_empty() && brace_depth == 0 {
                        active_const = None;
                        pending_attr_shared_db = false;
                    }
                }
            }
            Tok::Punct('}') => {
                brace_depth = brace_depth.saturating_sub(1);
                while fn_stack
                    .last()
                    .is_some_and(|scope| scope.open_depth == brace_depth)
                {
                    let scope = fn_stack.pop().unwrap();
                    let isolated_by_scratch_pool = scope.has_scratch_pool_param
                        && !scope.has_raw_pool_param
                        && !scope.has_non_scratch_pool_in_body
                        && !scope.references_shared_db;
                    let isolated_by_exclusive_db = scope.references_exclusive_db
                        && !scope.references_shared_db
                        && !scope.has_raw_pool_param;
                    for hit in scope.ddl_hits {
                        if hit.isolated_by_scratch
                            || isolated_by_scratch_pool
                            || isolated_by_exclusive_db
                        {
                            continue;
                        }
                        if hit.in_non_sql_search && !scope.has_sql_indicator {
                            continue;
                        }
                        violations.push(format!(
                            "{rel}:{}: unisolated `{}` outside ScratchDatabase::run or a dedicated test DB",
                            hit.line, hit.ddl
                        ));
                    }
                }
            }
            Tok::StringLit(text) => {
                if let Some(scope) = fn_stack.last_mut() {
                    if text.contains(MAIN_DATABASE) {
                        scope.references_shared_db = true;
                    }
                    for env_var in extract_test_db_env_vars(text) {
                        if EXCLUSIVE_PER_RUN_DATABASES.contains(&env_var) {
                            scope.references_exclusive_db = true;
                        } else {
                            scope.references_shared_db = true;
                        }
                    }
                }
                if let Some(ddl) = find_table_locking_ddl(text) {
                    let isolated_by_scratch = match scratch_frames.last() {
                        Some(frame) if !frame.outer_had_pool => true,
                        Some(frame) => frame.param.as_deref().is_some_and(|p| {
                            ddl_executes_directly_on_scratch_param(tokens, i + 1, p)
                        }),
                        None => false,
                    };
                    let in_non_sql_search = is_non_sql_string_search_call(tokens, i);
                    if let Some(scope) = fn_stack.last_mut() {
                        scope.ddl_hits.push(DdlHit {
                            line: line_no,
                            ddl,
                            isolated_by_scratch,
                            in_non_sql_search,
                        });
                    } else if let Some((ref cname, is_pub)) = active_const {
                        module_const_ddls.push(ConstDdl {
                            name: cname.clone(),
                            line: line_no,
                            ddl,
                            is_pub,
                        });
                    } else if !isolated_by_scratch {
                        violations.push(format!(
                            "{rel}:{line_no}: unisolated `{ddl}` outside ScratchDatabase::run or a dedicated test DB"
                        ));
                    }
                }
            }
            Tok::ColonColon | Tok::Punct(_) => {}
        }

        i += 1;
    }

    for c in module_const_ddls {
        let iso_refs = const_ref_isolated.get(&c.name).copied().unwrap_or(0);
        let uniso_refs = const_ref_unisolated.get(&c.name).copied().unwrap_or(0);
        if !c.is_pub && iso_refs > 0 && uniso_refs == 0 {
            continue;
        }
        violations.push(format!(
            "{rel}:{}: unisolated `{}` in const `{}` outside ScratchDatabase::run or a dedicated test DB",
            c.line, c.ddl, c.name
        ));
    }

    violations
}

fn scan_unisolated_shared_db_ddl(rel: &str, source: &str) -> Vec<String> {
    let all_tokens = lex_rust(source);
    let tokens = if is_path_test_file(rel) || has_top_level_cfg_test_inner_attribute(&all_tokens) {
        all_tokens
    } else {
        extract_cfg_test_tokens(&all_tokens)
    };
    scan_unisolated_shared_db_ddl_tokens(rel, &tokens)
}

/// Scans test tokens for raw direct `PgPool::connect`, `PgConnection::connect`, or unbounded
/// `PgPoolOptions::new()...connect(...)` / `database_pool()...connect(...)` calls that bypass
/// `with_default_lock_timeout` / `test_connect_options`.
fn scan_unbounded_test_pool_connects(rel: &str, tokens: &[(usize, Tok)]) -> Vec<String> {
    let mut violations = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let (line_no, ref tok) = tokens[i];
        // Direct `PgPool::connect(` or `PgConnection::connect(`.
        if i + 3 < tokens.len()
            && let Tok::Ident(ty) = tok
            && matches!(ty.as_str(), "PgPool" | "PgConnection")
            && tokens[i + 1].1 == Tok::ColonColon
            && matches!(&tokens[i + 2].1, Tok::Ident(m) if m == "connect")
            && tokens[i + 3].1 == Tok::Punct('(')
        {
            violations.push(format!(
                "{rel}:{line_no}: direct `{ty}::connect(...)` bypasses bounded test lock_timeout helper"
            ));
            i += 4;
            continue;
        }
        // `PgPoolOptions::new()` or `database_pool()` chained directly into `.connect(` instead of
        // `.connect_lazy(` or `.connect_with(test_connect_options(...))`.
        let is_pool_builder = (i + 3 < tokens.len()
            && matches!(tok, Tok::Ident(ty) if ty == "PgPoolOptions")
            && tokens[i + 1].1 == Tok::ColonColon
            && matches!(&tokens[i + 2].1, Tok::Ident(m) if m == "new")
            && tokens[i + 3].1 == Tok::Punct('('))
            || (i + 1 < tokens.len()
                && matches!(tok, Tok::Ident(f) if f == "database_pool")
                && tokens[i + 1].1 == Tok::Punct('('));
        if is_pool_builder {
            let mut j = i + 1;
            let mut paren = 0usize;
            while j < tokens.len() {
                match &tokens[j].1 {
                    Tok::Punct('(') => paren += 1,
                    Tok::Punct(')') => paren = paren.saturating_sub(1),
                    Tok::Punct(';') if paren == 0 => break,
                    Tok::Punct('.')
                        if paren == 0
                            && matches!(
                                tokens.get(j + 1),
                                Some((_, Tok::Ident(m))) if m == "connect"
                            )
                            && matches!(tokens.get(j + 2), Some((_, Tok::Punct('(')))) =>
                    {
                        violations.push(format!(
                            "{rel}:{}: unbounded `.connect(...)` on pool builder bypasses test lock_timeout",
                            tokens[j + 1].0
                        ));
                        break;
                    }
                    _ => {}
                }
                j += 1;
            }
        }
        i += 1;
    }
    violations
}

async fn assert_pool_lock_timeout(pool: &PgPool, expected_ms: i64, label: &str) {
    let (setting, unit, source): (String, Option<String>, String) =
        sqlx::query_as("SELECT setting, unit, source FROM pg_settings WHERE name = 'lock_timeout'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(unit.as_deref(), Some("ms"), "{label}: unexpected unit");
    assert_eq!(
        setting.parse::<i64>().unwrap(),
        expected_ms,
        "{label}: lock_timeout must match default_lock_timeout()"
    );
    assert_eq!(
        source, "client",
        "{label}: lock_timeout must come from client connection options (not only ALTER DATABASE)"
    );
    let shown: String = sqlx::query_scalar("SHOW lock_timeout")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_ne!(shown, "0", "{label}: SHOW lock_timeout must be non-zero");
}

#[test]
fn shared_db_ddl_guard_catches_unisolated_ddl() {
    for (label, rel, snippet) in [
        (
            "drop trigger on shared DB",
            "src/example/tests.rs",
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
            "src/example/tests.rs",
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
            "alter trigger on shared DB",
            "src/example/tests.rs",
            r#"
            async fn bad(pool: &PgPool) {
                sqlx::query("ALTER TRIGGER t ON checks RENAME TO t2").execute(pool).await.unwrap();
            }
            "#,
        ),
        (
            "multiline alter table on shared DB",
            "src/example/tests.rs",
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
            "create unique index on shared DB",
            "src/example/tests.rs",
            r#"
            async fn bad(pool: &PgPool) {
                sqlx::query("CREATE UNIQUE INDEX idx_bad ON evidence_documents (workspace_id)")
                    .execute(pool)
                    .await
                    .unwrap();
            }
            "#,
        ),
        (
            "drop index on shared DB",
            "src/example/tests.rs",
            r#"
            async fn bad(pool: &PgPool) {
                sqlx::query("DROP INDEX IF EXISTS idx_bad").execute(pool).await.unwrap();
            }
            "#,
        ),
        (
            "alter index on shared DB",
            "src/example/tests.rs",
            r#"
            async fn bad(pool: &PgPool) {
                sqlx::query("ALTER INDEX idx_bad RENAME TO idx_bad2").execute(pool).await.unwrap();
            }
            "#,
        ),
        (
            "truncate without TABLE keyword on shared DB",
            "src/example/tests.rs",
            r#"
            async fn bad(pool: &PgPool) {
                sqlx::query("TRUNCATE checks RESTART IDENTITY").execute(pool).await.unwrap();
            }
            "#,
        ),
        (
            "drop table on shared DB",
            "src/example/tests.rs",
            r#"
            async fn bad(pool: &PgPool) {
                sqlx::query("DROP TABLE IF EXISTS checks").execute(pool).await.unwrap();
            }
            "#,
        ),
        (
            "reindex on shared DB",
            "src/example/tests.rs",
            r#"
            async fn bad(pool: &PgPool) {
                sqlx::query("REINDEX TABLE checks").execute(pool).await.unwrap();
            }
            "#,
        ),
        (
            "vacuum full and vacuum(full) on shared DB",
            "src/example/tests.rs",
            r#"
            async fn bad(pool: &PgPool) {
                sqlx::query("VACUUM (VERBOSE, FULL) checks").execute(pool).await.unwrap();
            }
            "#,
        ),
        (
            "cluster on shared DB",
            "src/example/tests.rs",
            r#"
            async fn bad(pool: &PgPool) {
                sqlx::query("CLUSTER checks USING checks_pkey").execute(pool).await.unwrap();
            }
            "#,
        ),
        (
            "policy and rule DDL on shared DB",
            "src/example/tests.rs",
            r#"
            async fn bad(pool: &PgPool) {
                sqlx::query("CREATE POLICY p ON checks USING (true)").execute(pool).await.unwrap();
            }
            "#,
        ),
        (
            "create rule on shared DB",
            "src/example/tests.rs",
            r#"
            async fn bad(pool: &PgPool) {
                sqlx::query("CREATE OR REPLACE RULE r AS ON INSERT TO checks DO NOTHING").execute(pool).await.unwrap();
            }
            "#,
        ),
        (
            "lock table on shared DB",
            "src/example/tests.rs",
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
            "lock relation without TABLE keyword on shared DB",
            "src/example/tests.rs",
            r#"
            async fn bad(pool: &PgPool) {
                sqlx::query("LOCK checks IN ACCESS EXCLUSIVE MODE").execute(pool).await.unwrap();
            }
            "#,
        ),
        (
            "ddl after ScratchDatabase::run closes",
            "src/example/tests.rs",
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
        (
            "ddl on shared multi-module non-main DB (_google)",
            "src/entra/tests.rs",
            r#"
            const DB: &str = "OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL";
            async fn bad_shared_google() {
                let pool = crate::test_support::connect_and_migrate_env(DB).await;
                sqlx::query("DROP TRIGGER t ON checks").execute(&pool).await.unwrap();
            }
            "#,
        ),
        (
            "mixed file with exclusive DB plus sibling test calling super::database()",
            "src/github_routes/tests/writer_policy_lock.rs",
            r#"
            const POLICY: &str = "OPEN_COMPLIANCE_WRITER_POLICY_TEST_DATABASE_URL";
            async fn good_exclusive() {
                let pool = scratch_pool(POLICY).await;
                sqlx::query("LOCK TABLE checks IN ACCESS EXCLUSIVE MODE").execute(&pool).await.unwrap();
            }
            async fn bad_sibling_without_main_env_literal() {
                let pool = super::database().await;
                sqlx::query("ALTER TABLE checks DROP CONSTRAINT foo").execute(&pool).await.unwrap();
            }
            "#,
        ),
        (
            "helper indirection without sqlx identifier in body",
            "src/example/tests.rs",
            r#"
            async fn bad_helper_indirection(pool: &PgPool) {
                run_sql(pool, "ALTER TABLE checks ADD CONSTRAINT bad CHECK (true)").await;
            }
            "#,
        ),
        (
            "sql-returning helper without sqlx",
            "src/example/tests.rs",
            r#"
            fn ddl_sql() -> &'static str {
                "ALTER TABLE checks DROP CONSTRAINT foo"
            }
            "#,
        ),
        (
            "imported query() with PgPool only in signature",
            "src/example/tests.rs",
            r#"
            use sqlx::query;
            async fn bad_sig_only(pool: &PgPool) {
                query("ALTER TABLE checks DROP CONSTRAINT foo").fetch_optional(pool).await.unwrap();
            }
            "#,
        ),
        (
            "const DDL in helper file without sqlx",
            "src/test_support/helper.rs",
            r#"
            pub const BAD_DDL: &str = "ALTER TABLE checks DROP CONSTRAINT foo";
            "#,
        ),
        (
            "split literal via concat!",
            "src/example/tests.rs",
            r#"
            async fn bad_concat(pool: &PgPool) {
                sqlx::query(concat!("ALTER ", "TABLE checks DROP CONSTRAINT foo"))
                    .execute(pool)
                    .await
                    .unwrap();
            }
            "#,
        ),
        (
            "dynamic verb via format!",
            "src/example/tests.rs",
            r#"
            async fn bad_format(pool: &PgPool, verb: &str) {
                sqlx::query(&format!("{verb} TABLE checks DROP CONSTRAINT foo"))
                    .execute(pool)
                    .await
                    .unwrap();
            }
            "#,
        ),
        (
            "ddl inside untrusted with_isolated_db function name",
            "src/example/tests.rs",
            r#"
            async fn bad_fake_wrapper() {
                with_isolated_db(|pool| async move {
                    sqlx::query("ALTER TABLE checks DROP CONSTRAINT foo").execute(&pool).await.unwrap();
                }).await;
            }
            "#,
        ),
        (
            "ddl before ScratchDbs::create",
            "tests/cli/example.rs",
            r#"
            async fn bad_before_scratch_dbs(pool: &PgPool) {
                sqlx::query("ALTER TABLE checks DROP CONSTRAINT foo").execute(pool).await.unwrap();
                let _dbs = ScratchDbs::create(&["a"]).await;
            }
            "#,
        ),
        (
            "ddl on captured outer shared pool inside ScratchDatabase::run",
            "src/example/tests.rs",
            r#"
            async fn bad_captured_outer() {
                let shared = crate::test_support::connect_and_migrate_env(
                    "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
                ).await;
                let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
                ScratchDatabase::run(&url, "oc_fake", |_scratch| async move {
                    sqlx::query("ALTER TABLE checks ADD CONSTRAINT bad CHECK (true)")
                        .execute(&shared)
                        .await
                        .unwrap();
                }).await;
            }
            "#,
        ),
        (
            "ScratchPool fn also accepting raw PgPool",
            "src/example/tests.rs",
            r#"
            async fn bad_dual_pool(_scratch: &ScratchPool, shared: &PgPool) {
                sqlx::query("ALTER TABLE checks DROP CONSTRAINT foo").execute(shared).await.unwrap();
            }
            "#,
        ),
        (
            "unisolated ddl inside parent-gated test_support helper",
            "src/test_support/shared_helper.rs",
            r#"
            pub(crate) async fn mutate(pool: &PgPool) {
                sqlx::query("ALTER TABLE checks ADD CONSTRAINT bad CHECK (true)")
                    .execute(pool)
                    .await
                    .unwrap();
            }
            "#,
        ),
        (
            "split *_tests/ submodule directory",
            "src/error_contract_tests/sub.rs",
            r#"
            async fn bad_split_submodule(pool: &PgPool) {
                sqlx::query("CREATE UNIQUE INDEX idx_x ON checks (id)").execute(pool).await.unwrap();
            }
            "#,
        ),
        (
            "cfg(all(test, unix)) block",
            "crates/core/src/example.rs",
            r#"
            #[cfg(all(test, unix))]
            mod tests {
                async fn bad_cfg_all(pool: &PgPool) {
                    sqlx::query("DROP INDEX idx_x").execute(pool).await.unwrap();
                }
            }
            "#,
        ),
        (
            "cfg(feature = \"test-support\") item",
            "crates/core/src/example.rs",
            r#"
            #[cfg(feature = "test-support")]
            pub async fn bad_test_support(pool: &PgPool) {
                sqlx::query("DROP TABLE checks").execute(pool).await.unwrap();
            }
            "#,
        ),
        (
            "cfg(test) item with brace block inside bracket type",
            "crates/core/src/example.rs",
            r#"
            #[cfg(test)]
            fn bad_const_generic(_buf: [u8; { 1 }], pool: &PgPool) {
                let _ = sqlx::query("DROP TRIGGER hidden ON checks").execute(pool);
            }
            "#,
        ),
        (
            "unbalanced closing brace inside raw and multiline strings before ddl in cfg(test)",
            "crates/core/src/example.rs",
            r###"
            #[cfg(test)]
            mod tests {
                async fn bad_after_raw_and_multiline_braces(pool: &PgPool) {
                    let _raw = r#" unbalanced }}} closing braces "#;
                    let _multi = "line one
                    }}}
                    line three";
                    sqlx::query("DROP TRIGGER hidden ON checks").execute(pool).await.unwrap();
                }
            }
            "###,
        ),
    ] {
        let hits = scan_unisolated_shared_db_ddl(rel, snippet);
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
            "ScratchDatabase::run with turbofish",
            "src/example/tests.rs",
            r#"
            async fn good_turbofish() {
                let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
                ScratchDatabase::run::<_, _, ()>(&url, "oc_good", |pool| async move {
                    sqlx::query("DROP TRIGGER t ON checks").execute(&pool).await.unwrap();
                })
                .await;
            }
            "#,
        ),
        (
            "ScratchPool-typed helper",
            "src/example/tests.rs",
            r#"
            async fn good_scratch_pool(pool: &ScratchPool) {
                sqlx::query("ALTER TABLE checks ADD CONSTRAINT ok CHECK (true)")
                    .execute(pool.pool())
                    .await
                    .unwrap();
            }
            "#,
        ),
        (
            "private const DDL used only inside ScratchDatabase::run",
            "src/example/tests.rs",
            r#"
            const DROP_SQL: &str = "DROP TRIGGER t ON checks";
            async fn good_const() {
                let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
                ScratchDatabase::run(&url, "oc_good", |pool| async move {
                    sqlx::query(DROP_SQL).execute(&pool).await.unwrap();
                })
                .await;
            }
            "#,
        ),
        (
            "exclusive per-run database env var in same function",
            "src/example/tests.rs",
            r#"
            const POLICY_DB: &str = "OPEN_COMPLIANCE_WRITER_POLICY_TEST_DATABASE_URL";
            async fn good_dedicated() {
                let pool = crate::test_support::connect_and_migrate_env(POLICY_DB).await;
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
                    let sql = include_str!("0182.sql");
                    assert!(sql.find("ALTER TABLE access_events ADD CHECK (kind IN (").is_some());
                }
            }
            "#,
        ),
        (
            "English cluster and vault lock prose in connector unit tests",
            "crates/aws/src/rules.rs",
            r#"
            #[cfg(test)]
            mod tests {
                #[test]
                fn prose_not_sql() {
                    let _a = "AWS Backup Vault Lock immutability in Compliance mode";
                    let _b = "CLUSTER";
                    let _c = "cluster warehouse ";
                    let _d = "Every dedicated cluster (including Atlas Infinite)";
                }
            }
            "#,
        ),
        (
            "production cfg(not(any(test, ...))) is not treated as test code",
            "crates/core/src/prod.rs",
            r#"
            #[cfg(not(any(test, feature = "bench")))]
            async fn prod_only(pool: &PgPool) {
                sqlx::query("ALTER TABLE checks ADD CONSTRAINT prod CHECK (true)")
                    .execute(pool)
                    .await
                    .unwrap();
            }
            "#,
        ),
        (
            "nested submodule #![cfg(test)] does not treat outer production code as test code",
            "crates/core/src/prod.rs",
            r#"
            async fn prod_drop_temp(pool: &PgPool) {
                sqlx::query("DROP TABLE IF EXISTS public._open_compliance_pending_restore")
                    .execute(pool)
                    .await
                    .unwrap();
            }
            mod inner_tests {
                #![cfg(test)]
                fn ok_unit() {
                    assert_eq!(1 + 1, 2);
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

    // Verify structural parent-gated module discovery covers presets/fix_verification.rs style
    // trees where the child file contains no internal `#[cfg(test)]`.
    let synthetic_tree = BTreeMap::from([
        (
            "src/route_guard_app.rs".to_owned(),
            lex_rust("#[cfg(test)] mod presets;"),
        ),
        (
            "src/route_guard_app/presets.rs".to_owned(),
            lex_rust("mod fix_verification;"),
        ),
        (
            "src/route_guard_app/presets/fix_verification.rs".to_owned(),
            lex_rust(
                r#"async fn bad(pool: &PgPool) { sqlx::query("DROP INDEX x").execute(pool).await.unwrap(); }"#,
            ),
        ),
    ]);
    let discovered = discover_always_test_files(&synthetic_tree);
    assert!(
        discovered.contains("src/route_guard_app/presets/fix_verification.rs"),
        "structural discovery must find child submodules of #[cfg(test)] modules"
    );
    let child_hits = scan_unisolated_shared_db_ddl_tokens(
        "src/route_guard_app/presets/fix_verification.rs",
        &synthetic_tree["src/route_guard_app/presets/fix_verification.rs"],
    );
    assert!(
        !child_hits.is_empty(),
        "DDL inside structurally discovered child test submodule must be caught"
    );

    // Verify the bounded lock_timeout pool-bypass scanner catches raw connects and accepts bounded ones.
    for (label, snippet) in [
        (
            "raw PgPool::connect",
            "async fn bad(url: &str) { let _ = PgPool::connect(url).await; }",
        ),
        (
            "raw PgConnection::connect",
            "async fn bad(url: &str) { let _ = PgConnection::connect(url).await; }",
        ),
        (
            "unbounded PgPoolOptions::new().connect",
            "async fn bad(url: &str) { let _ = PgPoolOptions::new().max_connections(5).connect(url).await; }",
        ),
        (
            "unbounded database_pool().connect",
            "async fn bad(url: &str) { let _ = crate::database_pool().connect(url).await; }",
        ),
    ] {
        let hits = scan_unbounded_test_pool_connects("src/example/tests.rs", &lex_rust(snippet));
        assert!(
            !hits.is_empty(),
            "pool lock_timeout guard must reject `{label}`, got no hits"
        );
    }
    let safe_pool_hits = scan_unbounded_test_pool_connects(
        "src/example/tests.rs",
        &lex_rust(
            r#"
            async fn ok(url: &str) {
                let _ = PgPoolOptions::new().connect_lazy("postgres://unused@127.0.0.1:9/unused");
                let _ = PgPoolOptions::new()
                    .max_connections(5)
                    .connect_with(crate::test_support::test_connect_options(url))
                    .await;
            }
            "#,
        ),
    );
    assert!(
        safe_pool_hits.is_empty(),
        "pool lock_timeout guard must accept lazy and test_connect_options pools, got: {safe_pool_hits:?}"
    );
}

#[test]
fn rust_tests_do_not_run_ddl_on_shared_database() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for subdir in ["src", "crates", "tests"] {
        walk_rs_files(&manifest_dir.join(subdir), &mut files);
    }
    files.sort();

    let mut lexed_by_rel: BTreeMap<String, Vec<(usize, Tok)>> = BTreeMap::new();
    for path in files {
        let rel = path
            .strip_prefix(manifest_dir)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let source = fs::read_to_string(&path).unwrap();
        lexed_by_rel.insert(rel, lex_rust(&source));
    }

    let always_test_files = discover_always_test_files(&lexed_by_rel);
    let mut extracted_token_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut ddl_violations = Vec::new();
    let mut pool_violations = Vec::new();

    for (rel, all_tokens) in &lexed_by_rel {
        let tokens = if always_test_files.contains(rel) {
            all_tokens.clone()
        } else {
            extract_cfg_test_tokens(all_tokens)
        };
        extracted_token_counts.insert(rel.clone(), tokens.len());

        if rel == "src/test_support/ddl_isolation_tests.rs" {
            continue;
        }
        ddl_violations.extend(scan_unisolated_shared_db_ddl_tokens(rel, &tokens));

        if !matches!(
            rel.as_str(),
            "crates/core/src/scratch_database.rs"
                | "crates/core/src/test_support.rs"
                | "src/test_support.rs"
        ) {
            pool_violations.extend(scan_unbounded_test_pool_connects(rel, &tokens));
        }
    }

    for required in KNOWN_SCANNED_FILES {
        let count = extracted_token_counts.get(*required).copied().unwrap_or(0);
        assert!(
            count > 0,
            "DDL isolation scanner missed or extracted 0 test tokens from expected file `{required}`"
        );
    }

    assert!(
        ddl_violations.is_empty(),
        "shared-DB DDL isolation violations:\n{}",
        ddl_violations.join("\n")
    );
    assert!(
        pool_violations.is_empty(),
        "test pool lock_timeout bypass violations:\n{}",
        pool_violations.join("\n")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn isolation_harness_catches_unisolated_ddl_while_test_runs() {
    let url = std::env::var(MAIN_DATABASE).unwrap();
    ScratchDatabase::run_with_options(&url, "oc_iso_self", 10, |pool, options| async move {
        sqlx::query("CREATE TABLE public.access_events (id integer)")
            .execute(&pool)
            .await
            .unwrap();
        let token = crate::access::random_token().unwrap();
        let bad_app_name = format!("oc_iso_self_{}", &token[..16]);
        let bad_pool = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(options.application_name(&bad_app_name))
            .await
            .unwrap();
        let bad_pool_for_task = bad_pool.clone();
        let err = check_isolated_reader_on_pool(
            pool.clone(),
            "access_events",
            move || async move {
                let _ = sqlx::query(
                    "ALTER TABLE access_events ADD CONSTRAINT fixture_self_test CHECK (true) NOT VALID",
                )
                .execute(&bad_pool_for_task)
                .await;
            },
            "SELECT 0::bigint",
            Duration::from_secs(1),
            Duration::from_secs(10),
        )
        .await
        .expect_err("concurrent reader probe must fail while unisolated ALTER TABLE is queued");
        assert!(
            err.contains("concurrent shared reader"),
            "expected concurrent reader block failure, got: {err}"
        );
        sqlx::query(
            "SELECT pg_cancel_backend(pid)
             FROM pg_stat_activity
             WHERE datname = current_database()
               AND application_name = $1
               AND pid <> pg_backend_pid()",
        )
        .bind(&bad_app_name)
        .execute(&pool)
        .await
        .unwrap();
        bad_pool.close().await;
        if bad_pool.size() > 0 {
            // Drain any aborted connection that returned to idle_conns mid-close
            // after PoolInner::close() acquired the last semaphore permit.
            bad_pool.close().await;
        }
        drop(bad_pool);
        let deadline = tokio::time::Instant::now() + default_lock_timeout();
        loop {
            let remaining: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE datname = current_database()
                   AND application_name = $1",
            )
            .bind(&bad_app_name)
            .fetch_one(&pool)
            .await
            .unwrap();
            if remaining == 0 || tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn shared_and_scratch_test_pools_enforce_bounded_lock_timeout() {
    let url = std::env::var(MAIN_DATABASE).unwrap();
    let bound = default_lock_timeout();
    assert_eq!(bound, DEFAULT_TEST_LOCK_TIMEOUT);
    let expected_ms = i64::try_from(bound.as_millis()).unwrap();
    assert!(expected_ms > 0, "default_lock_timeout must be non-zero");

    let pool = crate::test_support::connect_and_migrate_env(MAIN_DATABASE).await;
    assert_pool_lock_timeout(&pool, expected_ms, "connect_and_migrate_env").await;

    let direct_helper_pool = crate::test_support::connect_test_pool(&url).await;
    assert_pool_lock_timeout(&direct_helper_pool, expected_ms, "connect_test_pool").await;

    ScratchDatabase::run(&url, "oc_lock_timeout", |scratch_pool| async move {
        assert_pool_lock_timeout(&scratch_pool, expected_ms, "ScratchDatabase::run").await;
        crate::test_support::run_migrations_without_lock_timeout(
            &scratch_pool,
            &open_compliance_migrations::MIGRATOR,
        )
        .await;
        assert_pool_lock_timeout(
            &scratch_pool,
            expected_ms,
            "ScratchDatabase::run after run_migrations_without_lock_timeout",
        )
        .await;
    })
    .await;

    ScratchDatabase::run_with_options(
        &url,
        "oc_lock_timeout_opts",
        4,
        |scratch_pool, options| async move {
            assert_pool_lock_timeout(
                &scratch_pool,
                expected_ms,
                "ScratchDatabase::run_with_options primary",
            )
            .await;
            let secondary = PgPoolOptions::new()
                .max_connections(2)
                .connect_with(options)
                .await
                .unwrap();
            assert_pool_lock_timeout(
                &secondary,
                expected_ms,
                "ScratchDatabase::run_with_options secondary",
            )
            .await;
            secondary.close().await;
        },
    )
    .await;

    ScratchDatabase::run_scratch_pool(&url, "oc_lock_timeout_sp", 4, |scratch| async move {
        assert_pool_lock_timeout(
            scratch.pool(),
            expected_ms,
            "ScratchDatabase::run_scratch_pool",
        )
        .await;
    })
    .await;

    // Verify intentional serialization turn connections clear lock_timeout on the client side even
    // when the database itself enforces a default lock_timeout.
    let turn_key = format!("test-turn-lock-{}", crate::access::random_token().unwrap());
    let mut turn = crate::test_support::acquire_serialized_test_turn(&url, &turn_key).await;
    let (turn_setting, turn_source): (String, String) =
        sqlx::query_as("SELECT setting, source FROM pg_settings WHERE name = 'lock_timeout'")
            .fetch_one(&mut turn)
            .await
            .unwrap();
    assert_eq!(
        turn_setting, "0",
        "serialized test turn must clear lock_timeout"
    );
    assert_eq!(
        turn_source, "client",
        "serialized test turn must override database-level lock_timeout on client options"
    );
    drop(turn);

    let key = format!(
        "test-lock-timeout-{}",
        crate::access::random_token().unwrap()
    );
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
