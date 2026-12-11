//! Repository hygiene tests for pinned container digests and pnpm version consistency (IAN-655).

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use serde_json::Value;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve repository root")
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if matches!(
            name,
            ".git" | "target" | "node_modules" | "dist" | ".cargo" | "test-results"
        ) {
            continue;
        }
        if path.is_dir() {
            collect_files(root, &path, out);
        } else if path.is_file() {
            // Skip this test file itself so literal prefix strings in assertions do not self-match.
            if path
                .strip_prefix(root)
                .ok()
                .is_some_and(|rel| rel == Path::new("apps/api/tests/cli/ops_pins.rs"))
            {
                continue;
            }
            out.push(path);
        }
    }
}

fn extract_postgres_16_pins(content: &str) -> Vec<String> {
    const PREFIX: &str = "postgres:16-alpine";
    let mut pins = Vec::new();
    let mut rest = content;
    while let Some(idx) = rest.find(PREFIX) {
        let tail = &rest[idx..];
        let end = tail
            .find(|ch: char| {
                ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | ',' | ')' | ']' | '}')
            })
            .unwrap_or(tail.len());
        pins.push(tail[..end].to_owned());
        rest = &tail[end.max(PREFIX.len())..];
    }
    pins
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[test]
fn every_postgres_16_alpine_pin_matches_compose_yaml() {
    let root = repo_root();
    let compose = fs::read_to_string(root.join("compose.yaml")).expect("read compose.yaml");
    let compose_pins = extract_postgres_16_pins(&compose);
    assert_eq!(
        compose_pins.len(),
        1,
        "expected exactly one postgres:16-alpine pin in compose.yaml, found: {compose_pins:?}"
    );
    let canonical = &compose_pins[0];
    let digest = canonical
        .strip_prefix("postgres:16-alpine@sha256:")
        .expect("compose.yaml must pin postgres:16-alpine by sha256 digest");
    assert!(
        is_hex(digest, 64),
        "compose.yaml postgres:16-alpine digest must be 64 lowercase hex chars: {canonical}"
    );

    let mut files = Vec::new();
    collect_files(&root, &root, &mut files);
    let mut found: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for path in files {
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let pins = extract_postgres_16_pins(&content);
        if !pins.is_empty() {
            let rel = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            found.insert(rel, pins);
        }
    }

    for expected_file in [
        ".github/workflows/checks.yml",
        "compose.yaml",
        "scripts/test-oidc.py",
        "scripts/test-separated-evidence-recovery.sh",
        "scripts/test-workspace-recovery.sh",
        "scripts/workspace-recovery.sh",
    ] {
        assert!(
            found.contains_key(expected_file),
            "expected {expected_file} to pin postgres:16-alpine"
        );
    }

    let mut mismatches = Vec::new();
    for (rel, pins) in &found {
        for pin in pins {
            if pin != canonical {
                mismatches.push(format!("{rel}: {pin} (expected {canonical})"));
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "postgres:16-alpine pins disagree with compose.yaml ({canonical}):\n{}",
        mismatches.join("\n")
    );
}

#[test]
fn pnpm_version_and_hash_have_a_single_source_of_truth() {
    let root = repo_root();
    let pkg_raw =
        fs::read_to_string(root.join("apps/web/package.json")).expect("read apps/web/package.json");
    let pkg: Value = serde_json::from_str(&pkg_raw).expect("parse apps/web/package.json");
    let pm = pkg
        .get("packageManager")
        .and_then(Value::as_str)
        .expect("apps/web/package.json must declare packageManager");
    let after_prefix = pm
        .strip_prefix("pnpm@")
        .expect("packageManager must start with pnpm@");
    let (version, sha512) = after_prefix
        .split_once("+sha512.")
        .expect("apps/web/package.json packageManager must include +sha512.<hex> hash");
    assert!(
        !version.is_empty()
            && version
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())),
        "invalid pnpm version in packageManager: {pm}"
    );
    assert!(
        is_hex(sha512, 128),
        "packageManager sha512 hash must be 128 lowercase hex chars: {pm}"
    );

    let dockerfile = fs::read_to_string(root.join("Dockerfile")).expect("read Dockerfile");
    assert!(
        dockerfile.contains("corepack prepare --activate"),
        "Dockerfile must activate pnpm from apps/web/package.json via `corepack prepare --activate`"
    );
    assert!(
        !dockerfile.contains("corepack prepare pnpm@"),
        "Dockerfile must not duplicate a second pnpm version or hash alongside apps/web/package.json"
    );

    let checks = fs::read_to_string(root.join(".github/workflows/checks.yml"))
        .expect("read .github/workflows/checks.yml");
    let expected_ci_pin = format!("pnpm@{version}");
    assert!(
        checks.contains(&expected_ci_pin),
        ".github/workflows/checks.yml pnpm install does not match apps/web/package.json ({expected_ci_pin})"
    );
}
