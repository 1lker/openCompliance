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

fn extract_prefixed_tokens(content: &str, prefix: &str) -> Vec<String> {
    let mut pins = Vec::new();
    let mut rest = content;
    while let Some(idx) = rest.find(prefix) {
        let tail = &rest[idx..];
        let end = tail
            .find(|ch: char| {
                ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | ',' | ';' | ')' | ']' | '}')
            })
            .unwrap_or(tail.len());
        pins.push(tail[..end].to_owned());
        rest = &tail[end.max(prefix.len())..];
    }
    pins
}

fn extract_postgres_16_pins(content: &str) -> Vec<String> {
    extract_prefixed_tokens(content, "postgres:16-alpine")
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
        !dockerfile.contains("pnpm@"),
        "Dockerfile must not duplicate a second pnpm version or hash alongside apps/web/package.json"
    );

    // `pnpm/action-setup` prefers `devEngines.packageManager` over `packageManager`, so a second
    // declaration there could make CI install another pnpm than the Dockerfile activates.
    assert!(
        pkg.pointer("/devEngines/packageManager").is_none(),
        "apps/web/package.json must not declare devEngines.packageManager: pnpm/action-setup would \
         prefer it over packageManager ({pm})"
    );

    // Every workflow and composite action installs pnpm only through `pnpm/action-setup` reading
    // apps/web/package.json. That action takes the version from there but drops the `+sha512`
    // digest, so only the Dockerfile's `corepack prepare --activate` verifies the hash.
    let files = pnpm_ci_files(&root);
    assert!(
        files
            .iter()
            .any(|(rel, _)| rel == ".github/workflows/checks.yml"),
        "expected to scan .github/workflows/checks.yml, scanned: {:?}",
        files.iter().map(|(rel, _)| rel).collect::<Vec<_>>()
    );
    let mut problems = Vec::new();
    for (rel, content) in &files {
        problems.extend(
            pnpm_setup_problems(content)
                .into_iter()
                .map(|problem| format!("{rel}: {problem}")),
        );
    }
    assert!(
        problems.is_empty(),
        "pnpm must come from apps/web/package.json through pnpm/action-setup only:\n{}",
        problems.join("\n")
    );
    let checks = &files
        .iter()
        .find(|(rel, _)| rel == ".github/workflows/checks.yml")
        .unwrap()
        .1;
    assert!(
        checks.contains("pnpm/action-setup@"),
        ".github/workflows/checks.yml must install pnpm with pnpm/action-setup"
    );
}

/// Workflows (`.yml` and `.yaml`) and composite actions under `.github/actions/`, as
/// (path relative to the repository root, content).
fn pnpm_ci_files(root: &Path) -> Vec<(String, String)> {
    let mut paths = Vec::new();
    collect_files(root, &root.join(".github/workflows"), &mut paths);
    collect_files(root, &root.join(".github/actions"), &mut paths);
    let mut files: Vec<(String, String)> = paths
        .into_iter()
        .filter(|path| {
            path.extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext == "yml" || ext == "yaml")
        })
        .map(|path| {
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let content =
                fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {rel}: {err}"));
            (rel, content)
        })
        .collect();
    files.sort();
    files
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// Splits a workflow or composite action into its `steps:` lists, one per job (or action), each
/// step as its lines. Line based, which is enough for the flat step lists GitHub workflows use.
fn step_lists(content: &str) -> Vec<Vec<Vec<&str>>> {
    let lines: Vec<&str> = content.lines().collect();
    let mut lists = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        // `steps:`, also with a trailing comment.
        if line.split(" #").next().unwrap_or_default().trim() != "steps:" {
            i += 1;
            continue;
        }
        let steps_indent = indent_of(line);
        let mut steps: Vec<Vec<&str>> = Vec::new();
        let mut step_indent = None;
        i += 1;
        while i < lines.len() {
            let line = lines[i];
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                i += 1;
                continue;
            }
            let indent = indent_of(line);
            if indent < steps_indent || (indent == steps_indent && !trimmed.starts_with("- ")) {
                break;
            }
            if trimmed.starts_with("- ") && step_indent.is_none_or(|step| indent <= step) {
                step_indent = Some(indent);
                steps.push(vec![line]);
            } else if let Some(step) = steps.last_mut() {
                step.push(line);
            }
            i += 1;
        }
        lists.push(steps);
    }
    lists
}

/// Whether `text` runs pnpm as a command: the word `pnpm` on its own, not `pnpm-lock.yaml`,
/// `pnpm/action-setup` or `@pnpm/...`.
fn runs_pnpm(text: &str) -> bool {
    let bytes = text.as_bytes();
    text.match_indices("pnpm").any(|(at, _)| {
        let before = at.checked_sub(1).map(|i| bytes[i]);
        let after = bytes.get(at + 4).copied();
        before.is_none_or(|b| {
            b.is_ascii_whitespace() || matches!(b, b'(' | b';' | b'&' | b'|' | b'"' | b'\'' | b'`')
        }) && after.is_none_or(|b| {
            b.is_ascii_whitespace() || matches!(b, b';' | b'"' | b'\'' | b'`' | b')')
        })
    })
}

/// Everything in one workflow or composite action that could install a pnpm other than the one
/// apps/web/package.json declares, or run pnpm before it is installed.
fn pnpm_setup_problems(content: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if trimmed.contains("pnpm@") {
            problems.push(format!("names a pnpm version itself: `{trimmed}`"));
        }
        if trimmed.contains("corepack") {
            problems.push(format!("installs pnpm through corepack: `{trimmed}`"));
        }
        let words: Vec<&str> = trimmed.split_whitespace().collect();
        let names_pnpm = words
            .iter()
            .any(|word| *word == "pnpm" || word.starts_with("pnpm@"));
        if names_pnpm
            && (words
                .iter()
                .any(|word| *word == "npx" || *word == "dlx" || *word == "pnpx")
                || (words.contains(&"npm") && words.contains(&"exec")))
        {
            problems.push(format!("runs pnpm through npx: `{trimmed}`"));
        }
        if names_pnpm
            && words.contains(&"npm")
            && words
                .iter()
                .any(|word| matches!(*word, "-g" | "--global" | "--location=global"))
        {
            problems.push(format!("installs pnpm globally with npm: `{trimmed}`"));
        }
    }
    for steps in step_lists(content) {
        let mut set_up = false;
        for step in steps {
            let uses_setup = step.iter().any(|line| {
                line.trim()
                    .trim_start_matches("- ")
                    .starts_with("uses: pnpm/action-setup@")
            });
            if uses_setup {
                if !step
                    .iter()
                    .any(|line| line.contains("package_json_file: apps/web/package.json"))
                {
                    problems.push(format!(
                        "a pnpm/action-setup step does not read package_json_file: apps/web/package.json: `{}`",
                        step[0].trim()
                    ));
                }
                if step.iter().any(|line| line.trim().starts_with("version:")) {
                    problems.push(format!(
                        "a pnpm/action-setup step sets its own version: `{}`",
                        step[0].trim()
                    ));
                }
                set_up = true;
                continue;
            }
            let runs = step.iter().any(|line| {
                let trimmed = line.trim().trim_start_matches("- ");
                !trimmed.starts_with('#') && !trimmed.starts_with("name:") && runs_pnpm(trimmed)
            });
            if runs && !set_up {
                problems.push(format!(
                    "runs pnpm before any pnpm/action-setup step in its job: `{}`",
                    step[0].trim()
                ));
            }
        }
    }
    problems
}

#[test]
fn pnpm_setup_scan_catches_every_second_route() {
    let good = "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@x\n      - uses: pnpm/action-setup@abc # v6\n        with:\n          package_json_file: apps/web/package.json\n      - run: pnpm --dir apps/web install\n      - name: lock\n        run: osv -L apps/web/pnpm-lock.yaml\n";
    assert_eq!(pnpm_setup_problems(good), Vec::<String>::new());
    let flow = "jobs:\n  a:\n    steps:\n      - uses: pnpm/action-setup@abc\n        with: { package_json_file: apps/web/package.json }\n      - run: pnpm lint\n";
    assert_eq!(pnpm_setup_problems(flow), Vec::<String>::new());

    let cases = [
        (
            "version input",
            "jobs:\n  a:\n    steps:\n      - uses: pnpm/action-setup@abc\n        with:\n          package_json_file: apps/web/package.json\n          version: 10\n",
        ),
        (
            "no package_json_file",
            "jobs:\n  a:\n    steps:\n      - uses: pnpm/action-setup@abc\n",
        ),
        (
            "npm global",
            "jobs:\n  a:\n    steps:\n      - run: npm install --global pnpm\n",
        ),
        (
            "corepack",
            "jobs:\n  a:\n    steps:\n      - run: corepack enable\n",
        ),
        (
            "npx",
            "jobs:\n  a:\n    steps:\n      - run: npx pnpm install\n",
        ),
        (
            "pinned version",
            "jobs:\n  a:\n    steps:\n      - run: npm i -g pnpm@9\n",
        ),
        (
            "pnpm before setup",
            "jobs:\n  a:\n    steps:\n      - run: pnpm install\n      - uses: pnpm/action-setup@abc\n        with:\n          package_json_file: apps/web/package.json\n",
        ),
        (
            "second job without setup",
            "jobs:\n  a:\n    steps:\n      - uses: pnpm/action-setup@abc\n        with:\n          package_json_file: apps/web/package.json\n      - run: pnpm lint\n  b:\n    steps:\n      - run: |\n          cd apps/web\n          pnpm build\n",
        ),
        (
            "npm exec",
            "jobs:\n  a:\n    steps:\n      - run: npm exec pnpm -- install\n",
        ),
        (
            "quoted pnpm before setup",
            "jobs:\n  a:\n    steps: # build\n      - run: bash -c \"pnpm install\"\n",
        ),
        (
            "composite action",
            "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: pnpm install\n",
        ),
    ];
    for (name, workflow) in cases {
        assert!(
            !pnpm_setup_problems(workflow).is_empty(),
            "the scan missed: {name}\n{workflow}"
        );
    }
}
