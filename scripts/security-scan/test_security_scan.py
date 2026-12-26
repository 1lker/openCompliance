#!/usr/bin/env python3
"""Unit tests for scripts/security-scan/ helpers (runs with plain python3, stdlib only)."""

import http.server
import json
import lzma
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import bookworm_overlay
import dynamic_check
import dynamic_gate
import rust_unsafe_audit
import web_lockfile_audit
import zap_scan


class _ExampleSessionStubHandler(http.server.BaseHTTPRequestHandler):
    """Minimal loopback stub mirroring apps/api/src/approval_example/switch.rs."""

    def log_message(self, format, *args):
        return

    def _cookie_token(self):
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            part = part.strip()
            if part.startswith("oc_loopback_session="):
                return part.split("=", 1)[1].strip()
        return None

    def do_POST(self):
        if self.path != "/api/example/session":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        cookie_tok = self._cookie_token()
        self.server.switch_cookies.append((payload.get("memberId"), cookie_tok))
        if self.server.revoke_on_switch and cookie_tok in self.server.active_tokens:
            self.server.active_tokens.remove(cookie_tok)
        self.server.counter += 1
        new_tok = f"{self.server.counter:064x}"
        self.server.active_tokens.add(new_tok)
        self.send_response(204)
        self.send_header(
            "Set-Cookie",
            f"oc_loopback_session={new_tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800",
        )
        self.end_headers()

    def do_GET(self):
        if self.path != "/api/session":
            self.send_response(404)
            self.end_headers()
            return
        tok = self._cookie_token()
        status = 200 if tok in self.server.active_tokens else 401
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()


class _ExampleSessionStubServer:
    def __init__(self, revoke_on_switch=True):
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ExampleSessionStubHandler)
        self.httpd.active_tokens = set()
        self.httpd.switch_cookies = []
        self.httpd.counter = 0
        self.httpd.revoke_on_switch = revoke_on_switch
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self):
        host, port = self.httpd.server_address
        return f"http://{host}:{port}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


class RustUnsafeLexerTests(unittest.TestCase):
    def test_char_quote_literal_does_not_hide_unsafe(self):
        src = "\n".join([
            "fn demo(c: char) {",
            "    if c == '\"' {",
            "        unsafe { core::hint::unreachable_unchecked(); }",
            "    }",
            "}",
        ])
        hits = rust_unsafe_audit.find_unsafe_in_source(src, "char_quote.rs")
        self.assertEqual([h["line"] for h in hits], [3])

    def test_byte_quote_literal_does_not_hide_unsafe(self):
        src = "\n".join([
            "fn demo(b: u8) {",
            "    if b == b'\"' {",
            "        unsafe { core::hint::unreachable_unchecked(); }",
            "    }",
            "}",
        ])
        hits = rust_unsafe_audit.find_unsafe_in_source(src, "byte_quote.rs")
        self.assertEqual([h["line"] for h in hits], [3])

    def test_escaped_quotes_hex_unicode_and_lifetimes_preserve_following_unsafe(self):
        src = "\n".join([
            "fn parse<'a, 'b>(input: &'a str, fallback: &'b str) -> &'static str {",
            "    let _ = ('\\\"', b'\\\"', '\\'', b'\\'', '\\\\', '\\x22', b'\\x22', '\\u{0022}', '\\u{1F600}', '\"');",
            "    let _comment_string = \"unsafe\"; // unsafe",
            "    'outer: for ch in input.chars() {",
            "        if ch == '\"' { break 'outer; }",
            "    }",
            "    let _raw = r#\"unsafe\"#;",
            "    let _ = (input, fallback);",
            "    unsafe { std::hint::black_box(\"ok\") }",
            "}",
        ])
        cleaned = rust_unsafe_audit.strip_rust_comments_and_strings(src)
        self.assertNotIn("\\x22", cleaned)
        self.assertNotIn("\\u{0022}", cleaned)
        self.assertNotIn("\\u{1F600}", cleaned)
        hits = rust_unsafe_audit.find_unsafe_in_source(src, "lifetimes.rs")
        self.assertEqual([h["line"] for h in hits], [9])


class RoleSwitchProbeTests(unittest.TestCase):
    def test_role_switch_probe_sends_old_session_cookie_and_detects_revocation(self):
        with _ExampleSessionStubServer(revoke_on_switch=True) as srv:
            client = dynamic_check.DynamicClient(srv.url, srv.url)
            st_op, cookie_name, op_tok, _, _ = client.sign_in_example("example-operator")
            self.assertEqual(st_op, 204)
            self.assertIsNotNone(op_tok)

            st_sw, rev_tok, st_old, ok = client.verify_role_switch_revokes_old_token(
                cookie_name, op_tok, "example-reviewer"
            )
            self.assertEqual(st_sw, 204)
            self.assertNotEqual(rev_tok, op_tok)
            self.assertEqual(st_old, 401)
            self.assertTrue(ok)
            self.assertEqual(srv.httpd.switch_cookies[-1], ("example-reviewer", op_tok))

        with _ExampleSessionStubServer(revoke_on_switch=False) as broken_srv:
            client = dynamic_check.DynamicClient(broken_srv.url, broken_srv.url)
            _, cookie_name, op_tok, _, _ = client.sign_in_example("example-operator")
            _, _, st_old, ok = client.verify_role_switch_revokes_old_token(
                cookie_name, op_tok, "example-reviewer"
            )
            self.assertEqual(st_old, 200)
            self.assertFalse(ok)
            self.assertEqual(broken_srv.httpd.switch_cookies[-1], ("example-reviewer", op_tok))

    def test_area5_rejects_unsupported_scheme(self):
        with self.assertRaises(SystemExit):
            dynamic_check.parse_target_url("https://127.0.0.1:8443")
        with self.assertRaises(SystemExit):
            zap_scan.parse_target_url("https://127.0.0.1:8443")

    def test_zap_message_collection_paginates_past_first_thousand(self):
        total = 1250
        messages = []
        for idx in range(total):
            if idx == 1249:
                messages.append({
                    "requestHeader": "GET http://127.0.0.1:6404/api/trailing-check HTTP/1.1\r\n",
                    "responseHeader": "HTTP/1.1 200 OK\r\n",
                })
            else:
                messages.append({
                    "requestHeader": f"GET http://127.0.0.1:6404/item/{idx} HTTP/1.1\r\n",
                    "responseHeader": "HTTP/1.1 404 Not Found\r\n",
                })

        def fake_zap_api(endpoint, params=None):
            if endpoint == "core/view/numberOfMessages/":
                return {"numberOfMessages": str(total)}
            if endpoint == "core/view/messages/":
                start = int(params["start"])
                count = int(params["count"])
                return {"messages": messages[start : start + count]}
            raise AssertionError(f"unexpected endpoint: {endpoint}")

        counted, api_200 = zap_scan.collect_pass_messages(fake_zap_api, "http://127.0.0.1:6404")
        self.assertEqual(counted, 1250)
        self.assertEqual(api_200, {"/api/trailing-check"})

    def test_random_input_that_was_mostly_refused_access_did_not_run(self):
        def gaps(judged):
            outcomes = {"accepted": 10, "rejected": judged - 10, "conflicts": 0, "unreachable": 0}
            return dynamic_gate.api_gaps({
                "operations": {"tested": 100, "selected": 100},
                "test_cases": {"generated": 1000},
                "valid_rates": {"POST /api/changes": {"fuzzing": outcomes}},
                "errors": [],
            }, panics=[])

        self.assertEqual(gaps(790), [])
        self.assertEqual(gaps(90), ["malformed input (most requests refused for a lost role or session)"])


class PnpmLockfileAuditTests(unittest.TestCase):
    def test_detects_inline_and_multiline_non_registry_resolutions(self):
        pkg_json = {
            "dependencies": {"normal-pkg": "1.2.3"},
            "devDependencies": {},
        }
        lock_yaml = "\n".join([
            "lockfileVersion: '9.0'",
            "",
            "packages:",
            "",
            "  normal-pkg@1.2.3:",
            "    resolution: {integrity: sha512-abc123==}",
            "",
            "  git-inline@1.0.0:",
            "    resolution: {type: git, repo: https://example.com/org/repo.git, commit: 0123456789abcdef0123456789abcdef01234567}",
            "",
            "  dir-inline@0.0.0:",
            "    resolution: {directory: ../local-pkg, type: directory}",
            "",
            "  tarball-inline@1.0.0:",
            "    resolution: {tarball: https://example.com/pkg-1.0.0.tgz}",
            "",
            "  dir-multiline@0.0.0:",
            "    resolution:",
            "      directory: packages/local-helper",
            "",
            "  git-multiline@1.0.0:",
            "    resolution:",
            "      commit: fedcba9876543210fedcba9876543210fedcba98",
            "      repo: https://example.com/org/other.git",
            "      type: git",
            "",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            pkg_path = os.path.join(tmp, "package.json")
            lock_path = os.path.join(tmp, "pnpm-lock.yaml")
            with open(pkg_path, "w", encoding="utf-8") as fh:
                json.dump(pkg_json, fh)
            with open(lock_path, "w", encoding="utf-8") as fh:
                fh.write(lock_yaml)

            report = web_lockfile_audit.audit_lockfile(pkg_path, lock_path)

        flagged = {entry["package"] for entry in report["non_registry_resolutions"]}
        self.assertEqual(
            flagged,
            {
                "git-inline@1.0.0",
                "dir-inline@0.0.0",
                "tarball-inline@1.0.0",
                "dir-multiline@0.0.0",
                "git-multiline@1.0.0",
            },
        )
        self.assertNotIn("normal-pkg@1.2.3", report["missing_integrity_entries"])


class CheckToolsTests(unittest.TestCase):
    SCRIPT_PATH = os.path.abspath(
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "security-scan.sh")
    )

    @staticmethod
    def _write_exec(path, body):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\n" + body + "\n")
        os.chmod(path, 0o755)

    @staticmethod
    def _git_env(fake_home):
        env = os.environ.copy()
        for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"):
            env.pop(key, None)
        env["HOME"] = fake_home
        env["GIT_CONFIG_GLOBAL"] = os.devnull
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        return env

    @classmethod
    def _init_git_repo(cls, repo_dir, fake_home):
        git_env = cls._git_env(fake_home)
        os.makedirs(repo_dir, exist_ok=True)
        subprocess.run(["git", "init", "-q", repo_dir], check=True, env=git_env)
        readme = os.path.join(repo_dir, "README.md")
        with open(readme, "w", encoding="utf-8") as fh:
            fh.write("stub\n")
        subprocess.run(["git", "-C", repo_dir, "add", "README.md"], check=True, env=git_env)
        subprocess.run(
            [
                "git",
                "-C",
                repo_dir,
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "--no-verify",
                "-q",
                "-m",
                "init",
            ],
            check=True,
            env=git_env,
        )

    def _create_stub_env(self, root):
        tools_dir = os.path.join(root, "tools")
        stub_bin = os.path.join(root, "stub-bin")
        fake_home = os.path.join(root, "home")
        os.makedirs(fake_home, exist_ok=True)

        ok_tools = [
            "bin/cargo-audit",
            "bin/cargo-deny",
            "bin/osv-scanner",
            "bin/trivy",
            "venvs/semgrep/bin/semgrep",
            "bin/gitleaks",
            "bin/trufflehog",
            "bin/hadolint",
            "venvs/checkov/bin/checkov",
            "jre/bin/java",
            "fuzz-cargo/bin/cargo-fuzz",
        ]
        for rel in ok_tools:
            self._write_exec(os.path.join(tools_dir, rel), 'echo "stub 1.0"')
        self._write_exec(os.path.join(tools_dir, "bin/shellcheck"), 'echo "version: 0.12.0"')

        self._init_git_repo(os.path.join(tools_dir, "advisory-db"), fake_home)
        self._init_git_repo(os.path.join(tools_dir, "rules", "semgrep-rules"), fake_home)

        os.makedirs(os.path.join(tools_dir, "fuzz-rustup"), exist_ok=True)
        os.makedirs(
            os.path.join(tools_dir, "cargo", "advisory-dbs", "advisory-db-stub", "crates"),
            exist_ok=True,
        )
        for rel in (
            "zap/zap-2.17.1.jar",
            "cache/trivy/db/trivy.db",
            "cache/osv-scanner/osv-scalibr/crates.io/all.zip",
            "cache/osv-scanner/osv-scalibr/npm/all.zip",
        ):
            full = os.path.join(tools_dir, rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as fh:
                fh.write(b"stub")

        self._write_exec(os.path.join(stub_bin, "rustup"), 'echo "rustc 1.102.0-nightly"')
        for sys_tool in ("cargo", "rustc", "node", "pnpm"):
            self._write_exec(os.path.join(stub_bin, sys_tool), f'echo "{sys_tool} 1.0"')

        env = os.environ.copy()
        env["HOME"] = fake_home
        env["PATH"] = stub_bin + os.pathsep + env.get("PATH", "")
        return tools_dir, env

    def _run_check_tools(self, tools_dir, env):
        return subprocess.run(
            ["bash", self.SCRIPT_PATH, "--tools-dir", tools_dir, "--check-tools"],
            env=env,
            capture_output=True,
            text=True,
        )

    def test_check_tool_file_fails_when_verification_command_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            tools_dir, env = self._create_stub_env(tmp)

            healthy = self._run_check_tools(tools_dir, env)
            self.assertEqual(
                healthy.returncode,
                0,
                msg=f"expected healthy stub tools dir to pass:\n{healthy.stdout}\n{healthy.stderr}",
            )

            advisory_db = os.path.join(tools_dir, "advisory-db")
            shutil.rmtree(advisory_db)
            os.makedirs(advisory_db)
            empty_db = self._run_check_tools(tools_dir, env)
            self.assertNotEqual(
                empty_db.returncode,
                0,
                msg="expected empty advisory-db dir to fail --check-tools",
            )

            self._init_git_repo(advisory_db, env["HOME"])
            trivy_bin = os.path.join(tools_dir, "bin", "trivy")
            self._write_exec(trivy_bin, 'echo "broken binary" >&2; exit 1')
            broken_tool = self._run_check_tools(tools_dir, env)
            self.assertNotEqual(
                broken_tool.returncode,
                0,
                msg="expected failing verification command to fail --check-tools",
            )

            self._write_exec(trivy_bin, 'echo "stub 1.0"')
            shellcheck_bin = os.path.join(tools_dir, "bin", "shellcheck")
            self._write_exec(shellcheck_bin, 'echo "broken shellcheck" >&2; exit 1')
            broken_shellcheck = self._run_check_tools(tools_dir, env)
            self.assertNotEqual(
                broken_shellcheck.returncode,
                0,
                msg="expected failing shellcheck binary to fail --check-tools",
            )


class BookwormOverlayTests(unittest.TestCase):
    def test_compare_deb_versions_handles_epochs_tildes_and_debian_revisions(self):
        self.assertLess(
            bookworm_overlay.compare_deb_versions("1.0~beta1", "1.0"), 0
        )
        self.assertLess(
            bookworm_overlay.compare_deb_versions("1.0~beta1", "1.0~rc1"), 0
        )
        self.assertLess(
            bookworm_overlay.compare_deb_versions(
                "1:1.2.13.dfsg-1", "1:1.2.13.dfsg-1+deb12u1"
            ),
            0,
        )
        self.assertLess(
            bookworm_overlay.compare_deb_versions("2.36-9+deb12u14", "2.36-9+deb12u15"),
            0,
        )
        self.assertLess(
            bookworm_overlay.compare_deb_versions("2.38.1-5+deb12u3", "1:2.38.1-5+deb12u3"),
            0,
        )
        self.assertEqual(
            bookworm_overlay.compare_deb_versions("0:1.0-0", "1.0"), 0
        )

    def test_build_overlay_upgrades_base_packages_and_resolves_ca_certificates_deps(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = os.path.join(tmp, "cache")
            overlay_dir = os.path.join(tmp, "bookworm-overlay")
            base_report = os.path.join(tmp, "trivy-image-debian_bookworm-slim.json")
            os.makedirs(cache_dir, exist_ok=True)

            with open(base_report, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "Metadata": {"OS": {"Family": "debian", "Name": "12.15"}},
                        "Results": [
                            {
                                "Class": "os-pkgs",
                                "Packages": [
                                    {
                                        "Name": "zlib1g",
                                        "Epoch": 1,
                                        "Version": "1.2.13.dfsg",
                                        "Release": "1",
                                        "Arch": "amd64",
                                        "SrcName": "zlib",
                                        "AnalyzedBy": "dpkg",
                                    },
                                    {
                                        "Name": "libc6",
                                        "Version": "2.36",
                                        "Release": "9+deb12u14",
                                        "Arch": "amd64",
                                        "SrcName": "glibc",
                                        "AnalyzedBy": "dpkg",
                                    },
                                ],
                            }
                        ],
                    },
                    fh,
                )

            security_pkgs = "\n\n".join(
                [
                    "\n".join(
                        [
                            "Package: zlib1g",
                            "Source: zlib",
                            "Version: 1:1.2.13.dfsg-1+deb12u1",
                            "Architecture: amd64",
                        ]
                    ),
                    "\n".join(
                        [
                            "Package: libssl3",
                            "Source: openssl",
                            "Version: 3.0.22-1~deb12u1",
                            "Architecture: amd64",
                            "Depends: libc6 (>= 2.34)",
                        ]
                    ),
                    "\n".join(
                        [
                            "Package: openssl",
                            "Version: 3.0.22-1~deb12u1",
                            "Architecture: amd64",
                            "Depends: libc6 (>= 2.34), libssl3 (>= 3.0.22)",
                        ]
                    ),
                ]
            )
            updates_pkgs = "\n".join(
                [
                    "Package: libc6",
                    "Source: glibc",
                    "Version: 2.36-9+deb12u15",
                    "Architecture: amd64",
                ]
            )
            main_pkgs = "\n\n".join(
                [
                    "\n".join(
                        [
                            "Package: zlib1g",
                            "Source: zlib",
                            "Version: 1:1.2.13.dfsg-1",
                            "Architecture: amd64",
                        ]
                    ),
                    "\n".join(
                        [
                            "Package: libc6",
                            "Source: glibc",
                            "Version: 2.36-9+deb12u13",
                            "Architecture: amd64",
                        ]
                    ),
                    "\n".join(
                        [
                            "Package: ca-certificates",
                            "Version: 20250419~deb12u2",
                            "Architecture: all",
                            "Depends: openssl (>= 1.1.1)",
                        ]
                    ),
                ]
            )

            for suite, content in (
                ("bookworm-security", security_pkgs),
                ("bookworm-updates", updates_pkgs),
                ("bookworm-main", main_pkgs),
            ):
                with lzma.open(os.path.join(cache_dir, f"{suite}-Packages.xz"), "wt", encoding="utf-8") as fh:
                    fh.write(content + "\n")

            count = bookworm_overlay.build_overlay(
                overlay_dir, cache_dir, base_report=base_report
            )
            self.assertEqual(count, 5)
            with open(os.path.join(overlay_dir, "var", "lib", "dpkg", "status"), "r", encoding="utf-8") as fh:
                status = fh.read()
            self.assertIn("Package: zlib1g\nSource: zlib\nVersion: 1:1.2.13.dfsg-1+deb12u1", status)
            self.assertIn("Package: libc6\nSource: glibc\nVersion: 2.36-9+deb12u15", status)
            self.assertIn("Package: ca-certificates\nVersion: 20250419~deb12u2", status)
            self.assertIn("Package: openssl\nVersion: 3.0.22-1~deb12u1", status)
            self.assertIn("Package: libssl3\nSource: openssl\nVersion: 3.0.22-1~deb12u1", status)

    @staticmethod
    def _write_bookworm_cache(cache_dir, security="", updates="", main=""):
        os.makedirs(cache_dir, exist_ok=True)
        for suite, content in (
            ("bookworm-security", security),
            ("bookworm-updates", updates),
            ("bookworm-main", main),
        ):
            with lzma.open(
                os.path.join(cache_dir, f"{suite}-Packages.xz"), "wt", encoding="utf-8"
            ) as fh:
                fh.write((content + "\n") if content else "")

    def test_build_overlay_holds_back_unsatisfied_or_conflicting_upgrades_and_fails_unresolved_root_dep(
        self,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = os.path.join(tmp, "cache")
            overlay_dir = os.path.join(tmp, "bookworm-overlay")
            base_report = os.path.join(tmp, "trivy-image-debian_bookworm-slim.json")

            with open(base_report, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "Metadata": {"OS": {"Family": "debian", "Name": "12.15"}},
                        "Results": [
                            {
                                "Class": "os-pkgs",
                                "Packages": [
                                    {
                                        "Name": "zlib1g",
                                        "Epoch": 1,
                                        "Version": "1.2.13.dfsg",
                                        "Release": "1",
                                        "Arch": "amd64",
                                        "SrcName": "zlib",
                                        "AnalyzedBy": "dpkg",
                                    },
                                    {
                                        "Name": "foo",
                                        "Version": "1.0",
                                        "Release": "1",
                                        "Arch": "amd64",
                                        "AnalyzedBy": "dpkg",
                                    },
                                    {
                                        "Name": "baz",
                                        "Version": "1.0",
                                        "Release": "1",
                                        "Arch": "amd64",
                                        "AnalyzedBy": "dpkg",
                                    },
                                    {
                                        "Name": "bar",
                                        "Version": "2.0",
                                        "Release": "1",
                                        "Arch": "amd64",
                                        "AnalyzedBy": "dpkg",
                                    },
                                    {
                                        "Name": "libc6",
                                        "Version": "2.36",
                                        "Release": "9+deb12u14",
                                        "Arch": "amd64",
                                        "SrcName": "glibc",
                                        "AnalyzedBy": "dpkg",
                                    },
                                    {
                                        "Name": "libc-bin",
                                        "Version": "2.36",
                                        "Release": "9+deb12u14",
                                        "Arch": "amd64",
                                        "SrcName": "glibc",
                                        "AnalyzedBy": "dpkg",
                                    },
                                ],
                            }
                        ],
                    },
                    fh,
                )

            security_pkgs = "\n\n".join(
                [
                    "\n".join(
                        [
                            "Package: zlib1g",
                            "Source: zlib",
                            "Version: 1:1.2.13.dfsg-1+deb12u1",
                            "Architecture: amd64",
                            "Depends: libnew1 (>= 1.0)",
                        ]
                    ),
                    "\n".join(
                        [
                            "Package: foo",
                            "Version: 1.0-2",
                            "Architecture: amd64",
                            "Breaks: bar (<< 3.0)",
                        ]
                    ),
                    "\n".join(
                        [
                            "Package: baz",
                            "Version: 1.0-2",
                            "Architecture: amd64",
                            "Conflicts: bar",
                        ]
                    ),
                    "\n".join(
                        [
                            "Package: libssl3",
                            "Source: openssl",
                            "Version: 3.0.22-1~deb12u1",
                            "Architecture: amd64",
                            "Depends: libc6 (>= 2.34)",
                        ]
                    ),
                    "\n".join(
                        [
                            "Package: openssl",
                            "Version: 3.0.22-1~deb12u1",
                            "Architecture: amd64",
                            "Depends: libc6 (>= 2.34), libssl3 (>= 3.0.22)",
                        ]
                    ),
                ]
            )
            updates_pkgs = "\n\n".join(
                [
                    "\n".join(
                        [
                            "Package: libc6",
                            "Source: glibc",
                            "Version: 2.36-9+deb12u15",
                            "Architecture: amd64",
                        ]
                    ),
                    "\n".join(
                        [
                            "Package: libc-bin",
                            "Source: glibc",
                            "Version: 2.36-9+deb12u15",
                            "Architecture: amd64",
                            "Depends: libc6 (= 2.36-9+deb12u15)",
                        ]
                    ),
                ]
            )
            main_pkgs = "\n\n".join(
                [
                    "\n".join(
                        [
                            "Package: bar",
                            "Version: 2.0-1",
                            "Architecture: amd64",
                        ]
                    ),
                    "\n".join(
                        [
                            "Package: ca-certificates",
                            "Version: 20250419~deb12u2",
                            "Architecture: all",
                            "Depends: openssl (>= 1.1.1)",
                        ]
                    ),
                ]
            )
            self._write_bookworm_cache(cache_dir, security_pkgs, updates_pkgs, main_pkgs)

            count = bookworm_overlay.build_overlay(
                overlay_dir, cache_dir, base_report=base_report
            )
            self.assertEqual(count, 9)
            with open(
                os.path.join(overlay_dir, "var", "lib", "dpkg", "status"),
                "r",
                encoding="utf-8",
            ) as fh:
                status = fh.read()
            # Candidates adding uninstalled Depends or Breaks/Conflicts stay at base versions.
            self.assertIn("Package: zlib1g\nVersion: 1:1.2.13.dfsg-1\n", status)
            self.assertNotIn("1:1.2.13.dfsg-1+deb12u1", status)
            self.assertIn("Package: foo\nVersion: 1.0-1\n", status)
            self.assertNotIn("Package: foo\nVersion: 1.0-2", status)
            self.assertIn("Package: baz\nVersion: 1.0-1\n", status)
            self.assertNotIn("Package: baz\nVersion: 1.0-2", status)
            # Lockstep-compatible base packages still upgrade together.
            self.assertIn("Package: libc6\nSource: glibc\nVersion: 2.36-9+deb12u15", status)
            self.assertIn("Package: libc-bin\nSource: glibc\nVersion: 2.36-9+deb12u15", status)

            # A root package dependency that cannot be resolved fails loudly without writing status.
            broken_cache = os.path.join(tmp, "broken-cache")
            broken_overlay = os.path.join(tmp, "broken-overlay")
            broken_main = "\n".join(
                [
                    "Package: ca-certificates",
                    "Version: 20250419~deb12u2",
                    "Architecture: all",
                    "Depends: openssl (>= 1.1.1), unprovided-virtual-pkg",
                ]
            )
            self._write_bookworm_cache(broken_cache, security_pkgs, updates_pkgs, broken_main)
            with self.assertRaises(RuntimeError):
                bookworm_overlay.build_overlay(
                    broken_overlay, broken_cache, base_report=base_report
                )
            self.assertFalse(
                os.path.exists(os.path.join(broken_overlay, "var", "lib", "dpkg", "status"))
            )

    def test_explicit_missing_or_empty_base_report_exits_nonzero_without_writing_status(self):
        script = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "bookworm_overlay.py"
        )
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = os.path.join(tmp, "cache")
            self._write_bookworm_cache(
                cache_dir,
                security="\n\n".join(
                    [
                        "Package: libssl3\nVersion: 3.0.22-1~deb12u1\nArchitecture: amd64",
                        "Package: openssl\nVersion: 3.0.22-1~deb12u1\nArchitecture: amd64",
                        "Package: ca-certificates\nVersion: 20250419~deb12u2\nArchitecture: all",
                    ]
                ),
            )

            # 1. Missing --base-report file fails non-zero and writes no dpkg status.
            missing_overlay = os.path.join(tmp, "overlay-missing")
            missing_report = os.path.join(tmp, "does-not-exist.json")
            res_missing = subprocess.run(
                [
                    sys.executable,
                    script,
                    missing_overlay,
                    cache_dir,
                    "--base-report",
                    missing_report,
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(
                res_missing.returncode,
                0,
                msg=f"expected non-zero exit for missing --base-report:\n{res_missing.stdout}\n{res_missing.stderr}",
            )
            self.assertFalse(
                os.path.exists(
                    os.path.join(missing_overlay, "var", "lib", "dpkg", "status")
                )
            )

            # 2. --base-report with zero OS packages fails non-zero and writes no dpkg status.
            empty_overlay = os.path.join(tmp, "overlay-empty")
            empty_report = os.path.join(tmp, "empty-report.json")
            with open(empty_report, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "Metadata": {"OS": {"Family": "debian", "Name": "12.15"}},
                        "Results": [],
                    },
                    fh,
                )
            res_empty = subprocess.run(
                [
                    sys.executable,
                    script,
                    empty_overlay,
                    cache_dir,
                    "--base-report",
                    empty_report,
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(
                res_empty.returncode,
                0,
                msg=f"expected non-zero exit for empty --base-report:\n{res_empty.stdout}\n{res_empty.stderr}",
            )
            self.assertFalse(
                os.path.exists(
                    os.path.join(empty_overlay, "var", "lib", "dpkg", "status")
                )
            )


if __name__ == "__main__":
    unittest.main()
