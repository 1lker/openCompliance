#!/usr/bin/env python3
"""Unit tests for scripts/security-scan/ helpers (runs with plain python3, stdlib only)."""

import http.server
import json
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import dynamic_check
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


if __name__ == "__main__":
    unittest.main()
