#!/usr/bin/env python3
"""Area 5 Suite B: headless OWASP ZAP multi-role passive OpenAPI and spider driver."""

import collections
import http.client
import json
import os
import time
import urllib.parse
import urllib.request

EXCLUDED_PATH_PREFIXES = (
    "/api/session",
    "/api/example/session",
    "/api/auth/",
    "/api/members",
    "/api/oidc/",
)
EXCLUDED_REGEXES = [
    r"^.*/api/session.*$",
    r"^.*/api/example/session.*$",
    r"^.*/api/auth/.*$",
    r"^.*/api/members.*$",
    r"^.*/api/oidc/.*$",
    r"^.*/api/connectors/.*/disconnect.*$",
    r"^.*/api/api-tokens/.*/revoke.*$",
]


def read_api_key(key_file):
    with open(key_file, "r", encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("api.key="):
                return line.split("=", 1)[1].strip()
    return ""


def run_zap_scan(zport, key_file, target, origin, openapi_src, out_dir, tmp_dir):
    target = target.rstrip("/")
    origin = origin.rstrip("/")
    api_key = read_api_key(key_file)
    if not api_key:
        raise SystemExit("Failed to read per-run ZAP API key")

    def zap_api(endpoint, params=None, timeout=60):
        qs = urllib.parse.urlencode(params or {})
        url = f"http://127.0.0.1:{zport}/JSON/{endpoint}" + (f"?{qs}" if qs else "")
        req = urllib.request.Request(url, headers={"X-ZAP-API-Key": api_key})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    ready = False
    for _ in range(90):
        try:
            v = zap_api("core/view/version/", timeout=5)
            if v.get("version"):
                ready = True
                break
        except Exception:
            time.sleep(1)
    if not ready:
        raise SystemExit("Timed out waiting for headless ZAP daemon to start")

    with open(openapi_src, "r", encoding="utf-8") as fh:
        spec = json.load(fh)
    spec["servers"] = [{"url": target}]
    filtered_paths = {}
    excluded_paths = []
    get_paths = []
    for p, methods in spec.get("paths", {}).items():
        if p.startswith(EXCLUDED_PATH_PREFIXES) or "/disconnect" in p or "/revoke" in p:
            excluded_paths.append(p)
            continue
        filtered_paths[p] = methods
        if "get" in methods and "{" not in p:
            get_paths.append(p)
    spec["paths"] = filtered_paths
    openapi_safe = os.path.join(tmp_dir, "openapi-target-safe.json")
    with open(openapi_safe, "w", encoding="utf-8") as fh:
        json.dump(spec, fh)

    parsed_t = urllib.parse.urlparse(target)
    thost = parsed_t.hostname
    tport = parsed_t.port or 80

    def sign_in_role(member_id):
        conn = http.client.HTTPConnection(thost, tport, timeout=15)
        body = json.dumps({"memberId": member_id}).encode("utf-8")
        conn.request("POST", "/api/example/session", body=body, headers={"Content-Type": "application/json", "Origin": origin})
        resp = conn.getresponse()
        hdrs = resp.getheaders()
        resp.read()
        conn.close()
        for k, v in hdrs:
            if k.lower() == "set-cookie":
                first = v.split(";", 1)[0].strip()
                if first.startswith(("oc_loopback_session=", "__Host-oc_session=")):
                    return first
        raise RuntimeError(f"sign-in failed for {member_id}: HTTP {resp.status}")

    def check_session_alive(cookie_pair):
        conn = http.client.HTTPConnection(thost, tport, timeout=15)
        conn.request("GET", "/api/session", headers={"Cookie": cookie_pair})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        return resp.status == 200

    def clear_replacer():
        for rule in zap_api("replacer/view/rules/").get("rules", []):
            desc = rule.get("description", "")
            if desc.startswith("oc-scan-"):
                zap_api("replacer/action/removeRule/", {"description": desc})

    proxy_opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{zport}"})
    )

    summary = {"target": target, "origin": origin, "passes": {}}
    for label, member_id in (
        ("unauth", None),
        ("operator", "example-operator"),
        ("reviewer", "example-reviewer"),
        ("tester", "example-tester"),
        ("participant", "example-participant"),
    ):
        zap_api("core/action/newSession/", {"name": f"scan-{label}", "overwrite": "true"})
        for rx in EXCLUDED_REGEXES:
            zap_api("core/action/excludeFromProxy/", {"regex": rx})
            zap_api("spider/action/excludeFromScan/", {"regex": rx})
        clear_replacer()

        cookie_pair = None
        alive_before = None
        if member_id:
            cookie_pair = sign_in_role(member_id)
            alive_before = check_session_alive(cookie_pair)
            zap_api("replacer/action/addRule/", {
                "description": f"oc-scan-cookie-{label}",
                "enabled": "true",
                "matchType": "REQ_HEADER",
                "matchRegex": "false",
                "matchString": "Cookie",
                "replacement": cookie_pair,
            })
            zap_api("replacer/action/addRule/", {
                "description": f"oc-scan-origin-{label}",
                "enabled": "true",
                "matchType": "REQ_HEADER",
                "matchRegex": "false",
                "matchString": "Origin",
                "replacement": origin,
            })

        zap_api("openapi/action/importFile/", {"file": openapi_safe, "target": target}, timeout=120)
        scan_id = zap_api("spider/action/scan/", {"url": target + "/", "maxChildren": "50"}).get("scan", "0")
        for _ in range(120):
            if int(zap_api("spider/view/status/", {"scanId": scan_id}).get("status", "100")) >= 100:
                break
            time.sleep(1)

        for gp in get_paths:
            try:
                with proxy_opener.open(target + gp, timeout=10) as r:
                    r.read()
            except Exception:
                pass

        for _ in range(120):
            rem = int(zap_api("pscan/view/recordsToScan/").get("recordsToScan", "0"))
            if rem == 0:
                break
            time.sleep(1)

        alive_after = check_session_alive(cookie_pair) if cookie_pair else None
        msgs = zap_api("core/view/messages/", {"baseurl": target, "start": "0", "count": "1000"}).get("messages", [])
        api_200 = set()
        for m in msgs:
            rh = m.get("responseHeader", "")
            rq = m.get("requestHeader", "")
            if " 200 " in rh.splitlines()[0] if rh else False:
                parts = rq.splitlines()[0].split() if rq else []
                if len(parts) >= 2 and "/api/" in parts[1]:
                    api_200.add(urllib.parse.urlparse(parts[1]).path)

        alerts = zap_api("core/view/alerts/", {"baseurl": target, "start": "0", "count": "5000"}).get("alerts", [])
        risks = collections.Counter(a.get("risk", "Unknown") for a in alerts)
        with open(os.path.join(out_dir, f"alerts-{label}.json"), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "role": label,
                    "session_alive_before": alive_before,
                    "session_alive_after": alive_after,
                    "total_messages": len(msgs),
                    "api_200_count": len(api_200),
                    "alert_count": len(alerts),
                    "risk_counts": dict(risks),
                    "alerts": alerts,
                },
                fh,
                indent=2,
            )
        summary["passes"][label] = {
            "session_alive_before": alive_before,
            "session_alive_after": alive_after,
            "total_messages": len(msgs),
            "api_200_count": len(api_200),
            "authenticated_200_ok": len(api_200) > 0,
            "alert_count": len(alerts),
            "risk_counts": dict(risks),
        }
        clear_replacer()

    with open(os.path.join(out_dir, "zap-summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    print(f"Area 5 Suite B ZAP scan complete across {len(summary['passes'])} auth states")
    return summary


def main():
    run_zap_scan(
        zport=int(os.environ["OC_ZAP_PORT"]),
        key_file=os.environ["OC_ZAP_KEY_FILE"],
        target=os.environ["OC_ZAP_TARGET"],
        origin=os.environ["OC_ZAP_ORIGIN"],
        openapi_src=os.environ["OC_ZAP_OPENAPI"],
        out_dir=os.environ["OC_ZAP_OUT_DIR"],
        tmp_dir=os.environ["OC_ZAP_TMP_DIR"],
    )


if __name__ == "__main__":
    main()
