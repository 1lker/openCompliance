#!/usr/bin/env python3
"""Area 5 Suite B: headless OWASP ZAP multi-role passive OpenAPI and spider driver."""

import collections
import http.client
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

# How long ZAP may take, after the last request of a pass, to read the answers it still holds.
PASSIVE_WAIT_SECONDS = 600
# ZAP's rule "PII Disclosure", which looks for card numbers.
PII_RULE = "10062"
DIGEST = re.compile(r"[0-9a-f]{64}")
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


def parse_target_url(target_url):
    parsed = urllib.parse.urlparse(target_url)
    if parsed.scheme != "http":
        raise SystemExit(
            f"Refusing to run Area 5 ZAP scan against unsupported scheme '{parsed.scheme or '<missing>'}' "
            f"(Area 5 supports loopback http:// targets only): {target_url}"
        )
    if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit(f"Refusing to run Area 5 ZAP scan against non-loopback host: {parsed.hostname}")
    return parsed.hostname, (parsed.port or 80)


def read_api_key(key_file):
    with open(key_file, "r", encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("api.key="):
                return line.split("=", 1)[1].strip()
    return ""


def collect_pass_messages(zap_api_fn, target, page_size=1000):
    """Read full ZAP message total and paginate through all messages for api_200 inspection."""
    reported_total = int(
        zap_api_fn("core/view/numberOfMessages/", {"baseurl": target}).get("numberOfMessages", "0")
    )
    api_200 = set()
    fetched = 0
    start = 0
    while True:
        batch = zap_api_fn(
            "core/view/messages/",
            {"baseurl": target, "start": str(start), "count": str(page_size)},
        ).get("messages", [])
        if not batch:
            break
        fetched += len(batch)
        for m in batch:
            rh = m.get("responseHeader", "")
            rq = m.get("requestHeader", "")
            if rh and " 200 " in rh.splitlines()[0]:
                parts = rq.splitlines()[0].split() if rq else []
                if len(parts) >= 2 and "/api/" in parts[1]:
                    api_200.add(urllib.parse.urlparse(parts[1]).path)
        start += len(batch)
        if reported_total > 0:
            if start >= reported_total:
                break
        elif len(batch) < page_size:
            break
    return max(reported_total, fetched), api_200


def collect_all_alerts(zap_api_fn, target, page_size=5000):
    alerts = []
    start = 0
    while True:
        batch = zap_api_fn(
            "core/view/alerts/",
            {"baseurl": target, "start": str(start), "count": str(page_size)},
        ).get("alerts", [])
        if not batch:
            break
        alerts.extend(batch)
        start += len(batch)
        if len(batch) < page_size:
            break
    return alerts


def is_part_of_digest(evidence, body):
    """Whether every place where the text stands in the answer lies inside a hexadecimal digest."""
    runs = [run for run in re.findall(r"[0-9A-Za-z]+", body) if evidence in run]
    return bool(runs) and all(DIGEST.fullmatch(run) for run in runs)


def without_card_numbers_in_digests(alerts, zap_api):
    """ZAP takes thirteen digits in a row for a card number, also in the middle of a SHA-256 digest."""
    def is_digest(alert):
        if alert.get("pluginId") != PII_RULE or not alert.get("evidence"):
            return False
        message = zap_api("core/view/message/", {"id": alert["messageId"]})["message"]
        return is_part_of_digest(alert["evidence"], message["responseBody"])

    return [alert for alert in alerts if not is_digest(alert)]


def high_alerts(alerts):
    """Each kind of High alert once: how often it came up, and the first place by alphabet."""
    places = collections.defaultdict(list)
    for alert in alerts:
        if alert.get("risk") == "High":
            path = urllib.parse.urlsplit(alert.get("url", "")).path
            places[alert.get("alert", "Unknown")].append(f"{alert.get('method')} {path}")
    return {name: {"count": len(found), "place": min(found)} for name, found in sorted(places.items())}


def run_zap_scan(zport, key_file, target, origin, openapi_src, out_dir, tmp_dir):
    target = target.rstrip("/")
    origin = origin.rstrip("/")
    thost, tport = parse_target_url(target)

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
        # ZAP builds its requests from the parameters and bodies alone. It writes every schema out in full
        # though, and with those of the answers its memory ran out and it dropped the import.
        for operation in methods.values():
            if isinstance(operation, dict):
                for response in operation.get("responses", {}).values():
                    response.pop("content", None)
    spec["paths"] = filtered_paths
    openapi_safe = os.path.join(tmp_dir, "openapi-target-safe.json")
    with open(openapi_safe, "w", encoding="utf-8") as fh:
        json.dump(spec, fh)

    def sign_in_role(member_id):
        conn = http.client.HTTPConnection(thost, tport, timeout=15)
        try:
            body = json.dumps({"memberId": member_id}).encode("utf-8")
            conn.request(
                "POST",
                "/api/example/session",
                body=body,
                headers={"Content-Type": "application/json", "Origin": origin},
            )
            resp = conn.getresponse()
            hdrs = resp.getheaders()
            resp.read()
        finally:
            conn.close()
        for k, v in hdrs:
            if k.lower() == "set-cookie":
                first = v.split(";", 1)[0].strip()
                if first.startswith(("oc_loopback_session=", "__Host-oc_session=")):
                    return first
        raise RuntimeError(f"sign-in failed for {member_id}: HTTP {resp.status}")

    def check_session_alive(cookie_pair):
        conn = http.client.HTTPConnection(thost, tport, timeout=15)
        try:
            conn.request("GET", "/api/session", headers={"Cookie": cookie_pair})
            resp = conn.getresponse()
            resp.read()
            return resp.status == 200
        finally:
            conn.close()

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

        reads_answered = 0
        for gp in get_paths:
            try:
                with proxy_opener.open(target + gp, timeout=10) as r:
                    r.read()
                reads_answered += 1
            except urllib.error.HTTPError as refused:
                # ZAP answers 502 or 504 itself when the app does not.
                reads_answered += refused.code < 500
            except Exception:
                pass

        for _ in range(PASSIVE_WAIT_SECONDS):
            unread = int(zap_api("pscan/view/recordsToScan/").get("recordsToScan", "0"))
            if unread == 0:
                break
            time.sleep(1)

        alive_after = check_session_alive(cookie_pair) if cookie_pair else None
        total_messages, api_200 = collect_pass_messages(zap_api, target)
        alerts = without_card_numbers_in_digests(collect_all_alerts(zap_api, target), zap_api)
        risks = collections.Counter(a.get("risk", "Unknown") for a in alerts)
        with open(os.path.join(out_dir, f"alerts-{label}.json"), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "role": label,
                    "session_alive_before": alive_before,
                    "session_alive_after": alive_after,
                    "total_messages": total_messages,
                    "api_200_count": len(api_200),
                    "alert_count": len(alerts),
                    "risk_counts": dict(risks),
                    "alerts": alerts,
                },
                fh,
                indent=2,
            )
        summary["passes"][label] = {
            "reads_tried": len(get_paths),
            "reads_answered": reads_answered,
            "unread_answers": unread,
            "session_alive_before": alive_before,
            "session_alive_after": alive_after,
            "total_messages": total_messages,
            "api_200_count": len(api_200),
            "authenticated_200_ok": len(api_200) > 0,
            "alert_count": len(alerts),
            "risk_counts": dict(risks),
            "high_alerts": high_alerts(alerts),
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
