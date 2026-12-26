#!/usr/bin/env python3
"""Tries to reach one workspace's records from another, and records beyond a role's list.

The target is a throwaway approval example on loopback. The script:

1. signs in as the example administrator, creates a record through every route that takes one,
   with a marker in its text, and collects the real record ids of that workspace;
2. creates a second workspace with its own administrator, who then calls every route that takes an
   id, once with a real id of the first workspace and once with a made-up id. Both answers must be
   the same, byte for byte. Request bodies are built from the API contract, so that a call gets
   past validation where that is possible;
3. has that administrator send every write whose body names a record or a workspace, naming
   records of the first workspace;
4. reads its own lists and settings before and after all that, which shows that it was signed in
   and the app was answering, so that its refusals mean something;
5. compares the first workspace's database rows before and after, and looks for the marker in
   every answer the second workspace got. The first picture is taken before the second workspace
   sends anything, once the app's background work on the first workspace's records has ended;
6. signs in as each narrower role and opens each record its own list does not show.

Environment: OC_SCAN_TARGET_URL, OC_SCAN_ORIGIN, OC_SCAN_OPENAPI, OC_SCAN_OUT_FILE,
OC_SCAN_PSQL (a command that reads SQL on stdin, for example `docker compose exec -T db psql ...`)
and OC_SCAN_API (a command that runs open-compliance-api). Standard library only.
"""

import collections
import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.parse

from dynamic_check import DynamicClient, extract_cookie, role_admitted

VICTIM = "approval-example"
VICTIM_MEMBER = "example-operator"
INTRUDER = "sec-scan-intruder"
INTRUDER_MEMBER = "intruder-operator"

MISSING_UUID = "00000000-0000-4000-8000-000000000000"
MISSING_DIGEST = "0" * 64
# Ids tried for one path parameter before the route counts as not covered.
MAX_CANDIDATES = 60
# Records kept per path parameter: a nested record may hang under any one of them.
MAX_PARENTS = 5
# Longer than the 30 seconds between two rounds of the app's background work, so that at least one
# round falls between two pictures of the rows.
QUIET_SECONDS = 40
# Pictures taken before the app counts as never quiet.
MAX_PICTURES = 10
# Stands in every text the first workspace's records are created with, and nowhere else.
MARKER = "oc-canary-7f3a"
# Routes that end, remove or close a record are left out while records are created.
ENDS_A_RECORD = re.compile(r"(withdraw|remove|retire|revoke|cancel|stop|delete|close|end|decline|discard|disconnect|erase)$")
WRITES = ("POST", "PUT", "PATCH", "DELETE")
# Signs the caller out or in, or answers with a redirect to an identity provider.
SKIPPED_PREFIXES = ("/api/session", "/api/example/", "/api/sign-in", "/api/platform/")

UUID = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
DIGEST = re.compile(r"^(sha256:)?[0-9a-f]{64}$")
PARAM = re.compile(r"\{([^}]+)\}")
ID_KEY = re.compile(r"(^id|Id|Ids|digest|Digest)$")


def camel(name):
    return re.sub(r"[_-](\w)", lambda m: m.group(1).upper(), name)


def missing_like(value):
    """An id of the same shape that no record has."""
    if UUID.match(value):
        return MISSING_UUID
    if DIGEST.match(value):
        return value[: len(value) - 64] + MISSING_DIGEST
    if value.isdigit():
        return "987654321"
    return "sec-scan-no-such-record"


def walk(value, key=""):
    """Every (key, scalar) of a JSON document. A list hands its own key to its items."""
    if isinstance(value, dict):
        for name, item in value.items():
            yield from walk(item, name)
    elif isinstance(value, list):
        for item in value:
            yield from walk(item, key)
    elif value is not None:
        yield key, value


def as_json(body):
    try:
        return json.loads(body)
    except ValueError:
        return None


def comparable(body):
    """The answer without the request's own id, which differs on every call."""
    data = as_json(body)
    if isinstance(data, dict):
        data.pop("requestId", None)
        if isinstance(data.get("error"), dict):
            data["error"].pop("requestId", None)
        return json.dumps(data, sort_keys=True).encode()
    return body


class Bodies:
    """The smallest request body the contract accepts, with chosen values for id fields."""

    def __init__(self, spec):
        self.schemas = spec.get("components", {}).get("schemas", {})
        self.text = "sec-scan text"

    def resolve(self, schema):
        for _ in range(20):
            if "$ref" not in schema:
                break
            schema = self.schemas.get(schema["$ref"].rsplit("/", 1)[-1], {})
        return schema

    def build(self, schema, pick, key="", depth=0):
        schema = self.resolve(schema)
        chosen = pick(key)
        if "const" in schema:
            return schema["const"]
        if schema.get("enum"):
            return schema["enum"][0]
        for word in ("oneOf", "anyOf"):
            if schema.get(word):
                options = [o for o in schema[word] if self.resolve(o).get("type") != "null"]
                return self.build(options[0], pick, key, depth + 1) if options else None
        if schema.get("allOf"):
            merged = {}
            for part in schema["allOf"]:
                built = self.build(part, pick, key, depth + 1)
                if not isinstance(built, dict):
                    return built
                merged.update(built)
            return merged
        kind = schema.get("type")
        if isinstance(kind, list):
            kind = next((k for k in kind if k != "null"), None)
        if kind == "object" or "properties" in schema:
            if depth > 8:
                return {}
            out = {}
            for name, item in schema.get("properties", {}).items():
                if name in schema.get("required", []) or pick(name) is not None:
                    out[name] = self.build(item, pick, name, depth + 1)
            return out
        if kind == "array":
            if schema.get("minItems", 0) == 0 and chosen is None:
                return []
            return [self.build(schema.get("items", {}), pick, key, depth + 1)]
        if kind in ("integer", "number"):
            return schema.get("minimum", 1)
        if kind == "boolean":
            return True
        if chosen is not None:
            return chosen
        form = schema.get("format")
        if form == "date":
            return "2026-06-01"
        if form == "date-time":
            return "2026-06-01T00:00:00Z"
        if form == "uuid":
            return MISSING_UUID
        if form in ("uri", "url") or key.lower().endswith("url"):
            return "https://example.invalid/"
        return self.text.ljust(schema.get("minLength", 0), "x")


def difference(before, after):
    """How two pictures of a table differ, without any value, for the person who reads the alert."""
    gone = [json.loads(row) for row in set(before) - set(after)]
    new = [json.loads(row) for row in set(after) - set(before)]
    old = {row["id"]: row for row in gone if "id" in row}
    changed = [(old[row["id"]], row) for row in new if row.get("id") in old]
    columns = sorted({name for was, now in changed for name in now if now[name] != was.get(name)})
    return (f"{len(new) - len(changed)} rows added, {len(gone) - len(changed)} removed, "
            f"{len(changed)} changed{' in ' + ', '.join(columns) if columns else ''}")


class Scan:
    def __init__(self, target, origin, spec, psql, api):
        self.client = DynamicClient(target, origin)
        self.origin = origin.rstrip("/")
        self.psql_command = shlex.split(psql)
        self.api_command = shlex.split(api)
        self.bodies = Bodies(spec)
        self.operations = []
        for path, methods in spec["paths"].items():
            if path.startswith(SKIPPED_PREFIXES):
                continue
            for method, meta in methods.items():
                if method.upper() not in ("GET", *WRITES):
                    continue
                content = (meta.get("requestBody") or {}).get("content", {})
                self.operations.append({
                    "method": method.upper(),
                    "path": path,
                    "cap": meta.get("x-required-capability", ""),
                    "schema": (content.get("application/json") or {}).get("schema"),
                })
        self.param_names = {camel(name) for op in self.operations for name in PARAM.findall(op["path"])}
        self.findings = []
        self.ids_by_key = collections.defaultdict(dict)  # field name -> ids, in the order seen
        self.ids_under = collections.defaultdict(dict)  # list path -> ids in its answer
        self.values = {}  # path template up to and with a parameter -> real paths
        self.counts = collections.Counter()

    # Requests

    def call(self, cookie, method, path, body=None):
        headers = {"Cookie": cookie}
        if method in WRITES:
            headers["Origin"] = self.origin
        if body is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(body)
        status, _, answer = self.client.raw_request(method, path, headers=headers, body=body, timeout=60)
        return status, answer

    def sign_in_with_code(self, code):
        status, headers, _ = self.client.raw_request(
            "POST", "/api/session",
            headers={"Content-Type": "application/json", "Origin": self.origin},
            body=json.dumps({"code": code}),
        )
        name, token, _ = extract_cookie(headers)
        if status != 204 or not token:
            raise SystemExit(f"sign-in with an access code failed: HTTP {status}")
        return f"{name}={token}"

    def sign_in_example(self, member):
        status, name, token, _, _ = self.client.sign_in_example(member)
        if status != 204 or not token:
            raise SystemExit(f"sign-in as {member} failed: HTTP {status}")
        return f"{name}={token}"

    def sign_in_intruder(self):
        done = subprocess.run(
            [*self.api_command, "issue-access", INTRUDER, INTRUDER_MEMBER, "operator"],
            check=True, capture_output=True, text=True,
        )
        code = re.search(r"\b([0-9a-f]{64})\b", done.stdout + "\n" + done.stderr)
        if not code:
            raise SystemExit("issue-access printed no access code")
        self.intruder = self.sign_in_with_code(code.group(1))

    def as_intruder(self, method, path, body=None, template=None):
        status, answer = self.call(self.intruder, method, path, body)
        if status == 401:
            # A probe ended this session (its own workspace, so nothing is wrong): sign in again.
            self.sign_in_intruder()
            status, answer = self.call(self.intruder, method, path, body)
        if MARKER.encode() in answer:
            self.report("other-workspace-text", method, template or path,
                        f"Text of another workspace's record stood in an answer with HTTP {status}.")
        return status, answer

    def sql(self, statement):
        done = subprocess.run(self.psql_command, input=statement, check=True, capture_output=True, text=True)
        return done.stdout

    def report(self, rule, method, path, detail):
        self.findings.append({"rule": rule, "method": method, "path": path, "detail": detail})

    # Records of the first workspace

    def note(self, path, answer):
        data = as_json(answer)
        if data is None:
            return
        for key, value in walk(data):
            if isinstance(value, (str, int)) and not isinstance(value, bool) and (
                ID_KEY.search(key) or key in self.param_names
            ):
                value = str(value)
                if value and len(value) <= 200:
                    self.ids_by_key[key].setdefault(value)
                    self.ids_under[path].setdefault(value)

    def candidates(self, before, name):
        """Ids that may stand after `before`: from its own list first, then by field name."""
        parent = before.rstrip("/")
        resource = camel(parent.rsplit("/", 1)[-1])
        singular = re.sub(r"ies$", "y", resource) if resource.endswith("ies") else resource.rstrip("s")
        seen = {}
        for source in (self.ids_under.get(parent, {}), self.ids_by_key.get(f"{singular}Id", {}),
                       self.ids_by_key.get(camel(name), {})):
            seen.update(source)
        return list(seen)[:MAX_CANDIDATES]

    def harvest(self, cookie):
        """Finds real paths for each GET route, parents first."""
        reads = sorted((o for o in self.operations if o["method"] == "GET" and o["cap"] != "public"
                        and not o["cap"].startswith("api_token:")), key=lambda o: o["path"].count("{"))
        for op in reads:
            if "{" not in op["path"]:
                status, answer = self.call(cookie, "GET", op["path"])
                if status == 200:
                    self.note(op["path"], answer)
        for op in reads:
            if "{" in op["path"]:
                self.open_real(cookie, op["path"])

    def prefix(self, template):
        """The template up to and with its last parameter."""
        return template[: template.rindex("}") + 1]

    def open_real(self, cookie, template):
        prefix = self.prefix(template)
        rest = template[len(prefix):]
        known = self.values.get(prefix, [])
        for path in known:
            status, answer = self.call(cookie, "GET", path + rest)
            if status == 200:
                self.note(path + rest, answer)
        if known:
            return
        head, name = prefix[: prefix.rindex("{")], prefix[prefix.rindex("{") + 1:-1]
        found = []
        for real_head in self.reals(head) or self.guesses(head):
            for value in self.candidates(real_head, name):
                path = real_head + urllib.parse.quote(value, safe="")
                status, answer = self.call(cookie, "GET", path + rest)
                if status == 200:
                    self.note(path + rest, answer)
                    found.append(path)
                    if len(found) == MAX_PARENTS:
                        break
            if len(found) == MAX_PARENTS:
                break
        if found:
            self.values[prefix] = found

    def guesses(self, head):
        """Beginnings of a path whose own parameters no shorter GET route confirms."""
        if "{" not in head:
            return []
        prefix = self.prefix(head)
        before, name = prefix[: prefix.rindex("{")], prefix[prefix.rindex("{") + 1:-1]
        return [
            start + urllib.parse.quote(value, safe="") + head[len(prefix):]
            for start in self.reals(before) or self.guesses(before)
            for value in self.candidates(start, name)[:MAX_PARENTS]
        ]

    def reals(self, template):
        """The template with real ids of the first workspace, for each record found."""
        if "{" not in template:
            return [template]
        prefix = self.prefix(template)
        return [path + template[len(prefix):] for path in self.values.get(prefix, [])]

    def real(self, template):
        return next(iter(self.reals(template)), None)

    def create_records(self, cookie):
        """One record through every POST route, whose texts all carry the marker."""
        self.bodies.text = f"{MARKER} text"
        for op in self.operations:
            if op["method"] != "POST" or not op["schema"] or op["cap"] == "public" or ENDS_A_RECORD.search(op["path"]):
                continue
            path = self.real(op["path"])
            if path and not op["cap"].startswith("api_token:"):
                status, _ = self.call(cookie, "POST", path, self.body_for(op, VICTIM, VICTIM_MEMBER, victims=True))
                self.counts["records_created"] += status in (200, 201)
        self.bodies.text = "sec-scan text"

    # Database rows

    def rows(self):
        """The first workspace's rows as JSON texts, for every table that names a workspace."""
        tables = self.sql(
            "SELECT table_name FROM information_schema.columns c JOIN information_schema.tables t "
            "USING (table_schema, table_name) WHERE table_schema = 'public' AND column_name = 'workspace_id' "
            "AND table_type = 'BASE TABLE' ORDER BY 1;"
        ).split()
        union = " UNION ALL ".join(
            f"SELECT '{t}', to_jsonb(r)::text FROM \"{t}\" r WHERE workspace_id::text = '{VICTIM}'"
            for t in tables
        )
        found = {table: [] for table in tables}
        for line in self.sql(union + ";").split("\n"):
            if line:
                table, row = line.split("|", 1)
                found[table].append(row)
        return {table: sorted(rows) for table, rows in found.items()}

    def quiet_rows(self):
        """The rows once two pictures, with a round of background work between them, are the same and no
        event waits to be delivered. Otherwise the app's own late work would look like an attack."""
        waiting = (f"SELECT count(*) FROM notification_events WHERE workspace_id = '{VICTIM}' "
                   "AND processed_at IS NULL AND failed_at IS NULL;")
        last = self.rows()
        for _ in range(MAX_PICTURES):
            time.sleep(QUIET_SECONDS)
            rows, is_waiting = self.rows(), self.sql(waiting).strip() != "0"
            if rows == last and not is_waiting:
                self.counts["quiet_before_attack"] = 1
                break
            last = rows
        return last

    # Attacks

    def body_for(self, op, workspace, member, victims):
        if not op["schema"]:
            return None

        def pick(name):
            if name == "workspaceId":
                return workspace
            if name in ("memberId", "ownerMemberId"):
                return member
            if name == "requestId":
                self.counts["requests"] += 1
                return f"sec-scan-{self.counts['requests']}"
            if victims and ID_KEY.search(name):
                seen = self.ids_by_key.get(name) or self.ids_by_key.get(re.sub(r"Ids$", "Id", name))
                return next(iter(seen)) if seen else None
            return None

        return self.bodies.build(op["schema"], pick)

    def cross_workspace(self, shared):
        def same_everywhere(value, template):
            # Records are numbered from 1 in each workspace, so a number names another record there.
            return urllib.parse.unquote(value) in shared and not (value.isdigit() and re.search(r"(^\{id|[iI]d)\}$", template))

        uncovered = []
        for op in self.operations:
            if op["cap"].startswith("api_token:") or "{" not in op["path"]:
                continue
            path = self.real(op["path"])
            if path is None:
                if op["cap"] != "public":
                    uncovered.append(f"{op['method']} {op['path']}")
                continue
            if op["cap"] == "public":
                continue
            real_parts, template_parts = path.split("/"), op["path"].split("/")
            made_up = "/".join(
                urllib.parse.quote(missing_like(urllib.parse.unquote(value)), safe="") if "{" in template and not same_everywhere(value, template) else value
                for value, template in zip(real_parts, template_parts)
            )
            if made_up == path:
                self.counts["same_id_in_every_workspace"] += 1
                continue
            body = self.body_for(op, INTRUDER, INTRUDER_MEMBER, victims=False)
            status, answer = self.as_intruder(op["method"], path, body, op["path"])
            other_status, other_answer = self.as_intruder(op["method"], made_up, body)
            if 0 in (status, other_status):
                continue  # no answer to compare; dynamic_gate.py reads how often that happened
            self.counts["cross_workspace"] += 1
            if status in (200, 201, 204, 404, 409):
                self.counts["cross_workspace_reached_lookup"] += 1
            if status != other_status or comparable(answer) != comparable(other_answer):
                self.report(
                    "other-workspace-record", op["method"], op["path"],
                    f"A record of another workspace answered HTTP {status}, a made-up id HTTP {other_status}.",
                )
        self.uncovered = uncovered

    def cross_workspace_bodies(self):
        for op in self.operations:
            if op["method"] == "GET" or not op["schema"] or op["cap"] == "public" or op["cap"].startswith("api_token:"):
                continue
            path = re.sub(PARAM, MISSING_UUID, op["path"])
            named = self.body_for(op, INTRUDER, INTRUDER_MEMBER, victims=True)
            status, _ = self.as_intruder(op["method"], path, named, op["path"])
            # Only an answer that comes after sign-in, throttling and role shows that the body was read.
            self.counts["bodies_naming_records"] += 200 <= status < 500 and status not in (401, 403, 429)
            if isinstance(named, dict) and "workspaceId" in named:
                claimed = self.body_for(op, VICTIM, VICTIM_MEMBER, victims=True)
                status, _ = self.as_intruder(op["method"], path, claimed, op["path"])
                self.counts["bodies_claiming_workspace"] += 1
                if status < 400:
                    self.report("other-workspace-claim", op["method"], op["path"],
                                f"A body that names another workspace was accepted with HTTP {status}.")

    def beyond_own_list(self, label, cookie, role, presets):
        """A record opens by id although the role's own list of the same path leaves it out."""
        by_path = {o["path"]: o for o in self.operations if o["method"] == "GET"}
        for template, op in by_path.items():
            if not template.endswith("}") or not role_admitted(op["cap"], role, presets):
                continue
            listing = template[: template.rindex("/")]
            if listing not in by_path or not role_admitted(by_path[listing]["cap"], role, presets):
                continue
            real_listing = self.real(listing)
            if real_listing is None:
                continue
            status, answer = self.call(cookie, "GET", real_listing)
            if status != 200:
                continue
            shown = {str(v) for _, v in walk(as_json(answer))}
            for value in list(self.ids_under.get(real_listing, {}))[:200]:
                if value in shown:
                    continue
                status, _ = self.call(cookie, "GET", f"{real_listing}/{urllib.parse.quote(value, safe='')}")
                self.counts["beyond_own_list"] += status in (200, 403, 404)
                if status == 200:
                    self.report("record-beyond-role", "GET", template,
                                f"{label} opened a record by id that their own list does not show.")
                    break

    def narrow_member(self, cookie, preset):
        member = f"attack-{preset}"
        status, answer = self.call(cookie, "POST", "/api/members", {
            "workspaceId": VICTIM, "memberId": VICTIM_MEMBER, "newMemberId": member,
            "displayName": f"Attack {preset}", "role": "operator", "presets": [preset],
            "requestId": f"req-{member}",
        })
        data = as_json(answer) or {}
        code = data.get("accessCode") or data
        code = code.get("code") if isinstance(code, dict) else code
        if status not in (200, 201) or not code:
            raise SystemExit(f"could not create the member {member}: HTTP {status}")
        return self.sign_in_with_code(code)

    def run(self):
        victim = self.sign_in_example(VICTIM_MEMBER)
        # Records first, then the records that hang under them.
        for _ in range(2):
            self.harvest(victim)
            self.create_records(victim)
        self.harvest(victim)

        narrow = {preset: self.narrow_member(victim, preset) for preset in ("contributor", "approver", "control_owner")}
        for member, role in (("example-reviewer", "reviewer"), ("example-tester", "tester"), ("example-participant", "participant")):
            self.beyond_own_list(role, self.sign_in_example(member), role, [])
        for preset, cookie in narrow.items():
            self.beyond_own_list(preset, cookie, "operator", [preset])

        plain_reads = [o["path"] for o in self.operations
                       if o["method"] == "GET" and "{" not in o["path"] and not o["cap"].startswith("api_token:")]
        self.counts["marked_answers"] = sum(MARKER.encode() in self.call(victim, "GET", path)[1] for path in plain_reads)
        before = self.quiet_rows()

        self.sql(f"INSERT INTO workspaces (id) VALUES ('{INTRUDER}') ON CONFLICT DO NOTHING;")
        self.sign_in_intruder()
        # Ids the product ships, such as the names of its tests, are the same in every workspace.
        shared = set()
        for path in plain_reads:
            status, answer = self.as_intruder("GET", path)
            self.counts["own_reads_before"] += status == 200
            shared.update(str(value) for _, value in walk(as_json(answer)))
        self.cross_workspace(shared)
        self.cross_workspace_bodies()

        after = self.rows()
        for table in sorted(before):
            if before[table] != after.get(table):
                self.report("other-workspace-write", "WRITE", table,
                            "Rows of the first workspace changed while only another workspace's member sent requests: "
                            f"{difference(before[table], after.get(table, []))}.")
        for path in plain_reads:
            self.counts["own_reads_after"] += self.as_intruder("GET", path)[0] == 200

        return {
            "findings": self.findings,
            "counts": dict(self.counts),
            "unanswered": self.client.unanswered,
            "tables_compared": len(before),
            "tables_with_rows": sum(1 for rows in before.values() if rows),
            "uncovered": self.uncovered,
        }


def main():
    with open(os.environ["OC_SCAN_OPENAPI"], encoding="utf-8") as handle:
        spec = json.load(handle)
    scan = Scan(os.environ["OC_SCAN_TARGET_URL"], os.environ["OC_SCAN_ORIGIN"], spec,
                os.environ["OC_SCAN_PSQL"], os.environ["OC_SCAN_API"])
    result = scan.run()
    with open(os.environ["OC_SCAN_OUT_FILE"], "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
    # No counts: the job log is public, and the report has them.
    print("Access attacks done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
