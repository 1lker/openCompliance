# Use oc in scripts and CI

Releases from 0.6.0 on hold the `oc` command for Linux and macOS as `open-compliance-cli-X.Y.Z-PLATFORM.tar.gz`, each with a signed [build provenance](maintainers.md#verify-a-release). To build it yourself, run `cargo install --locked --path apps/cli` from the repository root. Set `OPEN_COMPLIANCE_URL` to your deployment origin, for example `https://compliance.example.org`. Supply a personal API token or service account token in `OPEN_COMPLIANCE_API_TOKEN` through your CI secret store. Never pass credentials on the command line. The client accepts HTTP only on loopback and never follows redirects. It does not store credentials.

Check the file you downloaded before you unpack it, with the [GitHub CLI](https://cli.github.com). `PLATFORM` is `linux-x86_64`, `linux-aarch64`, `macos-aarch64` or `macos-x86_64`:

```sh
gh attestation verify open-compliance-cli-X.Y.Z-PLATFORM.tar.gz --repo 1lker/openCompliance \
  --cert-identity https://github.com/1lker/openCompliance/.github/workflows/release.yml@refs/tags/vX.Y.Z
```

The macOS files carry no Apple signature, so macOS may refuse `oc` when a browser downloaded it. Only after the check above has passed, allow this one file with `xattr -d com.apple.quarantine oc`. Leave Gatekeeper itself on.

Create a **new** token in **Settings → API tokens** and select only the scopes your job needs. Deselect **Read status** if unused. Old tokens keep their grants. To change grants, issue a replacement, update the secret and revoke the old token. Assistant tokens and OAuth grants are separate.

| Command | Required scope | REST operation |
| --- | --- | --- |
| `list`, `show`, `get` | `read_records` | `GET /api/v1/records?kind=controls` with optional `id` |
| `create` with a register | `write_controls`, `write_risks`, `write_policies`, `write_vendors` or `write_tasks` | `POST /api/v1/{register}` |
| `create evidence`, `create-evidence` | `create_evidence` | `POST /api/v1/evidence` |
| `upload` | `upload_evidence` for the target | `POST /api/v1/controls/{id}/files` or `POST /api/v1/evidence-requests/{id}/files` |
| `run` | `run_connector_check` | `POST /api/v1/connector-runs` with `{"connector":"github"}` |
| `export` | `export_audit_handoff` | `POST /api/v1/audit-handoffs` with `{"engagementId":"d71a3302-e213-489c-af6d-4260d53f401a"}` |

A personal token depends on its creator’s current access. A service account retains its granted permissions independently of its creator. Manual evidence requires contribution access to the control. Export requires program management and access to the engagement. Activity identifies the token that requested the operation. Include reads to see record requests. A request entry alone does not indicate success.

## Check a Terraform plan

`oc check plan` reads the JSON of a Terraform or OpenTofu plan and says which framework requirements the change would break, before it is applied. It needs no server and no token.

```sh
terraform plan -out=tf.plan
terraform show -json tf.plan > plan.json
oc check plan plan.json
```

[Check infrastructure code before it goes live](infrastructure-code.md) holds the rest: an example to try, the GitHub Action, settings and exceptions, and what the check cannot see.

## Read a register or record

```sh
oc list controls --limit 10
oc show controls 42
oc list risks --all
oc --json show risks 17
oc list policies --after 35
oc show policies 31
oc list vendors
oc show vendors 8
oc --json get controls 42 | jq '.revisions[0]'
oc --json list checks --limit 25
oc --json get checks "$check_id"
```

Use `controls`, `checks`, `risks`, `policies`, `vendors`, `incidents`, `vulnerabilities`, `access-reviews`, `corrective-actions`, `audits`, `tasks`, `evidence`, `evidence-requests` or `documents`. A control returns its revisions, newest first. The read scope may expose sensitive evidence. Protect job output accordingly.

Tasks, manual evidence, evidence requests and documents read a little differently:

```sh
oc list tasks --scope everyone
oc show tasks 12
oc list evidence --control 42 --all
oc list evidence-requests --page 2
oc list evidence-requests --control 42
oc show evidence-requests 42 9
oc list documents --all
oc show documents 5
```

- `list tasks` returns every open task in one `tasks` array, each with its due date `group`. It reads the tasks owned by the token's member unless you pass `--scope everyone` or `--scope no_owner`, which need program management. A service account owns no task, so pass `--scope everyone` with one. `--limit N` stops after N tasks. Completed tasks are not listed. Use `show tasks ID` for one.
- `list evidence` needs `--control ID` and returns the manual evidence recorded on that control. There is no `show evidence`.
- `list evidence-requests` returns the workspace's requests, 30 a page, earliest due first, and needs program management. Continue with `--page N` or `--all`. A `--limit` that stops inside a page leaves no cursor. With `--control ID` it returns that control's requests and continues with `--after`. `show evidence-requests CONTROL_ID ID` returns one request with its submissions and reviews.
- `list documents` and `show documents ID` return a document's title, classification, owner and versions, never the file. They follow the same access as the document library, which records a refused attempt.

By default, a list returns one page. Use `--all` to follow the cursors to the end. For registers, `--limit N` caps the total number of records, even with `--all`. The client fetches additional pages as needed and sets the continuation to the last ID displayed when it stops inside a page. For checks only, `--limit` sets the API page size, so `--all --limit 25` reads all checks in batches of 25.

The default budget is 60 requests per minute per token, shared with other jobs using that token. Each page costs one request. On HTTP 429, `list` waits the number of seconds in `Retry-After` and retries the same page, up to three attempts total. It stops immediately if the delay is missing, invalid or over 60 seconds. If a later page fails, stdout stays empty and stderr includes the cursor for the failed page. Use those flags to read the remaining records, or rerun from the beginning for a complete list.

`show` and `get` accept the same kinds and IDs. Pass `nextBefore` to `--after` for the next page, or `nextAfter` for audits. For checks, pass both `--after "$id"` and `--checked-at "$checkedAt"` from `nextCursor`. Controls, risks, vendors, incidents and vulnerabilities also accept `--page 2` instead of a cursor.

## Create a record

Pass a JSON file (up to 2 MiB) or `-` for standard input and a unique `--idempotency-key` of 1–64 lowercase ASCII letters, digits, hyphens or underscores. These synthetic examples use a service account. Replace `alex` with an eligible workspace member. For a personal token omit `ownerMemberId` on policies only.

```sh
oc create controls - --idempotency-key access-1 <<'JSON'
{"title":"Review access","objective":"Remove unused accounts","scope":"Production","ownerMemberId":"alex","applicability":"applicable","nextReviewOn":"2030-03-01"}
JSON
oc create risks - --idempotency-key restore-1 <<'JSON'
{"title":"Restore failure","riskStatement":"Backups may be unreadable","ownerMemberId":"alex","impact":"high","likelihood":"low"}
JSON
oc create policies - --idempotency-key backup-1 <<'JSON'
{"title":"Backups","content":"Test restores quarterly.","ownerMemberId":"alex"}
JSON
oc create vendors - --idempotency-key hosting-1 <<'JSON'
{"name":"Example Hosting","service":"Static hosting","ownerMemberId":"alex","country":"US","dataShared":"none","processingRole":"none"}
JSON
oc --json create tasks - --idempotency-key accounts-1 <<'JSON'
{"title":"Review accounts","ownerMemberId":"alex","dueOn":"2030-03-01","repeat":"none"}
JSON
```

The receipt contains `id` and `version`. Retry the same payload with the same key within 30 days. See [record writes](api.md#create-and-update-records) for key format and permissions. When a field does not fit, the error on stderr names it: `"error":"invalid_request","field":"nextReviewOn","problem":"invalid"`. The token API creates no evidence request and no standalone document. You can upload to an existing control or request.

## Submit evidence

Use a stable request ID of up to 64 lowercase letters, digits, hyphens or underscores. Use the current control revision. The JSON file or standard input contains the same fields as the REST body. The server supplies the workspace and member.

```sh
oc create evidence review.json
# Equivalent input using the original command
oc --json create-evidence - <<'JSON'
{
  "controlId": "42",
  "expectedRevision": 3,
  "requestId": "access-review-2026-12",
  "title": "December access review",
  "documentReference": "reviews/2026-12",
  "evidenceOn": "2026-12-01"
}
JSON
```

Optional fields are `documentDigest` (prefixed with `sha256:`), `coversFrom` and `coversTo` together, and `validUntil`. Repeating the same submission returns the existing evidence. Resolve a stale revision or conflicting request ID before retrying.

To upload bytes, pass the target, ID, file, evidence date, title, idempotency key and classification. For a request without its own period, append both coverage dates.

```sh
oc --json upload controls 42 review.pdf 2026-12-01 'Access review' review-42 internal
oc --json upload evidence-requests 9 review.pdf 2026-12-01 'Access review' request-9 internal 2026-12-01 2026-12-31
```

The client hashes the actual bytes. It can send PDF, PNG, JPEG, TXT, CSV, DOCX, PPTX and XLSX files; the server checks the file and applies its configured size and type limits. The [upload rules](api.md#evidence-files-uploaded-through-a-token) apply.

## Run checks and export an audit

```sh
oc --json run github
oc --json export "$engagement_uuid" handoff.zip
```

Choose a configured GitHub, AWS, Azure or Slack connection using `github`, `aws`, `azure` or `slack`. Acknowledgement means the run was requested. Read check outcomes separately with `read_records`.

Export requires handoff signing to be configured. The client saves the signed ZIP to a new file only after the download completes. Standard output contains the path and byte count.

Use `oc --help` for syntax. Output defaults to indented JSON. Use `oc --table list controls` for a readable table. `--json` emits one compact JSON value. Failures exit nonzero and write to standard error. HTTP errors include the status, error code, any server message and a retry delay in seconds when supplied. A 403 with `scope_not_granted` includes `requiredScope`. For uploads also check the target grant. Avoid automatically repeating connector runs after a timeout.
