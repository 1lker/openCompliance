# Use oc in scripts and CI

From the repository root, install the standalone Rust client with `cargo install --locked --path apps/cli`. Set `OPEN_COMPLIANCE_URL` to your deployment origin, for example `https://compliance.example.org`. Supply `OPEN_COMPLIANCE_API_TOKEN` through your CI secret store. The client accepts HTTP only on loopback and never follows redirects. It does not store credentials.

Create a **new** token in **Settings → API tokens** and select only the scopes your job needs. Deselect **Read status** if unused. Old tokens keep their grants. To change grants, issue a replacement, update the secret and revoke the old token. Assistant tokens and OAuth grants are separate.

| Command | Required scope | REST operation |
| --- | --- | --- |
| `list`, `get` | `read_records` | `GET /api/v1/records?kind=controls` with optional `id` |
| `create-evidence` | `create_evidence` | `POST /api/v1/evidence` |
| `upload` | `upload_evidence` for the target | `POST /api/v1/controls/{id}/files` or `POST /api/v1/evidence-requests/{id}/files` |
| `run` | `run_connector_check` | `POST /api/v1/connector-runs` with `{"connector":"github"}` |
| `export` | `export_audit_handoff` | `POST /api/v1/audit-handoffs` with `{"engagementId":"d71a3302-e213-489c-af6d-4260d53f401a"}` |

Each request checks the creator’s current membership, administration rights and the permissions of the underlying operation. Manual evidence requires contribution access to the control. Export requires program management and access to the engagement. Activity identifies the token that requested the operation. Include reads to see record requests. A request entry alone does not indicate success.

## Read a register or record

```sh
oc --json list controls
oc --json get controls 42 | jq '.revisions[0]'
oc --json list checks --limit 25
oc --json get checks "$check_id"
```

Use `controls`, `checks`, `risks`, `policies`, `vendors`, `incidents`, `vulnerabilities`, `access-reviews`, `corrective-actions` or `audits`. A control returns its revisions, newest first. The read scope may expose sensitive evidence. Protect job output accordingly.

Each list returns one page. Pass `nextBefore` to `--after` for the next page, or `nextAfter` for audits. For checks, pass both `--after "$id"` and `--checked-at "$checkedAt"` from `nextCursor`. Controls, risks, vendors, incidents and vulnerabilities also accept `--page 2` instead of a cursor.

## Submit evidence

Use a stable request ID of up to 64 lowercase letters, digits, hyphens or underscores. Use the current control revision. The JSON file or standard input contains the same fields as the REST body. The server supplies the workspace and member.

```sh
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

Use `oc --help` for syntax. Output defaults to indented JSON. `--json` emits one compact JSON value. Failures exit nonzero and write to standard error. HTTP errors include the status, error code and a retry delay in seconds when supplied. Avoid automatically repeating connector runs after a timeout.
