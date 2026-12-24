# Embed Open Compliance in another platform

## Deployment modes

Leave `OPEN_COMPLIANCE_DEPLOYMENT_MODE` unset or set it to `single` for one company. The first administrator uses the one-time setup link. Leave `OPEN_COMPLIANCE_WORKSPACE_SIGNUP` unset.

In `multi` mode the server requires a mounted platform key and disables first setup. See [deployment settings](self-hosting.md#deployment-mode). Use the [platform API](api.md#platform-api) from a trusted backend to provision, suspend, resume and delete companies. For public [company sign-up](api.md#company-sign-up), link to `/signup` on the app origin. Choose `approval` for operator review or `open` for automatic creation after email verification.

## Connect a backend

Your backend calls the customer's installation at `/api/v1`. See the [OpenAPI contract and client libraries](api.md#contract-and-client-libraries) for TypeScript and Python setup. Keep the origin and credential together in your backend configuration. Select the pair from the authenticated customer’s account. Never send the token to a browser. For work that needs a person, link to the app.

### Start a fresh installation

For a local trial, use Docker Engine 28 or newer with Compose, Git, OpenSSL and curl. Run these commands in Bash on the host that will make the first request.

```bash
git clone --depth 1 --branch main https://github.com/1lker/openCompliance.git
cd openCompliance
export OPEN_COMPLIANCE_POSTGRES_PASSWORD="$(openssl rand -hex 24)"
docker compose up --build -d
docker compose logs app | grep -A1 'no administrator yet'
```

Keep the database password in a secret store for later starts. If the app is still starting, repeat the logs command. Open the private setup link in the output. Name the workspace and yourself to become the first administrator. The link works once. Restarting before setup replaces it.

This example uses loopback. For a remote backend, [set up HTTPS](self-hosting.md#run-shared-deployments-over-https) and use the app's HTTPS origin below.

### Create a service account

In **Settings → API tokens**, choose **Create service account**. Name it after the job, set a future expiry and select **Read status** (`read_status`) and **Read records** (`read_records`). Copy the token when it appears. Store it as a backend secret. The account belongs to this workspace and has no browser login.

### Make the first requests

Paste the token at the hidden prompt. Use an origin without a trailing slash.

```bash
export OPEN_COMPLIANCE_URL=http://127.0.0.1:3000
read -rsp 'API token: ' OPEN_COMPLIANCE_API_TOKEN
echo
export OPEN_COMPLIANCE_API_TOKEN

oc_api() {
  local path=$1
  shift
  printf 'header = "Authorization: Bearer %s"\n' "$OPEN_COMPLIANCE_API_TOKEN" |
    curl -fsS --config - "$OPEN_COMPLIANCE_URL/api/v1/$path" "$@"
}

oc_api status
oc_api 'records?kind=controls'
```

The helper passes the token to curl through a pipe, so that other users of the host cannot read it in the process list. Expect HTTP 200 and a JSON object with `checks` from the first call. The second returns one page of controls. An empty register is fine. A `401` means the token is missing or invalid. For `403 scope_not_granted`, check the scope and target. For `429`, wait the number of seconds in `Retry-After`.

## Run jobs

Give each job only the scopes it needs. For the examples below, create the relevant targets first, then issue a credential with the indicated scope. Repeat the token prompt above to switch credentials. Protect output from record reads and exports because it can contain evidence.

Install the optional [oc client](cli.md) from the repository root with `cargo install --locked --path apps/cli`. It reads the same two environment variables.

### Read a record

With `read_records`, list controls and use an ID from the page. Replace `42` throughout with your control ID.

```bash
oc --json list controls
oc --json get controls 42
```

### Create and update records

Grant only the register scopes the integration needs. The [record write API](api.md#create-and-update-records) supports `write_controls`, `write_risks`, `write_policies`, `write_vendors` and `write_tasks`. Send JSON to `POST /api/v1/{register}` to create a record or `PUT /api/v1/{register}/{id}` to update it.

Use a new `Idempotency-Key` for each operation and reuse it only to retry the same request. Save the returned ID and version. For updates, use the write receipt’s version or the register revision as `expectedVersion`. A webhook version can differ because it also counts lifecycle changes.

### Submit evidence

For `upload_evidence`, grant access to the control. Use a real PDF and replace the date with the evidence date. The client hashes the file. The server pins it to the current control revision.

```bash
oc --json upload controls 42 review.pdf 2026-12-01 'Access review' review-42-dec internal
```

To submit to an evidence request instead, use `evidence-requests` and its ID. Append the start and end dates if the request has no period. To record a document reference without uploading bytes, use [create-evidence](cli.md#submit-evidence) with `create_evidence` and the current revision.

### Report a custom rule result

In **Tests**, define a custom rule with ID `backups.restore-tested`. Grant `push_results` for that rule. Use the Bash helper above. Replace the sample observation with what your job actually measured.

```bash
oc_api custom-rules/backups.restore-tested/results \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: restore-orders-20261201' \
  -d '{"subject":"orders-db","observedAt":"2026-12-01T04:00:00Z",
       "outcome":"passed","coverage":{"state":"complete"},
       "observations":[{"label":"Restore","detail":"Read all 48 restored tables."}]}'
```

Only report complete coverage if the job checked the full target. Missing coverage gives insufficient evidence. For both uploads and results, keep the same key and payload on retry. Use a new key for a new observation. Reusing a key for different data returns `409`.

### Run a connector check

[Configure the connector](connector-setup.md) first. Grant `run_connector_check`. Choose `github`, `aws`, `azure` or `slack`.

```bash
oc --json run github
```

Success confirms the request. Read outcomes separately with `oc --json list checks --limit 25` and `read_records`. Check before retrying a timed-out run.

### Export a signed handoff

[Configure handoff signing](offline-verification.md#verify-an-audit-handoff-package-offline). Grant `export_audit_handoff` with program management and access to the engagement. Use its UUID from `oc --json list audits` (requires `read_records`). Choose a new output path. The ZIP is signed but unencrypted.

```bash
read -rp 'Engagement UUID: ' engagement_uuid
oc --json export "$engagement_uuid" handoff.zip
```

## Manage service account access

An administrator can grant only access they have when creating the account. Changing the creator's role or removing them does not withdraw that access. Explicit upload grants survive reassignment. Use **Manage access** to revoke individual grants or revoke the account to stop all its tokens. Service accounts cannot use SCIM or AI assistant scopes.

**Four-eyes review.** Activity names the service account. Its creator still counts as the submitter or requester after rotation. They cannot independently review its evidence, approve its changes or reject them. The single-reviewer evidence exception records a non-independent review. If no independent approver exists, a program manager can close an implemented emergency change without approval. The server checks again at closure and records that no approval was given.

**Rotation.** Tokens expire at the start of the expiry date in UTC. Grant `rotate_token` only if the job needs self-renewal. Anyone with that token can renew indefinitely. Before expiry, send the current bearer token to `POST /api/v1/service-account/tokens`. Send JSON with a future `expiresOn` (`YYYY-MM-DD`) and a fresh private `requestId` from `openssl rand -hex 16`. Save the returned `value` directly in your secret store. The old token stops working immediately. Scopes, grants and rate limits carry over.

If the response is lost, retry with the original token, request ID and expiry within five minutes and before the original expiry. Only the immediate active replacement is recoverable. Without a shared encryption secret, retry on the same running server. If recovery fails or rotation was unexpected, revoke the account and create another. See [rotation and recovery](api.md#rotation-and-recovery).

## Select frameworks

With program management access and `read_records`, call `GET /api/v1/frameworks`. Grant `manage_frameworks` separately to enable or disable a returned ID with `PUT /api/v1/frameworks/{id}`. Send an `Idempotency-Key` and `{"enabled":true}` or `{"enabled":false}`. See [framework selection and counts](api.md#list-and-select-frameworks).

## Embed a workspace screen

Use HTTPS on both sites. Under **Settings → Workspace → Embedded access**, add each trusted parent origin in canonical form, such as `https://portal.example.org` or `https://portal.example.org:8443`. Use lowercase hosts and omit the default port, paths, wildcards and trailing slashes. An empty list blocks all framing. Removing an origin ends its sessions and discards its outstanding links.

1. In the signed-in platform, create an iframe pointing to `/api/embed/start?workspace=WORKSPACE&origin=https%3A%2F%2Fportal.example.org` on the installation. URL-encode each value. Register the parent listener before setting the frame URL.
2. Accept an `embed-challenge` message only if `event.source === iframe.contentWindow`, `event.origin` equals the configured installation origin and the challenge is 64 lowercase hexadecimal characters. Forward only that challenge to your own authenticated, CSRF-protected backend. Never let a URL parameter or another window supply the challenge.
3. Have the backend [issue and redeem the link](api.md#embedded-sign-in). Derive the workspace credential, parent origin and existing member from the customer session. Disable request and response body logging for both calls.
4. The frame proves possession of the HttpOnly browser cookie and opens Home. No incoming message is needed. Browsers that block the partitioned cookie cannot complete sign-in. For WebKit with cross-site cookies blocked, serve the platform and installation on distinct HTTPS origins under the same site. Keep ordinary sign-in outside the frame.

The embedded view shows the workspace screen alone. It leaves out the sidebar, the page header and its actions, the command menu, Settings, the account menu with sign-out and role switching, and first-run setup. One evidence check opened on its own keeps its header: its name, result, way back and actions. Links inside the frame stay in the frame. Links to Settings are not shown.

On each screen change the frame posts `{ type: "embed-navigation", path }` to the registered parent origin. `path` is the screen's path only, without the query string or fragment. Accept it under the same `event.source` and `event.origin` checks as the challenge, and use it to keep your own address bar or breadcrumb in step. The frame accepts no incoming messages.

A direct tab uses its ordinary session. The frame uses its own cookie even on a same-site deployment where both cookies travel together. Signing out ends both sessions presented by the browser. Signing in directly clears the embedded cookie. Replacing an embedded session ends the prior embedded session. Revoking or rotating the issuing credential or changing the grantor’s role ends existing delegated sessions.

Embedded sessions use the member’s role, record access and usual session lifetime. Deployment OIDC and enforced SAML for the member prevent link sign-in. Suspending a workspace ends its sessions and discards outstanding sign-in links.

Embedded members can work on records within their permissions. All administrator-only changes require direct sign-in, including workspace branding, connector setup and collection, webhook destinations, notification settings, signing keys, installation identity and AI drafting settings.

Sign in directly to invite audit reviewers, attach restore drills to controls, publish, update or withdraw Trust Center documents, or erase who asked for them. Trust Center settings, including automatic approval by domain and NDA exemptions, also require direct sign-in, as do approving access requests and reissuing access links. The same rule applies to managing members, roles, access codes, service accounts, API tokens, frame origins, SAML and SCIM, creating or revoking assistant tokens, and authorizing OAuth clients. Revoking a delegation ends its embedded sessions. It does not undo earlier work or affect independently issued credentials.

The session cookie is Secure, HttpOnly, SameSite=None and Partitioned. Serve the application through a proxy that preserves the application’s response headers.

## Receive signed notifications and record events

Configure `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` on the server. In **Notifications**, add a **Signed webhook** with a public HTTPS address, choose events and save the one-time `whsec_` secret in your receiver. Send a test delivery. These [notifications](notifications.md) include failed checks and connector alerts.

For a backend integration, grant a trusted token or service account `manage_webhooks` and send a request like this to `POST /api/v1/webhooks`. Store the returned `signingSecret` immediately. The scope can also redirect webhooks created in Settings and subscribe to notifications containing titles and member names.

```json
{"name":"Record mirror","url":"https://hooks.example.org/changes","recordEvents":["control.created","control.updated","risk.updated","task.completed"]}
```

Use the [subscription API](api.md#webhook-subscriptions) to list, update or remove destinations. [Record events](notifications.md#record-events) identify the workspace and record, its version and a signed-in link. They include changes to check results and audit phases, control retirement and risk closure and reopening. Apply changes in version order within each workspace, record kind and ID. Fetch the current record with a suitably scoped token where the read API supports it.

1. Read `X-Open-Compliance-Timestamp` as Unix seconds. Reject stale and far-future values using your chosen tolerance.
2. Use the entire signing secret as the HMAC-SHA256 key. Sign the original timestamp text, a literal dot and the raw request bytes, before parsing JSON. Compare `v1=` plus the lowercase hex digest with `X-Open-Compliance-Signature` in constant time.
3. Parse the verified JSON. Check `workspaceId` against the customer and use the signed `event` and `deliveryId`. They correspond to `X-Open-Compliance-Event` and `X-Open-Compliance-Delivery`. Deduplicate automatic retries by workspace and delivery ID. Manual retries get a new ID, so make the operation safe to repeat.

## Connect people and publish documents

- **Members.** Copy the base URL and a separate bearer token from **Settings → SCIM provisioning** into the identity provider. [SCIM](api.md#scim-20-provisioning) manages users and groups. Map groups to roles separately.
- **Sign-in.** [OIDC](sign-in-and-access.md#shared-sign-in-with-oidc) applies to the whole installation and takes precedence over SAML. With sign-in links and HTTPS, each workspace can configure its own [SAML provider](saml.md) under **Settings → Workspace**.
- **Public site.** Give the [Trust Center its own address](self-hosting.md#publish-the-trust-center-on-its-own-address), such as `https://trust.example.com`. Route that host to the site listener. In [Trust Center](trust-center.md), publish a reviewed document version and choose **Anyone** or **On request**. Check the link signed out.

## Phase 2 features for multi-tenant hosting

These features are for `multi` mode.

- [#1337](https://github.com/1lker/openCompliance/issues/1337) Provision, suspend, resume and delete workspaces through the [platform API](api.md#platform-api).
- [#1401](https://github.com/1lker/openCompliance/issues/1401) Planned export of one workspace to operator-controlled storage. The [platform API](api.md#platform-api) accepts the request, but no file is produced yet.
- [#1338](https://github.com/1lker/openCompliance/issues/1338) Configure all server-bound connector settings per workspace.
- [#1339](https://github.com/1lker/openCompliance/issues/1339) Set per-workspace rate limits and read usage counts.

## Licence

The [Apache 2.0 licence](../LICENSE) permits commercial use, modification and redistribution. When redistributing, include the licence, keep applicable notices and mark modified files. It grants no right to use the project's name or logo as your brand.
