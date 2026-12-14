# Open Compliance

A self-hosted workspace for running compliance checks and reviewing their evidence.

## Install on a cloud

Google Cloud, AWS and Oracle Cloud each have a one-step install that creates a server with HTTPS, a separate data disk and nightly backups to a bucket. You enter where to install, a domain and an email. See [deploy/cloud](deploy/cloud/README.md). To run the published image with Compose on your own server, add `-f compose.image.yaml` to the commands below and drop `--build`.

## Run locally

Install Docker Engine 28 or newer with Compose, set a unique password for the bundled PostgreSQL service (`compose.yaml` ships no default password), and run:

```sh
export OPEN_COMPLIANCE_POSTGRES_PASSWORD=$(openssl rand -hex 24)
docker compose up --build -d
curl --fail --retry 15 --retry-all-errors --retry-delay 1 http://127.0.0.1:3000/api/health
```

Open [http://127.0.0.1:3000](http://127.0.0.1:3000). The app and API share one port. Compose publishes it on loopback and keeps PostgreSQL on the internal `backend` network. Set `OPEN_COMPLIANCE_PORT` to use a different host port, and keep `OPEN_COMPLIANCE_POSTGRES_PASSWORD` in your environment or `.env` (using URL-safe characters such as `openssl rand -hex 24`) across restarts.

On first start the server prints a one-time setup link, because no administrator exists yet:

```sh
docker compose logs app | grep -A1 "no administrator yet"
```

Open that link, name the workspace and yourself, and you become its first administrator; with access codes you are signed in at once, and with single sign-on you continue to your identity provider. The link works once. Each restart while no administrator exists prints a new one and ends the old one, and `docker compose exec -T app open-compliance-api setup-link` prints a new one on demand. Once an administrator exists, no setup link is offered again.

The initial workspace is empty. For a demo with fictional records and a dedicated database volume, run:

```sh
OPEN_COMPLIANCE_POSTGRES_PASSWORD=$(openssl rand -hex 24) \
  OPEN_COMPLIANCE_PORT=3001 docker compose -f compose.yaml -f compose.demo.yaml up --build -d
```

Open [http://127.0.0.1:3001](http://127.0.0.1:3001).

The demo serves only its synthetic workspace. Run it with the provider settings unset. Its startup leaves stored authentication policy intact. Regular workspaces require a session to read or export evidence. PostgreSQL data persists in the Compose volume across restarts. Use `docker compose down` to stop the stack and keep the volume.

When moving or renaming an existing checkout, reuse its Compose project name with `docker compose -p <existing-project-name>` for every command. Get the name from `docker compose ls` while the stack is running. This keeps the existing PostgreSQL volume attached.

See [Backup, restore, and upgrade](docs/workspace-recovery.md) to take a snapshot of the bundled PostgreSQL database and verify it in a separate Compose installation.

### Check deployment settings and migrations

With PostgreSQL running, run the check using the app image and the same Compose project and configuration you plan to start.

```sh
docker compose run --rm --no-deps app check-deployment
```

The command prints one JSON object containing only status labels. It exits 0 when the local settings pass and the application's migrations are current. Exit 1 includes a database state of `unavailable`, `empty`, `pending`, or `incompatible` if the migration ledger cannot be read, has no app schema, has a matching applied prefix, or conflicts with this binary. The check reads the ledger in a read-only transaction. It runs before migrations and seeding.

Origin, sign-in, and optional connector settings use the same local validators as startup. On a current database, implicit preview sign-in and the approval example also check the saved authentication policy. The example requires a database that has never used shared sign-in. The evidence store check validates its directory configuration. Provider discovery, live connection verification, artifact reference checks, and validation of every database object are outside this check unless you add `--live`.

#### Prove sign-in, connectors and HTTPS before go-live

```sh
docker compose run --rm --no-deps app check-deployment --live
```

`--live` prints the same object as the offline check, unchanged, followed by a `live` object with one entry per probe: identity provider discovery and key set, the required assurance level (ACR) against the provider's advertised values, GitHub App token and repository visibility, Google OAuth client, TLS certificate validity and expiry for `APP_ORIGIN`, evidence directory writability and free space, database clock skew, whether an operator can sign in, and whether each enabled connector's workspace exists. Each probe reports `ok`, `warning`, `failed` or `skipped` with a stable `code` and a `hint` that says how to fix it. No probe prints a key, client secret or token. A probe for something you have not enabled is `skipped`. The command exits 1 when the offline check is not ready or any probe `failed`; a `warning` does not fail it.

The probes call the real identity provider, GitHub, Google and the public origin, so run them from the host that will serve users. Signed-in operators see the same results in the browser under **Setup check**.

Three limits are yours to set. Without a value the probe reports the measured value for information and does not fail on it.

| Setting | Effect when set |
| --- | --- |
| `OPEN_COMPLIANCE_PREFLIGHT_TLS_WARNING_DAYS` | Certificates that expire within this many days are a `warning` |
| `OPEN_COMPLIANCE_PREFLIGHT_CLOCK_SKEW_SECONDS` | A database clock further than this from the app host's clock is `failed` |
| `OPEN_COMPLIANCE_PREFLIGHT_MIN_FREE_MEBIBYTES` | Less free space than this on the evidence volume is `failed` |

The container image also reports its health: `open-compliance-api healthcheck` reads `/api/health` on the port in `APP_BIND`, and Docker runs it as the image's health check.

Run `verify-recovery` on an isolated restore before opening it to users. It checks private artifact bytes and confirms that sign-in state was excluded. [Recovery verification](docs/workspace-recovery.md#verify-an-isolated-restore)

### Use external PostgreSQL

Store the provider's PostgreSQL connection URL on the Docker host as a single line in a private file. The app container runs as UID/GID `10001`. Give that identity read access to the file and restrict access to it on the host. For a server outside a private local network, use `sslmode=verify-full` in the URL and the hostname on the server certificate. If the provider requires a custom CA, mount it read-only in the app container and supply its container path with `sslrootcert`.

```sh
export OPEN_COMPLIANCE_DATABASE_URL_FILE=/secure/open-compliance/postgres-url
docker compose -p open-compliance-external -f compose.yaml -f compose.external-postgres.yaml up --build -d
docker compose -p open-compliance-external -f compose.yaml -f compose.external-postgres.yaml \
  run --rm --no-deps app check-deployment
```

A new external database reports `empty` until the app applies its first migrations. Run the deployment check before starting against an existing database.

The overlay mounts the URL as a read-only Compose secret and leaves the bundled database inactive. Run it under a separate Compose project. The external host must be reachable from the app container. For direct binary or custom container deployments, configure exactly one of `DATABASE_URL` and `DATABASE_URL_FILE`. `scripts/workspace-recovery.sh` supports external PostgreSQL major versions 15, 16, 17, and 18 via `compose.external-postgres.yaml` or `--database-url-file`, alongside your provider's own backup tooling. [Recovery procedures](docs/workspace-recovery.md)

### Run shared deployments over HTTPS

Use the HTTPS Compose reference to publish a non-root TLS proxy (UID/GID `101`, `nginx`) on the `frontend` network while keeping the app off host ports and PostgreSQL isolated on the internal `backend` network. Supply the certificate chain and its matching unencrypted private key as PEM files. Keep the key outside the checkout, restrict host access to it, and give UID/GID `101` read access. Compose mounts both files read-only.

Use a dedicated HTTPS hostname. The proxy sends a one-year HSTS policy for that hostname; the app sends `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`.

Configure [shared sign-in](#shared-sign-in-with-oidc) and register the exact callback for the public origin. For the settings below, that callback is `https://compliance.example.com/api/oidc/callback`.

```sh
export OPEN_COMPLIANCE_POSTGRES_PASSWORD=$(openssl rand -hex 24)
export OPEN_COMPLIANCE_AUTH_MODE=oidc
export OPEN_COMPLIANCE_HTTPS_AUTHORITY=compliance.example.com
export OPEN_COMPLIANCE_HTTPS_BIND=0.0.0.0
export OPEN_COMPLIANCE_HTTPS_PORT=443
export OPEN_COMPLIANCE_TLS_CERT_FILE=/secure/open-compliance/fullchain.pem
export OPEN_COMPLIANCE_TLS_KEY_FILE=/secure/open-compliance/privkey.pem
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml up --build -d
```

Set the authority to the ASCII hostname or canonical IPv4 address clients use. Supply only the host and, when needed, a port from 1 to 65535. Include a non-default port in the public callback. The overlay derives the app origin from this authority and serves only HTTPS on the published address and port. The operator supplies and renews certificates. Recreate the proxy after replacing its certificate or key.

To use [external PostgreSQL](#use-external-postgresql) with this ingress, apply its overlay before the HTTPS overlay. Set its URL file as documented above and use the same Compose options for maintenance commands.

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.external-postgres.yaml \
  -f compose.https.yaml up --build -d
```

### Publish the Trust Center on its own address

A workspace's Trust Center can have its own host name, for example `trust.example.com`, next to the app's. The app then serves it on a separate listener that answers only the published Trust Center page, its document downloads, the web app's assets, `robots.txt` and `sitemap.xml`. Sign-in, sessions and every other API route do not exist there, so the site can be public while the app is not.

Point a DNS record for the site's host name at the proxy, get a certificate for that name the way you get the app's, and add the overlay to the HTTPS deployment above:

```sh
export OPEN_COMPLIANCE_TRUST_HTTPS_AUTHORITY=trust.example.com
export OPEN_COMPLIANCE_TRUST_TLS_CERT_FILE=/secure/open-compliance/trust-fullchain.pem
export OPEN_COMPLIANCE_TRUST_TLS_KEY_FILE=/secure/open-compliance/trust-privkey.pem
export OPEN_COMPLIANCE_TRUST_CENTER_WORKSPACE=default
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f compose.trust-center.yaml up --build -d
```

Both host names share the proxy's address and port; the proxy picks the certificate by name. The site's proxy sends HSTS for its own name only, without `includeSubDomains`.

**Who reaches the app.** The app stays reachable from every network by default, which external auditors need to read the evidence shared with them. To keep it on internal networks while the Trust Center stays public, set `OPEN_COMPLIANCE_APP_ALLOWED_NETWORKS` to the comma-separated addresses or CIDR ranges that may reach the app's host name (for example your office or VPN, `10.0.0.0/8,203.0.113.7`); the proxy refuses everyone else with `403`. The proxy filters on the address a connection comes from. Behind another load balancer, or where Docker forwards the published port through its own gateway (Docker Desktop, rootless Docker), every client arrives with that one address, so filter there instead.

**Search engines and link previews.** The page arrives with its title, description, canonical address, Open Graph and Twitter tags, schema.org data and its content as plain HTML, so it reads the same without JavaScript. The site's `robots.txt` allows it and names its `sitemap.xml`. The app's own pages ask not to be indexed, except `/trust/<workspace>`, whose canonical address is the site when the site serves that workspace. A Trust Center with no settings and nothing published asks not to be indexed. Document downloads ask not to be indexed: search results lead to the page.

**Without the bundled proxy.** Set these on the app and route the site's host name to the app's site listener yourself (a cloud load balancer with its managed certificate works the same way):

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN` | The site's origin, for example `https://trust.example.com`. HTTPS, or HTTP on a loopback host; it must differ from the app's origin. |
| `OPEN_COMPLIANCE_TRUST_CENTER_WORKSPACE` | The workspace whose Trust Center the site serves. Default `default`. |
| `OPEN_COMPLIANCE_TRUST_CENTER_BIND` | The site listener's `ip:port`, for example `0.0.0.0:3001`. Without it, the site's origin only sets the canonical address and the address shown under **Trust Center**. |

A listener or workspace without an origin, an invalid origin and a site with the public demo stop the server at startup. When you take the site down, also remove its DNS record, so the name does not point at an address someone else may get.

### Optional container resource limits

Compose runs `app`, `db`, and `proxy` without container memory or process limits by default. Leaving a variable unset or empty keeps that limit off (unlimited). Set any of the deployment variables below to apply a Docker `mem_limit` or `pids_limit` to that service; `app` mounts `/tmp` on a disk-backed Compose volume (`app-tmp`) rather than RAM `tmpfs` so staged migration uploads use disk space instead of container memory.

| Setting | What it bounds | Default |
| --- | --- | --- |
| `OPEN_COMPLIANCE_APP_MEM_LIMIT` | Memory limit (`mem_limit`) for the `app` service | Off (unlimited) |
| `OPEN_COMPLIANCE_APP_PIDS_LIMIT` | Process and thread limit (`pids_limit`) for the `app` service | Off (unlimited) |
| `OPEN_COMPLIANCE_DB_MEM_LIMIT` | Memory limit (`mem_limit`) for the `db` service | Off (unlimited) |
| `OPEN_COMPLIANCE_DB_PIDS_LIMIT` | Process and thread limit (`pids_limit`) for the `db` service | Off (unlimited) |
| `OPEN_COMPLIANCE_PROXY_MEM_LIMIT` | Memory limit (`mem_limit`) for the `proxy` service (`compose.https.yaml`) | Off (unlimited) |
| `OPEN_COMPLIANCE_PROXY_PIDS_LIMIT` | Process and thread limit (`pids_limit`) for the `proxy` service (`compose.https.yaml`) | Off (unlimited) |

### Run the change approval example

The example runs the same versioned approval check used by the GitHub connector. It uses a dedicated Compose project and database volume, local sign-in, and bundled synthetic snapshots. It starts without a GitHub App or identity provider.

```sh
docker compose -p open-compliance-approval-example \
  -f compose.yaml -f compose.approval-example.yaml up --build -d
```

The example stores its documents in the private evidence directory on its own volume (`approval-example-evidence`). Started outside Compose with `APPROVAL_EXAMPLE=true` and without `OPEN_COMPLIANCE_EVIDENCE_DIRECTORY`, it creates `open-compliance/evidence` under the working directory, readable only by the app user, and uses it on every later start, so start it from the same directory every time. `archive-evidence`, `restore-evidence`, `verify-recovery` and `check-deployment` find the same directory when `APPROVAL_EXAMPLE=true` is set for them and they run from that directory. If the directory cannot be used, the error names its full path.

Open [the example on port 3002](http://127.0.0.1:3002/). The sign-in page lists the synthetic example roster, one member per role. Choose a role to enter the workspace as that member. The account area shows the member's name; the roster names are synthetic:

- **Operator**, Priya Shah (`example-operator`) opens on Overview. Choose Evidence in the navigation to inspect the three synthetic records. Pull request #101 passes because the independent approval covers the final commit. #102 fails because the approval covers an older commit. #103 has insufficient evidence because the dismissal history is missing. The evidence view and its downloads label these records as synthetic. The workspace runs a small synthetic program: SOC 2 is active with the starter controls adopted, the change approval control holds the three records and three program scope entries, and Program scope, Risk register, Policies and Applicability each have entries. Evidence > Documents holds a synthetic access review register, pinned to the access review control. My work starts with an overdue access review and an evidence request due on the example's first day, which is overdue from the next day.
- **Reviewer**, Daniel Okafor (`example-reviewer`) opens on Audit engagements with an engagement that pins the three records, dispositions on #101 and #103, and a follow-up on #102 that the operator has answered.
- **Tester**, Lena Fischer (`example-tester`) opens on External findings with an assigned synthetic finding and its original report.
- **Participant**, Marco Alvarez (`example-participant`) opens on Assigned policies with a published policy awaiting acknowledgement.

Use **Switch role** in the account area at the bottom of the sidebar to change role. Each switch ends the current session, starts a session for the chosen roster member and is recorded in Activity. The switch can enter only these four members. It exists only when `APPROVAL_EXAMPLE=true`, which refuses to start with OIDC or other provider settings, and `check-deployment` reports such a deployment as not ready for production.

The four roster members belong to the example: Members shows them without actions, and the API refuses to change their role, reissue their code or deactivate them (409 `example_roster_member`). Members you add yourself can be changed and removed as usual. Each start restores the roster's names and roles and leaves the members you added or removed as they are. The example content is created once, through the same routes the workspace uses, with dates counted from the day the example first started; later starts add nothing. An example you already used keeps your work: a framework you activated, controls you adopted or revised, a report you recorded or a follow-up you resolved stay as they are, and the rest of the program is added around them.

The example does not check which address it listens on inside the container, and anyone who can reach its port can enter as the operator. The compose file publishes the port on 127.0.0.1 only; keep it that way and never publish the example port on another interface.

To sign in with an access code instead, issue one inside the container:

```sh
docker compose -p open-compliance-approval-example \
  -f compose.yaml -f compose.approval-example.yaml exec -T app \
  open-compliance-api issue-access approval-example owner operator
```

Run `scripts/test-approval-example.sh` to verify the example, including all four roles, in Chromium and WebKit with a fresh Docker database.

### Verify an evidence bundle offline

Open a captured check and choose **Download verification bundle**. The tar file contains a versioned manifest, the normalized capture, and the recorded check. The manifest holds SHA-256 digests for both evidence files, capture timestamps, and source scope. When the capture is linked to a date-window run, the manifest includes its earliest recorded window and coverage status.

Build the verifier image on the second installation while package registries are reachable. Run the verification with networking disabled and the bundle mounted read-only.

```sh
docker build -t open-compliance-verifier .
docker run --rm --network none --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$(pwd)/evidence-bundle.tar,target=/bundle.tar,readonly" \
  open-compliance-verifier verify-bundle /bundle.tar
```

The verifier checks the files and reruns the recorded rule version. It reports the recorded and recomputed outcomes, including Insufficient evidence for valid captures with incomplete coverage. Use a trusted delivery channel when exporter identity matters.

Run `scripts/test-portable-evidence.sh` for the synthetic end-to-end verification in Docker.

### Verify an audit handoff package offline

Open an audit engagement and choose **Export handoff**. The panel exports a ZIP package and lists every earlier export with who made it, when, the engagement's state at the time, the manifest digest and the package file size. The package holds:

- `manifest.json`: the format version, the signing public key and its fingerprint, the export time, the exporter, the engagement's state, the statement that the package is not a certification decision or an audit opinion, each section with whether it is included, not selected or not available yet, and the size and SHA-256 of every other file.
- `manifest.sig`: the Ed25519 signature over the exact bytes of `manifest.json`.
- `handoff.json`: the engagement, its audit team, the selected evidence as pinned, every disposition and follow-up, and the Statement of Applicability when one is selected.
- `documents/`: the bytes of each pinned document version.

Each workspace signs with its own key. Set `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` to a file holding the server encryption secret: 32 random bytes encoded as text, for example the output of `openssl rand -base64 32`. The file is read as text, so a raw binary file is refused, and it must hold at least 32 characters, the output length of SHA-256. Make it readable only by the user the app runs as (for example mode `0400`); the server does not refuse wider permissions at start, because container secret mounts often default to wider modes. With Docker Compose, set it to the file's host path and add `compose.encryption-secret.yaml`, which mounts the file read-only as a Compose secret. Each use of the secret derives its own key with HKDF-SHA256 and its own info string; for handoff signing that AES-256-GCM key encrypts the private signing keys stored in PostgreSQL, and for Google Workspace another encrypts the refresh token that scheduled collection uses (see the [connector setup guide](docs/connector-setup.md#consent-and-the-encrypted-refresh-token)). Without the secret no package is exported (`409 handoff_signing_not_configured`). Back the file up with the database: a key encrypted under a lost or changed secret cannot sign (`409 handoff_signing_key_unreadable`) until an operator creates a new one. Rotating the secret itself needs a step that re-encrypts what it protects, which is not built yet. The server creates a workspace's first key with its first export; an operator rotates the key under **Setup check**, retired keys stay listed so earlier packages still verify, and Activity records each rotation. The package is not encrypted, so send it over a channel you trust.

Give the auditor the fingerprint by a channel other than the package. They verify the package with no database and no network:

```sh
docker run --rm --network none --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$(pwd)/open-compliance-audit-handoff.zip,target=/package.zip,readonly" \
  open-compliance-verifier verify-handoff /package.zip --fingerprint "FINGERPRINT"
```

The verifier checks the signature, that the fingerprint matches, and the size and digest of every file, and names any file that is missing, changed or not in the manifest. It accepts only the exact ZIP layout the exporter writes, including ZIP64 records for large packages, so a package with hidden entries, comments or file attributes that other ZIP tools could extract or act on does not verify. Control characters from the package are printed escaped. It exits with `0` when the package is verified and `1` when it is not. Without `--fingerprint` it still checks the package is intact, but says that its origin was not checked.

## Evidence access

The first administrator comes from the setup link (see [Run locally](#run-locally)). In preview mode, an administrator adds people under **Settings > Members** and sends each the invitation link the app shows once. The link carries a single-use sign-in code after `#`, so the code never reaches server logs; it lasts seven days until the person first signs in, and a new link for someone who has signed in before lasts 15 minutes. On the deployment host, an operator can also issue a 15-minute, single-use sign-in code. A session lasts up to eight hours. Switching authentication modes invalidates earlier preview sessions and unused codes. Send links and codes through a private channel. When server email is configured (the `OPEN_COMPLIANCE_SMTP_*` settings), the link dialog also offers to email the link to the person's contact email; the server sends it at once and keeps neither the link nor a delivery record.

```sh
docker compose exec -T app open-compliance-api issue-access default owner operator
docker compose exec -T app open-compliance-api issue-access default external-reviewer reviewer CHECK_ID
docker compose exec -T app open-compliance-api revoke-access default external-reviewer
```

The server audits reads and exports and checks workspace and reviewer permissions on each request. Open evidence views recheck the session every 15 seconds and when the tab returns to focus. An operator can see their workspace's checks. A reviewer can see and export only specifically shared checks. Use the `tester` role for an external tester who can work with assigned findings through the API. Earlier evidence is migrated to the protected `default` workspace when the schema upgrades.

Omit `CHECK_ID` when provisioning a reviewer for an audit engagement. Assign the reviewer and select the evidence through the audit engagements API.

An engagement has an audit team of one or more reviewers, one of them the lead. The team sees the engagement only after the operator releases it, and only from its first to its last access date (UTC, both included). Access to an engagement ends after its last access date, when it is completed or revoked, or when the operator removes the reviewer; a reviewer with no engagement left is told why at sign-in. Completion also locks the team until the operator reopens the engagement. Extending the access window and reopening each record a reason, which Activity shows.

Set `OPEN_COMPLIANCE_AUDIT_ACCESS_MAX_DAYS` to the longest access window the server accepts, as a whole number of days greater than zero, counting the first and the last day. When it is unset, the operator chooses any last access date. A longer window or extension is refused with `422 access_window_too_long`. An invalid value stops the server at startup.

Reissuing a code replaces unused codes for that membership. Revocation removes its sessions, codes, reviewer grants, active finding assignments, and engagement access. Dated reports and their recorded authors remain in history.

Compose defaults to an HTTP loopback origin. Set `OPEN_COMPLIANCE_ORIGIN` to the exact browser-facing origin when using a different local hostname, the Vite dev server, or an HTTPS reverse proxy. Operator-issued codes are available in preview mode. An unset authentication mode selects preview only for an HTTP loopback origin and a database that has never used OIDC. Set `OPEN_COMPLIANCE_AUTH_MODE=preview` to opt in to codes on an HTTPS private preview. HTTPS origins use a Secure session cookie. Keep bundled PostgreSQL credentials confined to the internal Compose `backend` network and supply a unique `OPEN_COMPLIANCE_POSTGRES_PASSWORD` (or use `compose.external-postgres.yaml`). Only `compose.approval-example.yaml` embeds a local synthetic password.

Run `scripts/test-evidence-access.sh` to verify both roles in Chromium and WebKit against a fresh, isolated Docker database with synthetic records.

## My work

Every member opens **My work** from the navigation to see only the work assigned to them, grouped as overdue, due soon, upcoming, waiting for you and no due date. Operators see control reviews they own, evidence requests and remediation tasks assigned to them and the expired exceptions they own that Overview also lists. Reviewers see their audit engagements and the exception proposals waiting for their decision, listed by how long they have waited and never as overdue. Testers see their findings and participants the policies they have to acknowledge. Overdue means the same as on the program Overview, measured against the database clock. A group shows 30 items and a **Show more** button for the rest.

Set `OPEN_COMPLIANCE_DUE_SOON_DAYS` to a whole number of days greater than zero to show dated work that falls within that many days under **Due soon**. When it is unset, dated work that is not overdue is listed as upcoming. An invalid value stops the server at startup and fails `check-deployment`.

## Vendor register

Operators keep vendors under **Vendors**: tier, approval, reviews of exact evidence document versions and certificates, findings linked to risks, a subprocessor list and offboarding with history. Overdue and due-soon vendor reviews and expiring or expired certificates appear in Needs attention. Reviewers read only the vendors selected in their audit engagement. [Vendor register](docs/vendor-register.md)

## Starter controls

Operators open **Add starter controls** from the empty Controls page, the Frameworks screen or a framework's requirements to create controls from the shipped starter library, mapped to the frameworks they choose, or to import their own control list as CSV or JSON. The flow has four steps: frameworks (any chosen framework that is not active yet is activated after a confirmation), controls, one owner for the set, and a review that shows how many requirements of each framework now have a control and ends on the Controls list. A link with `starter=` (`frameworks`, `controls`, `owner` or `review`) opens the flow on that step on arrival; the flow itself changes no address. The server validates the shipped library at startup and refuses to start when it is invalid. When a framework is activated after adoption, the same drawer offers the library entries not adopted yet and, for controls already adopted, the new framework's mappings as an update the operator applies as a new revision.

Set `OPEN_COMPLIANCE_CONTROL_IMPORT_MAX_BYTES` to the largest control list import request the server accepts, as a whole number of bytes greater than zero. When it is unset, imports up to 2 MiB (2097152 bytes) are accepted. Larger requests are refused with `413` and nothing is created. An invalid value stops the server at startup.

## Notifications

The server can tell people about work that needs them without opening the app: each member gets one email a day listing their overdue work, and the work due within `OPEN_COMPLIANCE_DUE_SOON_DAYS` (only overdue work when that is unset), by the same rule as **My work**. Operators are told once for each alert scheduled GitHub collection raises when it stays incomplete for `OPEN_COMPLIANCE_COLLECTION_INCOMPLETE_RUNS_ALERT` runs in a row; the next alert comes only after a complete run. Alerts raised before a channel was first set up are listed as not sent on that channel rather than arriving as a backlog. Messages carry titles, due dates and a link into the app, which still requires sign-in. They never contain evidence, document references, digests or secrets. Deactivated members receive nothing, and members without a contact email are listed as suppressed.

With neither server settings nor workspace destinations configured, nothing is sent and the app works as before. Administrators see how each channel and destination is doing, inspect delivery details, filter the log by status or channel, send test messages, and manually retry failed deliveries under **Notifications**. Reviewers, testers and participants cannot open it.

When `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` is set, workspace administrators can also manage workspace-scoped destinations through `/api/notifications/destinations` — Slack Incoming Webhooks (Block Kit with a plain-text fallback, paced to at most one request per second per destination), Microsoft Teams Workflows (Adaptive Card v1.4; retired `*.webhook.office.com` Office 365 Connectors are rejected), and signed custom HTTPS webhooks — and override workspace reminder defaults (`PUT /api/notifications/settings`). Destination URLs and custom webhook signing secrets are sealed at rest and never returned by `GET` endpoints (which show only redacted host hints). Workspace alerts deliver once per enabled subscribed destination, never once per member.

| Setting | Effect |
| --- | --- |
| `OPEN_COMPLIANCE_SMTP_HOST`, `OPEN_COMPLIANCE_SMTP_PORT` | SMTP relay for email. Setting any SMTP value requires host, port, security and sender |
| `OPEN_COMPLIANCE_SMTP_SECURITY` | `tls` (TLS from the first byte), `starttls` (required upgrade) or `none` (only without credentials, for a relay on a private network). TLS uses rustls with the bundled web PKI roots |
| `OPEN_COMPLIANCE_SMTP_FROM` | Sender, such as `Open Compliance <compliance@example.com>` |
| `OPEN_COMPLIANCE_SMTP_USERNAME`, `OPEN_COMPLIANCE_SMTP_PASSWORD_FILE` | Optional credentials; the password is read from the file |
| `OPEN_COMPLIANCE_WEBHOOK_URL` | HTTPS endpoint that receives every message as JSON (plain HTTP only on a loopback address) |
| `OPEN_COMPLIANCE_WEBHOOK_SECRET_FILE` | File holding the signing secret, at least 32 bytes: RFC 2104 advises an HMAC key no shorter than the hash output, which is 32 bytes for SHA-256 |
| `OPEN_COMPLIANCE_NOTIFY_DIGEST_HOUR_UTC` | UTC hour (0–23) from which each day's digest is sent. Default `7` |
| `OPEN_COMPLIANCE_NOTIFY_MAX_ATTEMPTS` | Attempts per message before it is recorded as failed. Default `3` |
| `OPEN_COMPLIANCE_NOTIFY_RETRY_SECONDS` | Wait before the first retry; each later retry waits that long times the attempts made. Default `300` |

Each SMTP or HTTP attempt, from connecting through TLS to the last reply, times out after 10 seconds, the same limit as other outbound requests. Redirects are never followed, outbound addresses are validated against public IP rules at save and send time, and unreachable or failing relays and endpoints are retried up to the attempt limit and then shown as failed while other messages keep going out and the rest of the app is unaffected. Delivery is at least once: automatic retries and crash recovery (when the server stops between sending a message and recording the outcome) resend the same delivery with the original `deliveryId` (`X-Open-Compliance-Delivery`), so receivers can deduplicate those by delivery ID. By contrast, an administrator's manual retry queues a new delivery with a new `deliveryId`, and the webhook payload does not include `retriedFromDeliveryId`, so receivers must not rely on delivery-ID deduplication to suppress manual retries. An invalid setting stops the server at startup and fails `check-deployment`.

Custom workspace webhooks and the server-level `OPEN_COMPLIANCE_WEBHOOK_URL` webhook both send `POST` requests with a JSON body containing `"version": 1`, `event` (`work_digest`, `collection_incomplete`, `policy_acknowledgement_reminder` or `test`), `category` (`work_digest`, `connector_health`, `due_reminders` or `test`), `workspaceId`, `deliveryId`, `recipientMemberId` (`null` for workspace-wide alerts and destination tests), `title`, `summary` and `link`, plus event-specific fields: `items` and `more` for `work_digest`; `runs` and `raisedAt` for `collection_incomplete`; `policyId`, `policyTitle`, `revision`, `dueOn`, `overdue` and `assignmentId` for `policy_acknowledgement_reminder`.

Every signed webhook request carries four headers:
- `X-Open-Compliance-Timestamp`: Unix timestamp in seconds taken when that delivery attempt is sent;
- `X-Open-Compliance-Signature`: `v1=<hex>`, the lowercase hexadecimal HMAC-SHA256 over `<timestamp>.<body>` computed with the destination's `whsec_` signing secret (or `OPEN_COMPLIANCE_WEBHOOK_SECRET_FILE` for the server webhook);
- `X-Open-Compliance-Delivery`: the delivery ID (matching `deliveryId` in the JSON payload);
- `X-Open-Compliance-Event`: the event name (matching `event` in the JSON payload).

To verify a webhook delivery and guard against replays, receivers should:
1. Parse `X-Open-Compliance-Timestamp` and reject timestamps outside a tolerance window chosen by the receiver (both stale and far-future timestamps).
2. Recompute `v1=<hex>` as HMAC-SHA256 over `<timestamp>.<raw request body>` using the configured signing secret and compare it against `X-Open-Compliance-Signature` in constant time.
3. Deduplicate automatic retries and crash-recovery replays by `X-Open-Compliance-Delivery` (also in the JSON body as `deliveryId`). Manual retries triggered by an administrator arrive with a new delivery ID (and no `retriedFromDeliveryId` in the webhook payload), so delivery-ID deduplication does not suppress them.

Workspace custom webhook signing secrets (`whsec_…`) are returned once on creation (`POST /api/notifications/destinations`) and once on rotation (`POST /api/notifications/destinations/{id}/rotate-secret`). Secret rotation uses immediate cutover with no dual-signature overlap window: every delivery sent after rotation is signed exclusively with the new secret, so update the receiver's verification secret as soon as rotation completes.

## Shared sign-in with OIDC

Use a confidential OpenID Connect client with S256 PKCE. Keycloak is the self-hosted reference. Register the exact browser-facing callback `<OPEN_COMPLIANCE_ORIGIN>/api/oidc/callback` and configure an authentication flow that verifies MFA and emits the required ACR value.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_AUTH_MODE` | Set to `oidc` explicitly when using shared sign-in |
| `OPEN_COMPLIANCE_ORIGIN` | The app's HTTPS origin on a shared deployment |
| `OPEN_COMPLIANCE_OIDC_ISSUER` | The exact OIDC issuer advertised by the provider |
| `OPEN_COMPLIANCE_OIDC_CLIENT_ID` | The provider's confidential client ID |
| `OPEN_COMPLIANCE_OIDC_CLIENT_SECRET` or `OPEN_COMPLIANCE_OIDC_CLIENT_SECRET_FILE` | The server-only client secret or a mounted file containing it |
| `OPEN_COMPLIANCE_OIDC_REQUIRED_ACR` | The exact ACR value emitted by the approved MFA flow |
| `OPEN_COMPLIANCE_OIDC_ALLOW_LOOPBACK_HTTP` | Set to `true` for an isolated local fixture with an HTTP loopback issuer and app |

Start or recreate the app after setting these values. Startup requires all provider settings in OIDC mode. Restart after changing provider metadata or signing keys. Changing the issuer, client ID, or required ACR retires existing app sessions. Returning to an earlier configuration still requires users to sign in again. A Docker deployment needs an issuer URL reachable from both the browser and the app container. Keep the demonstration stack separate from the identity provider configuration. [OIDC and Keycloak decision](docs/decisions/0002-authentication.md)

The usual way in is an invitation. An administrator adds the person in **Members** and sends the invitation link; their first sign-in through the provider links that account to the member and ends the invitation. When someone signs in without the link, their account is linked only if the provider marks its email as verified and that email is the contact email of exactly one invited member, so check the contact email before you invite, above all with a provider shared by many organizations. An account that is already linked never moves to another member.

An operator can also grant access to the exact immutable subject from the configured issuer. Use the provider's administrator view to identify the subject. For a default Keycloak realm this is the user's ID.

```sh
docker compose exec -T app open-compliance-api link-oidc-identity default owner PROVIDER_SUBJECT operator
docker compose exec -T app open-compliance-api link-oidc-identity default reviewer PROVIDER_SUBJECT reviewer CHECK_ID
docker compose exec -T app open-compliance-api link-oidc-identity default external-tester TESTER_SUBJECT tester
```

OIDC mode accepts only sessions established through the configured issuer and assurance policy. Sign out ends the Open Compliance session. The identity provider controls reauthentication at its own end. Workspace membership and evidence grants remain in Open Compliance. The existing `revoke-access` command removes workspace access and its linked identity, grants, and sessions. [Keycloak OIDC endpoints](https://www.keycloak.org/securing-apps/oidc-layers) · [Keycloak authentication flows](https://www.keycloak.org/docs/latest/server_admin/)

For a disposable local Keycloak and PostgreSQL regression, build both app bundles and run the opt-in browser test:

```sh
cargo build --locked --workspace
pnpm --dir apps/web build
python3 scripts/test-oidc.py
```

## API tokens

A script or internal tool reads the workspace through the versioned API under `/api/v1` with an API token instead of a session. A member with workspace administration creates tokens under **API tokens**: each has a name, one or more scopes and a required expiry date, and is listed with when it was last used until it is revoked. The token's value is shown once, when it is created, and cannot be shown again; the server keeps only its public start and a keyed SHA-256 digest of its secret part. Send it as a bearer token:

```sh
curl -H "Authorization: Bearer $OPEN_COMPLIANCE_API_TOKEN" http://127.0.0.1:3000/api/v1/status
```

The `read_status` scope reads `GET /api/v1/status`: how many of the workspace's checks passed, failed or lack evidence, and when the latest was checked. A token reaches only the routes its scopes name, and no route that takes a session. A missing, unknown, expired or revoked token is refused with `401` and a scope the token lacks with `403 scope_not_granted`. Activity records each token's creation, use, refusal and revocation under its name, never its value.

Set `OPEN_COMPLIANCE_API_TOKEN_DEFAULT_DAYS` to the expiry the create form starts with, in days from today (30 when unset), and `OPEN_COMPLIANCE_API_TOKEN_MAX_DAYS` to the latest expiry a new token may have (366 when unset); a later one is refused with `422 expiry_too_late`. A token stops working at the start of its expiry date, UTC. Set `OPEN_COMPLIANCE_API_TOKEN_REQUESTS_PER_MINUTE` to how many requests one token may make in a minute (60 when unset); past it the token is refused with `429 rate_limited` and a `Retry-After` header. Each is a whole number from 1 to 2147483647, the default no greater than the maximum, and the maximum short enough that today plus its days falls on or before 9999-12-31, the last date the API can write; any other value stops the server at startup. A revoked or expired token's refusals count in a minute of their own, so its first refusal is always recorded.

### Custom rules and pushed results

A custom rule covers a check no connector makes, such as a backup restore test. A member who manages the program defines it on **Tests** with an identifier, what it checks, when it passes, when it fails and how many hours may pass between results. A token with the `push_results` scope names the custom rules it reports for, and sends each result to that rule:

```sh
curl -X POST -H "Authorization: Bearer $OPEN_COMPLIANCE_API_TOKEN" -H "Idempotency-Key: restore-2026-12-06-orders" \
  -H "Content-Type: application/json" http://127.0.0.1:3000/api/v1/custom-rules/backups.restore-tested/results \
  -d '{"subject":"orders-db","observedAt":"2026-12-06T04:00:00Z","outcome":"passed","coverage":{"state":"complete"},
       "observations":[{"label":"Restore","detail":"Restored 48 tables and read every one back."}]}'
```

The result is stored as a check labelled self-reported with the token's name. Only `"coverage": {"state": "complete"}` keeps the reported outcome; `{"state": "incomplete", "reason": "…"}` keeps a failure and turns anything else into insufficient evidence, and a result with no coverage statement is insufficient evidence. The same `Idempotency-Key` from the same token stores one result: a repeat answers `200` with it, and a different body under that key `409 idempotency_key_reused`. A coverage statement with any other member, an observation time outside the years 1 to 9999 and a request with more than one `Idempotency-Key` are refused with `400`. A rule outside the token's scope, or a path that names no rule, is refused with `403 scope_not_granted`, and a push token reads no status, evidence or record. A rule with no result within its interval shows as not reported. **Tests** lists custom rules from `GET /api/test-catalog/custom-rules`, a page at a time, with how many subjects' latest results passed, failed, lacked evidence or did not apply.

### Evidence files uploaded through a token

A token with the `upload_evidence` scope names the controls and the evidence requests it uploads files to, and sends the file's bytes to one of them:

```sh
curl -X POST -H "Authorization: Bearer $OPEN_COMPLIANCE_API_TOKEN" -H "Idempotency-Key: access-review-2026-12" \
  -H "Content-Type: application/pdf" --data-binary @access-review.pdf \
  "http://127.0.0.1:3000/api/v1/evidence-requests/42/files?title=Access%20review&classification=internal&fileName=access-review.pdf&sha256=sha256:$(shasum -a 256 access-review.pdf | cut -d' ' -f1)&evidenceOn=2026-12-01"
```

The file goes through the document library's own checks: the same allow-listed types, size limit, file name rules and declared SHA-256. A token acts only within its creator's current rights: its creator can scope it only to controls and evidence requests they may upload to in the browser, and if the creator is deactivated or loses those rights (or the control or request is reassigned away), the token stops working with the same `401 api_token_invalid` as an unknown token. It is stored as a document under the token's creator and names the token, and every screen that shows it says it came through the API token. A file sent to `/api/v1/controls/{controlId}/files` is pinned to the control's current revision; one sent to `/api/v1/evidence-requests/{evidenceRequestId}/files` is submitted to the request for review, with `coversFrom` and `coversTo` when the request names no period of its own, and a request that is not waiting for a submission is refused with `409 evidence_request_already_submitted`. The same `Idempotency-Key` from the same token stores one file: a repeat answers `200` with it, and a different upload under that key `409 idempotency_key_reused`. A control or request outside the token's scope is refused with `403 scope_not_granted`, and an upload token reads no status, evidence or record. Activity records the upload, the pin and the submission under the token's name.

## Connector credentials

See the [self-hosted connector setup guide](docs/connector-setup.md) for bring-your-own Google credentials and optional Doppler injection. Google Workspace collects on a schedule from an operator's one-time consent: Open Compliance keeps an encrypted refresh token, never the token in clear, and disconnecting revokes it at Google.

The GitHub connector collects the repositories an operator selects in the app, not a configured one. `OPEN_COMPLIANCE_GITHUB_REPOSITORY` is read only to upgrade a deployment that collected one repository: the first verification or scheduled job selects that repository by its ID, and collection no longer reads the variable after that. See [Select repositories](docs/connector-setup.md#select-repositories).

To get a first GitHub check and a first Google Workspace run from a fresh clone, follow [First result from a clean install](docs/connector-setup.md#first-result-from-a-clean-install). `compose.github.yaml` mounts the GitHub App's private key, `compose.google-workspace.yaml` the Google OAuth client secret and `compose.encryption-secret.yaml` the server encryption secret, each read-only as a Compose secret.

Set `OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES` to a whole number of bytes greater than zero to bound every HTTP connector response body (and OIDC provider responses) with one deployment-wide limit. When unset, nothing changes (readers with a built-in limit keep it and uncapped readers stay uncapped). When set, it replaces built-in reader limits; invalid values stop startup, and an oversized response ends only that read as incomplete with a reason stating that the response was larger than the deployment allows. See [Connector response size limit](docs/connector-setup.md#connector-response-size-limit).

## Built with

The interface is built on [Astryx](https://github.com/meta/astryx), an open-source design system by Meta Open Source, through `@astryxdesign/core` and `@astryxdesign/theme-neutral`. Astryx is MIT licensed, and its license text ships with the app at `/licenses/astryx.txt`. Its documentation is at [astryx.atmeta.com/storybook](https://astryx.atmeta.com/storybook/). Open Compliance has one design language of its own on top of it; [DESIGN.md](DESIGN.md) is the guide. The same credit is in the app under `About` in the account area.

## License

Open Compliance is licensed under the [Apache License 2.0](LICENSE). The app serves the same text at `/licenses/open-compliance.txt` and names the license under `About`.

## Support the project

Open Compliance is free to self-host. If it saves your team time, you can support its development through [GitHub Sponsors](https://github.com/sponsors/1lker) with the **Sponsor** button at the top of the repository. Starring the repository, reporting bugs and contributing code help too.

## Contribute

Read [CONTRIBUTING.md](CONTRIBUTING.md) first: every commit is signed off under the [Developer Certificate of Origin](CONTRIBUTING.md#developer-certificate-of-origin), every pull request needs green checks and an approving review from a [code owner](.github/CODEOWNERS), and security problems go to the private [vulnerability report](SECURITY.md). Everyone follows the [Code of Conduct](CODE_OF_CONDUCT.md).

See the [runtime decision](docs/decisions/0001-runtime.md), [domain terms](CONTEXT.md), [design language](DESIGN.md), and [connector and check plan](docs/connector-and-check-plan.md). Use the Rust version in `rust-toolchain.toml`, Node.js 22.13 or newer, and pnpm 11.25.

```sh
pnpm --dir apps/web install --frozen-lockfile
pnpm --dir apps/web dev
cargo test --locked --workspace
pnpm --dir apps/web build
pnpm --dir apps/web lint
```

`lint` refuses a new CSS import outside `apps/web/src/ui` and a new inline `style`; DESIGN.md explains why. The checks workflow runs it too; run it before opening a pull request.

If `pnpm --dir apps/web ...` from the repository root fails with `ERR_PNPM_BAD_PM_VERSION` when Corepack's global pnpm differs from `apps/web/package.json`'s `pnpm@11.25.0`, run commands from inside `apps/web` (`cd apps/web && pnpm ...`).

Start Compose before developing against the API. Vite proxies `/api` to port 3000 by default. Set `OPEN_COMPLIANCE_API_URL` when using another local port.

Run the local web suite in desktop Chromium (`chromium-1440`) during day-to-day work:

```sh
pnpm --dir apps/web exec playwright install chromium
pnpm --dir apps/web test
```

`pnpm --dir apps/web test` runs every spec in `chromium-1440` by default (`workers: 2`); pass a spec path to run one spec on the default project (for example `pnpm --dir apps/web test tests/evidence.spec.ts`). Mobile-only (`< 640px` or `< 1024px`) and Docker-only specs skip in `chromium-1440` as expected. Pass `--project=<name>` to run another project instead of the default (for example `pnpm --dir apps/web test --project=chromium-360 tests/evidence.spec.ts`; `webkit-*` projects require installing WebKit first as shown below).

Run the full six-project browser matrix (Chromium and WebKit at 360, 768, and 1440 CSS px, running each test only in the projects where its behaviour can differ) before opening a pull request or after layout and browser changes:

```sh
pnpm --dir apps/web exec playwright install chromium webkit
pnpm --dir apps/web test:matrix
```

To include real evidence from the demo stack on port 3001, run `OPEN_COMPLIANCE_BASE_URL=http://127.0.0.1:3001 OPEN_COMPLIANCE_DEMO=1 pnpm --dir apps/web test:matrix` (or `test` for desktop Chromium only).

The specs count every network read, and the Vite dev server runs each effect twice under React Strict Mode, so they only pass against a production build, which is what Compose serves in CI. `pnpm --dir apps/web test` and `test:matrix` build and preview it for you. To run against your own port, preview the build and point the tests at it:

```sh
pnpm --dir apps/web exec vite build
pnpm --dir apps/web exec vite preview --host 127.0.0.1 --port 4780 --strictPort &
OPEN_COMPLIANCE_BASE_URL=http://127.0.0.1:4780 pnpm --dir apps/web test
```

For Rust tests, `cargo test --locked --workspace` runs the non-database unit suite without PostgreSQL, and `scripts/test-database.sh <admin-database-url> [prefix]` runs the database-backed suite against an existing PostgreSQL server (`psql` and a role with `CREATEDB`). On laptops with limited CPU or RAM, cap build and test concurrency (and use `CARGO_BUILD_JOBS=1` on memory-constrained laptops, because compiling the workspace test binary alone peaks around 8 GiB RAM):

```sh
CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 cargo test --locked --workspace
CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 scripts/test-database.sh postgres://user:password@127.0.0.1:5432/postgres oc_test
```

### Windows

- **Web (`apps/web`):** `install`, `dev`, `build`, `lint`, `test`, and `test:matrix` run natively on Windows (PowerShell, Command Prompt, or Git Bash) with Node.js 22.13+ and pnpm 11.25. In PowerShell, set environment variables before calling pnpm:

  ```powershell
  $env:OPEN_COMPLIANCE_BASE_URL = "http://127.0.0.1:3001"
  $env:OPEN_COMPLIANCE_DEMO = "1"
  pnpm --dir apps/web test:matrix
  Remove-Item Env:OPEN_COMPLIANCE_BASE_URL, Env:OPEN_COMPLIANCE_DEMO
  ```

  Run Python helper scripts with `python3` (or `py -3`), for example `python3 scripts/playwright-matrix-check.py BEFORE.json AFTER.json`.
- **Docker Compose:** `docker compose up --build -d` works with Docker Desktop because images build and run in Linux containers.
- **Rust API, database tests, and `scripts/*.sh`:** Run these inside **WSL2** (with Docker Desktop or local PostgreSQL) using a checkout stored on the WSL2 Linux filesystem rather than `/mnt/c` to avoid CRLF shell failures and slow cross-OS builds. The API uses Unix file and process descriptors (`std::os::unix` and `rustix`), and the helper scripts under `scripts/` assume POSIX `sh`. Set `memory=12GB` to `16GB` in `%UserProfile%\.wslconfig` for cold Rust workspace builds alongside the `CARGO_BUILD_JOBS` and `RUST_TEST_THREADS` settings above.

### CI budget

The checks workflow runs on every pull request and every push to `main` while the repository is public. While it is private the full run is opt-in, to save Actions minutes: run the checks locally on drafts and start a hosted run by hand for a specific review or release decision. [GitHub workflow dispatch](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)

Standard GitHub-hosted runners are free for public repositories. For private work, evaluate OCI Always Free only if we need another machine. Verify capacity, idle reclamation, architecture support for Chromium and WebKit, and storage or network costs before adopting it. A self-hosted runner should run trusted jobs in an isolated environment without production secrets. [GitHub Actions billing](https://docs.github.com/en/actions/concepts/billing-and-usage) · [GitHub runner security](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/add-runners) · [OCI Always Free resources](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)

After changing the Rust API contract, regenerate and commit both artifacts.

```sh
cargo run --quiet --locked -p open-compliance-api -- --print-openapi > apps/web/openapi.json
pnpm --dir apps/web generate:api
```
