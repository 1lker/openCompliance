# Self-hosting

Everything you need to run Open Compliance on your own server: local and demo installs, deployment checks, external PostgreSQL, HTTPS, the Trust Center on its own address and optional settings. To try role-by-role sign-in with synthetic data, see the [change approval example](approval-example.md).

Choose [where to keep the server encryption secret](server-encryption.md) and plan [offline rotation and recovery](encryption-rotation.md).

## Install on a cloud

Google Cloud, AWS and Oracle Cloud each have a one-step install that creates a server with HTTPS, a separate data disk and nightly backups to a bucket. You enter where to install, a domain and an email. See [deploy/cloud](../deploy/cloud/README.md). To run the published image with Compose on your own server, add `-f compose.image.yaml` to the commands below and drop `--build`. `OPEN_COMPLIANCE_VERSION` chooses the image tag: `latest` (the default) is the newest release, `main` follows the main branch, and a release such as `1.2.3` stays on that release. `OPEN_COMPLIANCE_IMAGE` names another image, for example your own build. [Keep Open Compliance up to date](updates.md) explains the tags and how to update automatically.

## Run locally

Install Docker Engine 28 or newer with Compose, and run:

```sh
scripts/setup.sh
docker compose up -d --wait
```

[`scripts/setup.sh`](install.md#start-a-local-server) saves a unique password for the bundled PostgreSQL service (`compose.yaml` ships no default password), the release and the Compose files in `.env`, and makes the server encryption secret, so uploads and saved connector credentials work. Commands that name files with `-f` do not read the list in `.env`: name every file your server uses, or add the new one to `COMPOSE_FILE` in `.env` and leave `-f` out. The app, the database and the HTTPS proxy start again after a crash or a reboot unless you stopped them.

Open [http://127.0.0.1:3000](http://127.0.0.1:3000). The app and API share one port. Compose publishes it on loopback and keeps PostgreSQL on the internal `backend` network. Set `OPEN_COMPLIANCE_PORT` in `.env` to use a different host port. A database password of your own needs URL-safe characters, such as those of `openssl rand -hex 24`.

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

The demo serves only its synthetic workspace. Run it with the provider settings unset. It answers only on a loopback address unless you set `PUBLIC_DEMO_HOSTED=true` and an HTTPS `APP_ORIGIN`, for a demo that others reach over the internet; without `DEMO_DATA` or over plain HTTP the server refuses to start. Its startup leaves stored authentication policy intact. Regular workspaces require a session to read or export evidence. PostgreSQL data persists in the Compose volume across restarts. Use `docker compose down` to stop the stack and keep the volume.

When moving or renaming an existing checkout, reuse its Compose project name with `docker compose -p <existing-project-name>` for every command. Get the name from `docker compose ls` while the stack is running. This keeps the existing PostgreSQL volume attached.

See [Backup, restore, and upgrade](workspace-recovery.md) to take a snapshot of the bundled PostgreSQL database and verify it in a separate Compose installation.

## Deployment mode

Leave `OPEN_COMPLIANCE_DEPLOYMENT_MODE` unset for `single`. Existing installations need no change. In this mode leave `OPEN_COMPLIANCE_WORKSPACE_SIGNUP` unset, including when you want the default invitation policy.

For a shared installation set `OPEN_COMPLIANCE_DEPLOYMENT_MODE=multi`. Generate a separate random key with at least 32 bytes of entropy, for example with `openssl rand -hex 32`. Mount the file read-only, readable only by the API process, and set `OPEN_COMPLIANCE_PLATFORM_KEY_FILE` to its path inside the container. In Compose add the mount in an override file. The server accepts 32 to 256 printable ASCII characters without spaces, with an optional trailing newline. Never put the key itself in an environment variable or client configuration. Restart after replacing the file. There is no overlap between keys. Coordinate the restart with the backend credential change.

Shared installations disable demo and example data, the first setup link and implicit workspace creation by access commands. Workspace administrators cannot read, save or switch installation-wide connector settings in the app. They can connect [1Password](connectors/1password-setup.md), [Anthropic](connectors/anthropic-setup.md), [Auth0](connectors/auth0-setup.md), [BambooHR](connectors/bamboohr-setup.md), [Clerk](connectors/clerk-setup.md), [Cloudflare](connectors/cloudflare-setup.md), [Confluence](connectors/confluence-setup.md), [Datadog](connectors/datadog-setup.md), [Deel](connectors/deel-setup.md), [DigitalOcean](connectors/digitalocean-setup.md), [Doppler](connectors/doppler-setup.md), [Hetzner](connectors/hetzner-setup.md), [HiBob](connectors/hibob-setup.md), [JumpCloud](connectors/jumpcloud-setup.md), [Kandji (Iru)](connectors/kandji-iru-setup.md), [KnowBe4](connectors/knowbe4-setup.md), [MongoDB Atlas](connectors/mongodb-atlas-setup.md), [Netlify](connectors/netlify-setup.md), [Notion](connectors/notion-setup.md), [OpenAI](connectors/openai-setup.md), [Personio](connectors/personio-setup.md), [PostHog](connectors/posthog-setup.md), [Render](connectors/render-setup.md), [Rippling](connectors/rippling-setup.md), [Sentry](connectors/sentry-setup.md), [Snowflake](connectors/snowflake-setup.md), [Sophos Central](connectors/sophos-central-setup.md), [Supabase](connectors/supabase-setup.md), [Tailscale](connectors/tailscale-setup.md), [Terraform](connectors/terraform-setup.md), [Vercel](connectors/vercel-setup.md) and [Zendesk](connectors/zendesk-setup.md) with an account of their own, which needs the [server encryption secret](server-encryption.md). Other connectors that need a credential are not available yet. They can see the installation status without the confirming member’s ID. Only the server operator can confirm the installation identity with the `confirm-instance` command. Sign-in links identify the workspace. For identity sign-in without an invitation, give members their workspace ID.

Before starting in `multi`, remove [installation-wide connector settings](multi-workspace-connectors.md), including Prowler and task sync, and leave `OPEN_COMPLIANCE_TRUST_CENTER_WORKSPACE` and `OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN` unset. Omit the separate Trust Center site overlay, which sets both. `OPEN_COMPLIANCE_TRUST_CENTER_BIND` alone is allowed: it serves [each workspace’s Trust Center on its own address](#each-workspaces-own-address-on-a-shared-installation). Even one nonempty setting stops startup and the error names the setting. `check-deployment` reports the same name in `blockedSetting` without the value. Turning a connector off does not clear its settings. If the database already contains installation-wide connector settings, keep that installation in `single` and use a fresh database for shared hosting until workspace migration is available.

In `multi`, `OPEN_COMPLIANCE_WORKSPACE_SIGNUP` defaults to `invite`. The `approval` and `open` settings both require [outgoing email](notifications.md). Use the [platform API](api.md#platform-api) to provision companies. For public [company sign-up](api.md#company-sign-up), link to `/signup` on the app origin. Choose `approval` for operator review or `open` for automatic creation after email verification. Run `check-deployment` before starting. It reports `deploymentMode`, `workspaceSignup` and `deploymentValid`. An invalid setting, missing or invalid required key, or missing required SMTP configuration fails the check and stops startup.

Public sign-up allows 200 confirmation email attempts per rolling hour across the installation. Set `OPEN_COMPLIANCE_SIGNUP_CONFIRMATION_EMAILS_PER_HOUR` to a positive whole number on all API servers to change it. See [company sign-up limits](api.md#company-sign-up).

## Check deployment settings and migrations

With PostgreSQL running, run the check using the app image and the same Compose project and configuration you plan to start.

```sh
docker compose run --rm --no-deps app check-deployment
```

The command prints one JSON object containing only status labels. `databaseRole` appears only when the app has [more rights in the database](#rights-of-the-app-in-the-bundled-database) than it needs; it does not fail the check. It exits 0 when the local settings pass and the application's migrations are current. Exit 1 includes a database state of `unavailable`, `empty`, `pending`, or `incompatible` if the migration ledger cannot be read, has no app schema, has a matching applied prefix, or conflicts with this binary. The check reads the ledger in a read-only transaction. It runs before migrations and seeding.

Origin, sign-in, and optional connector settings use the same local validators as startup. On a current database, implicit preview sign-in and the approval example also check the saved authentication policy. The example requires a database that has never used shared sign-in. The evidence store check validates its directory configuration. Provider discovery, live connection verification, artifact reference checks, and validation of every database object are outside this check unless you add `--live`.

### Prove sign-in, connectors and HTTPS before go-live

```sh
docker compose run --rm --no-deps app check-deployment --live
```

`--live` prints the same object as the offline check, unchanged, followed by a `live` object with one entry per probe: identity provider discovery and key set, the required assurance level (ACR) against the provider's advertised values, GitHub App token and repository visibility, Google OAuth client, TLS certificate validity and expiry for `APP_ORIGIN`, evidence directory writability and free space, the [nightly backup](workspace-recovery.md#back-up-every-night) if you turned it on, database clock skew, a database role with more rights than the app needs, whether an operator can sign in, and whether each enabled connector's workspace exists. Each probe reports `ok`, `warning`, `failed` or `skipped` with a stable `code` and a `hint` that says how to fix it. No probe prints a key, client secret or token. A probe for something you have not enabled is `skipped`. The command exits 1 when the offline check is not ready or any probe `failed`, which includes a nightly backup that is overdue; a `warning`, such as a single failed try of the backup, does not fail it.

The probes call the real identity provider, GitHub, Google and the public origin, so run them from the host that will serve users. Signed-in operators see the same results in the browser under **Setup check**.

Three limits are yours to set. Without a value the probe reports the measured value for information and does not fail on it.

| Setting | Effect when set |
| --- | --- |
| `OPEN_COMPLIANCE_PREFLIGHT_TLS_WARNING_DAYS` | Certificates that expire within this many days are a `warning` |
| `OPEN_COMPLIANCE_PREFLIGHT_CLOCK_SKEW_SECONDS` | A database clock further than this from the app host's clock is `failed` |
| `OPEN_COMPLIANCE_PREFLIGHT_MIN_FREE_MEBIBYTES` | Less free space than this on the evidence volume is `failed` |

The container image also reports its health: `open-compliance-api healthcheck` reads `/api/health` on the port in `APP_BIND`, and Docker runs it as the image's health check.

Run `verify-recovery` on an isolated restore before opening it to users. It checks private artifact bytes and confirms that sign-in state was excluded. [Recovery verification](workspace-recovery.md#verify-an-isolated-restore)

## Use external PostgreSQL

Store the provider's PostgreSQL connection URL on the Docker host as a single line in a private file. The app container runs as UID/GID `10001`. Give that identity read access to the file and restrict access to it on the host. For a server outside a private local network, use `sslmode=verify-full` in the URL and the hostname on the server certificate. If the provider requires a custom CA, mount it read-only in the app container and supply its container path with `sslrootcert`.

```sh
export OPEN_COMPLIANCE_DATABASE_URL_FILE=/secure/open-compliance/postgres-url
docker compose -p open-compliance-external -f compose.yaml -f deploy/compose/external-postgres.yaml up --build -d
docker compose -p open-compliance-external -f compose.yaml -f deploy/compose/external-postgres.yaml \
  run --rm --no-deps app check-deployment
```

A new external database reports `empty` until the app applies its first migrations. Run the deployment check before starting against an existing database.

The overlay mounts the URL as a read-only Compose secret and leaves the bundled database inactive. Run it under a separate Compose project. The external host must be reachable from the app container. Behind PgBouncer, set `ignore_startup_parameters = extra_float_digits` in its configuration, because the app always sends that parameter when it connects. For direct binary or custom container deployments, configure exactly one of `DATABASE_URL` and `DATABASE_URL_FILE`. `scripts/workspace-recovery.sh` supports external PostgreSQL major versions 15, 16, 17, and 18 via `deploy/compose/external-postgres.yaml` or `--database-url-file`, alongside your provider's own backup tooling. [Recovery procedures](workspace-recovery.md)

## Database connections

Each server process opens PostgreSQL connections as requests need them and closes the ones that stay idle. How many it opens at most depends on the machine:

- 5 for each processor core it may use. In a container with a processor limit, that limit counts.
- One for every 190 MB of the machine's memory, also in a container, because the bundled PostgreSQL runs on the same machine and uses 50 MB or more for each connection.
- Never more than 20, and never fewer than 5.

A server with 2 cores and 2 GB opens up to 10, and one with 4 cores and 4 GB up to 20. At startup the server also reads how many connections PostgreSQL admits for its role and database, and opens at most half of them, but at least 5 when the database admits that many. The log then says how many it uses.

Set `OPEN_COMPLIANCE_DATABASE_MAX_CONNECTIONS` to a whole number of at least 5 to choose the number yourself. Any other value stops startup, and `check-deployment` reports it as `databaseConnections: invalid`. The server keeps your number even when PostgreSQL admits fewer, and logs a warning.

A request waits about 8 seconds for its connections; a few that need a further one can wait longer. One that gets none answers `503` with `{"error":"server_busy"}` and a `Retry-After` header. The app repeats a read once by itself. A PostgreSQL that refuses connections gives the same answer, so check first that it runs. Then look at its log:

- It says `too many clients already` or `too many connections`: **lower** the setting. PostgreSQL refuses connections the server still expects to open, and a higher number makes that worse.
- It says neither: raise the setting. A server with few processor cores gains little from more than the default, because the queries then wait for each other. More connections also need more memory for PostgreSQL. In our trial with 2 cores, 2 GB and no swap, 20 connections ran the server out of memory when 100 people used it at once; 10 did not. If PostgreSQL runs on another machine with memory to spare, a higher number is safe there.

The bundled PostgreSQL accepts 100 connections, which leaves room for backups and commands. A shared or managed database has a limit of its own, which can be far lower on a small plan, and other applications use part of it without the server knowing. Keep this sum below the database's `max_connections`:

- the setting, for every server process that uses the database, and twice during an update that starts the new server before the old one stops
- about 5 for backups, `docker compose run` commands and your own tools
- what other applications on the same database use

With PgBouncer in between, count against its pool size instead. The metrics `open_compliance_db_pool_connections` and `open_compliance_db_pool_max_connections` show how much is in use ([Operations](operations.md)).

## Rights of the app in the bundled database

On a new install with Docker Compose, the cloud templates or the Helm trial, the app signs in to PostgreSQL as `portable`. That role owns the app's database and may create databases, which the [copy before an update](workspace-recovery.md#undo-an-update) needs. It is no superuser: it can't read files on the database server, change other roles or run programs there. The superuser, `postgres`, has no password and signs in only inside the database container:

```sh
docker compose exec db psql -U postgres -d portable
```

An install made with 0.3.1 or earlier keeps `portable` as superuser, also after updates, and works as before. **Setup check** under **Settings > Server health** and `check-deployment --live` say so, and `sudo opencompliance update` does at its end. To change that, [take a backup](workspace-recovery.md#take-a-backup) and run this in the folder of the install:

```sh
docker compose stop app
scripts/restrict-database-role.sh
docker compose up -d --wait
```

It takes seconds, and data, password and settings stay the same. If it is interrupted, run it again before you start the app, which may not start until then. On a cloud install, run the same from `/opt/opencompliance/src` with `sudo opencompliance compose stop app`, `sudo scripts/restrict-database-role.sh` and `sudo opencompliance compose up -d --wait`. For an existing Helm trial, restore a backup into a new release instead.

Updates, backups and restores work the same afterwards. To go back, for example because a tool of your own needs the old rights, give them back; the app need not stop:

```sh
docker compose exec db psql -U postgres -d portable -c 'ALTER ROLE portable SUPERUSER'
```

Running the script again takes them away once more.

With a PostgreSQL of your own, let the app sign in with an ordinary role that owns its database, and that may create databases if you want the copy before an update. The same checks warn when that role is a superuser or may create other roles.

## Run shared deployments over HTTPS

Keep a proxy in front of the app: don't publish the app's own port to other machines. The limits for each visitor rely on the address the proxy passes on.

### Automatic certificate

On a server the internet reaches, the proxy can get its certificate from [Let's Encrypt](https://letsencrypt.org) and renew it by itself. It is free and asks for no email address. The proxy registers the server at Let's Encrypt and accepts the [Subscriber Agreement](https://letsencrypt.org/repository/) for you, so read it before the first start.

1. Point a DNS record for the host name, such as `compliance.example.com`, at the server.
2. Let the internet reach ports 80 and 443. Let's Encrypt checks the host name on port 80, at the first start and at every renewal, so keep it open. Everything else that comes in there moves on to HTTPS. If a router sends the internet's port 80 to another port of this machine, name that one with `OPEN_COMPLIANCE_HTTP_PORT` in `.env`, and `OPEN_COMPLIANCE_HTTPS_PORT` for 443.
3. Run the setup with the host name, for a new server or for one it set up before, and start the server:

   ```sh
   scripts/setup.sh --https compliance.example.com
   docker compose up -d --wait
   ```

The setup adds `compose.auto-https.yaml`, the host name and `OPEN_COMPLIANCE_AUTH_MODE=preview` (invitation links, passwords and passkeys) to `.env`. For [shared sign-in](sign-in-and-access.md#shared-sign-in-with-oidc), change that line to `oidc` and add its settings. The proxy is the one described below, and it counts as healthy only once it has a certificate.

**Moving a server that has records** to a new address does two things. The server takes itself for a [restored copy](workspace-recovery.md#restore-without-duplicate-collection) and pauses connectors, schedules and email until you confirm that it is the same one:

```sh
docker compose exec -T app open-compliance-api confirm-instance production
```

And passkeys belong to the address they were added at, so members sign in another way once and add them again.

**If the certificate does not come**, `docker compose logs proxy` names the reason, mostly a DNS record that leads elsewhere or a closed port 80. The proxy tries again after about 1, 10 and 100 minutes, then less often. Once the cause is fixed, `docker compose restart proxy` tries at once. Let's Encrypt limits how often one name may fail in an hour. To try your setup without counting against that, set `OPEN_COMPLIANCE_ACME_DIRECTORY=https://acme-staging-v02.api.letsencrypt.org/directory`: browsers do not trust its certificates. Remove the line and run `docker compose up -d` for the real one. The same setting takes the ACME address of another issuer that lets any server register and that the proxy's system certificates trust.

**A server the internet does not reach**, in an office network or behind a VPN, uses a certificate of your own, for example from your company's certificate authority or one your DNS provider's tool renews. Both files are PEM; the proxy runs as user 101, which must be able to read them:

```sh
scripts/setup.sh --https compliance.example.com \
  --certificate /secure/open-compliance/fullchain.pem --key /secure/open-compliance/privkey.pem
```

You renew that certificate, and recreate the proxy afterwards with `docker compose up -d --force-recreate proxy`. A server without a host name stays at `http://127.0.0.1:3000`; reach it from other machines over an SSH tunnel.

`open-compliance-api check-deployment --live` and **Setup check** in the app show when the certificate ends. A failed renewal is reported only in the proxy's log, and the container stays "healthy", so look there now and then: with fewer than 14 days left, `docker compose logs proxy` names what stops the renewal. The certificate and its key are in the volume `certificates`. They are not part of a backup, because a new server gets its own.

### Your own certificate

Use the HTTPS Compose reference to publish a non-root TLS proxy (UID/GID `101`, `nginx`) on the `frontend` network while keeping the app off host ports and PostgreSQL isolated on the internal `backend` network. Supply the certificate chain and its matching unencrypted private key as PEM files. Keep the key outside the checkout, restrict host access to it, and give UID/GID `101` read access. Compose mounts both files read-only.

Use a dedicated HTTPS hostname. The proxy sends a one-year HSTS policy for that hostname; the app sends `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`.

Configure [shared sign-in](sign-in-and-access.md#shared-sign-in-with-oidc) and register the exact callback for the public origin. For the settings below, that callback is `https://compliance.example.com/api/oidc/callback`.

Set `OPEN_COMPLIANCE_AUTH_MODE` before the first start: `oidc` with shared sign-in, or `preview` for invitation links and sign-in codes. Behind HTTPS the server does not choose one by itself. Keep the settings in `.env`, so every later command and terminal has them:

```sh
umask 077
grep -qs '^OPEN_COMPLIANCE_POSTGRES_PASSWORD=.' .env \
  || echo "OPEN_COMPLIANCE_POSTGRES_PASSWORD=$(openssl rand -hex 24)" >> .env
cat >> .env <<'EOF'
OPEN_COMPLIANCE_AUTH_MODE=oidc
OPEN_COMPLIANCE_HTTPS_AUTHORITY=compliance.example.com
OPEN_COMPLIANCE_HTTPS_BIND=0.0.0.0
OPEN_COMPLIANCE_HTTPS_PORT=443
OPEN_COMPLIANCE_TLS_CERT_FILE=/secure/open-compliance/fullchain.pem
OPEN_COMPLIANCE_TLS_KEY_FILE=/secure/open-compliance/privkey.pem
EOF
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml up --build -d
```

These commands start a new server from source. To move a server you installed with `scripts/setup.sh` to HTTPS and keep its data, run the script again with `--https`, as [Automatic certificate](#automatic-certificate) shows, also for a certificate of your own. The app then answers only at the new address, and keeps connectors and email paused until you confirm that it is the same server.

For document uploads and connector credentials saved in the app, also add `-f compose.evidence-store.yaml -f compose.encryption-secret.yaml`, here and in every later command for this server, with the [server encryption secret](server-encryption.md) in place first.

Set the authority to the ASCII hostname or canonical IPv4 address clients use. Supply only the host and, when needed, a port from 1 to 65535. Include a non-default port in the public callback. The overlay derives the app origin from this authority and serves only HTTPS on the published address and port. With this file you supply and renew the certificate. Recreate the proxy after replacing its certificate or key.

To use [external PostgreSQL](#use-external-postgresql) with this ingress, apply its overlay before the HTTPS overlay. Set its URL file as documented above and use the same Compose options for maintenance commands.

```sh
docker compose -p open-compliance-shared -f compose.yaml -f deploy/compose/external-postgres.yaml \
  -f compose.https.yaml up --build -d
```

### Verify hybrid TLS key exchange

The bundled nginx proxy leaves `ssl_ecdh_curve` unset for both the app and the Trust Center. This keeps the [OpenSSL 3.5 default groups](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/), including `X25519MLKEM768`, which combines X25519 and ML-KEM-768 in TLS 1.3. TLS 1.2 remains available.

If you terminate TLS at a Helm ingress controller, your own reverse proxy or a CDN, enable TLS 1.3 and prefer `X25519MLKEM768` in the endpoint's supported groups. Keep fallback groups for older clients. With nginx and OpenSSL 3.5 or later, leave `ssl_ecdh_curve` at its default (`auto`). If the CDN also connects to your origin over TLS, configure and check that connection separately.

`open-compliance-api check-deployment --live` checks the origin certificate and reports the negotiated group in `live.tlsKeyExchange.group`. A non-hybrid group gives a warning without failing the check. To test a specific group, use OpenSSL 3.5 or later to check each public hostname, substituting the actual host and port:

```sh
host=app.example.com
openssl s_client -connect "$host:443" -servername "$host" -verify_hostname "$host" \
  -verify_return_error -tls1_3 -groups X25519MLKEM768 -brief </dev/null
```

Look for `Verification: OK` and `Negotiated TLS1.3 group: X25519MLKEM768`. Repeat without `-groups X25519MLKEM768` to see what the endpoint selects with the client's default offer. If only the forced offer selects the hybrid group, check the group preferences at the TLS endpoint.

## Publish the Trust Center on its own address

A workspace's Trust Center can have its own host name, for example `trust.example.com`, next to the app's. The app then serves it on a separate listener that answers only the published Trust Center page, its document downloads, the web app's assets, `robots.txt`, `sitemap.xml`, the two icon addresses and `trust-entries.js`, the script that [lists the published documents on another site](trust-center.md#list-published-documents-on-another-site). Sign-in, sessions and every other API route do not exist there, so the site can be public while the app is not.

**On a server installed from [deploy/cloud](../deploy/cloud/README.md)** an administrator chooses the address in the app, under **Trust Center → Branding and domain → Custom domain**: type any address on a domain you control, publish the two DNS records the app shows, and press **Check DNS**. Within a few minutes the server gets a Let's Encrypt certificate for the address and serves the page there. Nobody signs in to the server, and nothing restarts but the proxy. The same row shows how the certificate request went. Changing the address there moves the site; removing it takes the site down.

**With Docker Compose**, point a DNS record for the site's host name at the proxy, get a certificate for that name the way you get the app's, and add the overlay to the HTTPS deployment above:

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

**Search engines and link previews.** The page arrives with its title, description, canonical address, Open Graph and Twitter tags, schema.org data and its content as plain HTML, so it reads the same without JavaScript. Once the workspace has a logo, a link preview and a phone's home screen show a square picture made from it, and the browser tab shows the workspace's favicon or an icon made from the logo; the site's `/favicon.ico` and `/apple-touch-icon.png` lead to the same files. Without a logo a preview has no picture. The site's `robots.txt` allows it and names its `sitemap.xml`. The app's own pages ask not to be indexed, except `/trust/<workspace>` (a link that ends in a slash moves to it), whose canonical address is the site when the site serves that workspace. The app's `robots.txt` also lets crawlers read the page's own data, which the page fetches when it loads. A Trust Center has public content when a document is published now or its subprocessor list is switched on and shows at least one subprocessor that is in use; saved settings alone, or a switched-on list with nothing to show, are not content. One without public content asks not to be indexed, and the sitemaps leave it out, so the page and the sitemaps never disagree. Document downloads ask not to be indexed: search results lead to the page.

**Without the bundled proxy.** Set these on the app and route the site's host name to the app's site listener yourself (a cloud load balancer with its managed certificate works the same way):

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN` | The site's origin, for example `https://trust.example.com`. HTTPS, or HTTP on a loopback host; it must differ from the app's origin. |
| `OPEN_COMPLIANCE_TRUST_CENTER_WORKSPACE` | The workspace whose Trust Center the site serves. Default `default`. |
| `OPEN_COMPLIANCE_TRUST_CENTER_BIND` | The site listener's `ip:port`, for example `0.0.0.0:3001`. Without it, the site's origin only sets the canonical address and the address shown under **Trust Center**. |

Set the listener without an origin to let an administrator choose the address in the app instead: the listener then serves the domain verified under **Trust Center → Branding and domain → Custom domain**, and changes with it without a restart. Routing that name to the listener and its certificate stay yours.

### Each workspace's own address on a shared installation

With `OPEN_COMPLIANCE_DEPLOYMENT_MODE=multi`, set only `OPEN_COMPLIANCE_TRUST_CENTER_BIND`. Each workspace's administrator chooses an address under **Trust Center → Branding and domain → Custom domain** and proves it with the DNS records the app shows. The listener then reads the host name of each request and serves the Trust Center of the workspace that proved it, with its downloads and access links. An address belongs to one workspace at a time, and a change applies without a restart.

Every other host name gets `404` on every path, as does a request that names none. The listener never falls back to a workspace, so point your load balancer's health check at the app's own listener instead.

Your proxy has two jobs here:

- Pass the visitor's host name on unchanged in the `Host` header. The listener does not read `X-Forwarded-Host`.
- Hold a certificate for each address, and route it to the listener. The app does not request certificates for them.

### Startup checks and removal

A workspace without an origin, an invalid origin and a site with the public demo stop the server at startup. When you take the site down, also remove its DNS record, so the name does not point at an address someone else may get.

## Optional container resource limits

Compose runs `app`, `db`, and `proxy` without container memory or process limits by default. Leaving a variable unset or empty keeps that limit off (unlimited). Set any of the deployment variables below to apply a Docker `mem_limit` or `pids_limit` to that service; `app` mounts `/tmp` on a disk-backed Compose volume (`app-tmp`) rather than RAM `tmpfs` so staged migration uploads use disk space instead of container memory.

| Setting | What it bounds | Default |
| --- | --- | --- |
| `OPEN_COMPLIANCE_APP_MEM_LIMIT` | Memory limit (`mem_limit`) for the `app` service | Off (unlimited) |
| `OPEN_COMPLIANCE_APP_PIDS_LIMIT` | Process and thread limit (`pids_limit`) for the `app` service | Off (unlimited) |
| `OPEN_COMPLIANCE_DB_MEM_LIMIT` | Memory limit (`mem_limit`) for the `db` service | Off (unlimited) |
| `OPEN_COMPLIANCE_DB_PIDS_LIMIT` | Process and thread limit (`pids_limit`) for the `db` service | Off (unlimited) |
| `OPEN_COMPLIANCE_PROXY_MEM_LIMIT` | Memory limit (`mem_limit`) for the `proxy` service (`compose.https.yaml`) | Off (unlimited) |
| `OPEN_COMPLIANCE_PROXY_PIDS_LIMIT` | Process and thread limit (`pids_limit`) for the `proxy` service (`compose.https.yaml`) | Off (unlimited) |

At startup the server raises its soft limit of open files to 65,536, or to the hard limit where that is lower, and logs `Open files allowed` with the limit in force. To allow it fewer, lower the hard limit, for example with `ulimits.nofile` in a Compose override.

## Workspace settings

### My work

Every member opens **My work** from the navigation to see only the work assigned to them, grouped as overdue, due soon, upcoming, waiting for you and no due date. Members see the records they own as those come due, such as controls, policies, risk treatment actions, vendors and obligations, and the evidence requests and tasks assigned to them. They also see the decisions waiting for them, such as submitted evidence, changes, risk and vulnerability acceptances, and policies to publish. A record whose owner left or cannot open it goes to the members who can act on it. The owner of an incident follow-up or a risk treatment action completes it there, whatever their permissions, and reads only that action. Reviewers see their audit engagements and the exception proposals waiting for their decision, listed by how long they have waited and never as overdue. Testers see their findings and participants the policies they have to acknowledge. Overdue means the same as on **Home**, measured against the database clock. A group shows 30 items and a **Show more** button for the rest.

An administrator chooses how many days ahead count as **Due soon** under **Reminders** on **Settings > Notifications**. The choice applies to every page and to the daily digest. `OPEN_COMPLIANCE_DUE_SOON_DAYS`, a whole number of days greater than zero, is the starting value of a workspace that has not saved these settings. Saving it empty turns **Due soon** off. Without either, dated work that is not overdue is listed as upcoming. Audit requests (7 days), incident exercises, obligations and AI systems (30 days) are the exception: when the days are saved empty or not set at all, they still count as due soon that many days ahead. An invalid value stops the server at startup and fails `check-deployment`.

### Periods

Under **Periods** on **Settings > Workspace**, an administrator chooses how many days a failed check, a review finding or a nonconformity may stay open for each severity (30 for critical and high, 90 for medium and 180 for low until changed), how early the end of a document published on the Trust Center is announced, and the longest auditor access and API token life. A new choice applies from then on: dates already set stay.

### Features

An administrator takes what the workspace does not use off its team's menu under **Settings → Features**: **Vulnerabilities**, **Governance**, **Changes**, **Internal audits and corrective actions** (with management reviews), **Privacy**, **SOC 2 documents**, **Security questionnaires**, **External findings** and **Trust Center**. Everything is in the menu until then. The pages of a feature that is not still open from a link and say so, its records, scheduled jobs and notices stay, and it can be shown in the menu again at any time. **Activity** names who changed which feature. External reviewers and testers keep every feature in their menu, because it holds what was shared with them. An audit engagement and its package name the features that are not in the team's menu.

Each switch names the active frameworks that use the feature and its open work, and taking one that has either off the menu asks first. Three features stay in the menu while they hold work that no other screen lists: the Trust Center while its page is public or an access request waits, Security questionnaires while one is open or visitors may upload one on the Trust Center, and SOC 2 documents while a draft waits for its approval.

### Starter controls

Operators open **Add starter controls** from the empty Controls page, the Frameworks screen or a framework's requirements to create controls from the shipped starter library, mapped to the frameworks they choose, or to import their own control list as CSV or JSON. The flow has four steps: frameworks (any chosen framework that is not active yet is activated after a confirmation), controls, one owner for the set, and a review that shows how many requirements of each framework now have a control and ends on the Controls list. A link with `starter=` (`frameworks`, `controls`, `owner` or `review`) opens the flow on that step on arrival; the flow itself changes no address. The server validates the shipped library at startup and refuses to start when it is invalid. When a framework is activated after adoption, the same drawer offers the library entries not adopted yet and, for controls already adopted, the new framework's mappings as an update the operator applies as a new revision.

Set `OPEN_COMPLIANCE_CONTROL_IMPORT_MAX_BYTES` to the largest control list import request the server accepts, as a whole number of bytes greater than zero. When it is unset, imports up to 2 MiB (2097152 bytes) are accepted. Larger requests are refused with `413` and nothing is created. An invalid value stops the server at startup.

### New release notice

Administrators see a row above **Settings** in the sidebar when a newer release is out, such as "0.7.1 is available", and the newest release with a link to its notes under **Help → About**. The server asks GitHub's public API for the newest release (`api.github.com/repos/1lker/openCompliance/releases/latest`) at most twice a day, and the request carries nothing about the installation: no identifier, no count and not its own version. Only a release build (`0.1.5`, not `main` or a local build) is compared. A shared installation (`multi`) and the public demo never ask.

Set `OPEN_COMPLIANCE_UPDATE_CHECK=off` on a server without internet access, or one that must not reach out, and the notice never shows. The server does not start with a value other than on or off. [Keep Open Compliance up to date](updates.md) explains how to update.

### What's new

**Help** in the account menu names the newest features and opens the changelog of the version that is running. The server serves both itself, so they also show without internet access. Outside auditors, testers and participants do not see them. **Documentation** opens the guides on secoa.ai.

### Vendors' public signals

The server reads the public signals of vendors' domains on its own, every day by default, and tells a vendor's owner what changed. For that it contacts the domains of the vendors in the register (public DNS and HTTPS) and asks the breach catalogue of [Have I Been Pwned](https://haveibeenpwned.com/) about each domain that has a public address. Only the vendor's domain name is sent to the catalogue, and nothing about the workspace is sent to either.

`OPEN_COMPLIANCE_VENDOR_SIGNAL_READS` sets how often:

| Value | What happens |
| --- | --- |
| unset or `daily` | Every listed domain is read once a day. |
| `weekly` | Every listed domain is read once a week. |
| `off` | The server reads nothing on its own. Use it on a closed network. A person can still press **Read again**, and recording a review still reads the vendor's domains. |

The server does not start with any other value. `OPEN_COMPLIANCE_VENDOR_BREACH_NOTICES=off` stops only the requests to the breach catalogue. [Reads on a schedule](vendor-register.md#reads-on-a-schedule) explains what is read and when a change is announced.

### Known exploited vulnerabilities

Once a day the server reads the whole [CISA catalogue of known exploited vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) from CISA's repository on GitHub (`raw.githubusercontent.com/cisagov/kev-data`) and compares it with the register in its own database. It reads the [EPSS scores](https://www.first.org/epss/) of all CVEs the same way, about 3 MB a day, from their publisher's repository on GitHub (`raw.githubusercontent.com/empiricalsec/epss_scores`). The requests name no vulnerability and carry nothing about the installation. The scores take about 40 MB in the database and 2 MB in a backup.

Set `OPEN_COMPLIANCE_EXPLOITED_LIST_READS=off` on a closed network. It stops both reads. The server then uses the list and the scores that came with its release, so updates bring newer ones: the list with each release, the scores about once a month. The server does not start with a value other than on or off.

### Send feedback

**Send feedback**, under **Help** in the account menu, opens a page on this project's GitHub repository: a bug report, a discussion for an idea or a question, or the private form for a security problem. The app posts nothing itself. The dialog shows what is filled in (the version, the page's address without any record, the browser and the language), which reaches GitHub in the link when the member opens it. The member completes the form and sends it from their own GitHub account. Bug reports and discussions are public, so only internal members are offered this; outside auditors, testers and participants are not.

`OPEN_COMPLIANCE_FEEDBACK` changes where it leads:

| Value | What happens |
| --- | --- |
| unset, `on` or `github` | Internal members can write to this project on GitHub. |
| `https://…` or `mailto:…` | The entry opens your own address, such as a help desk form, and every member sees it, outside auditors and employees included. Nothing is filled in. |
| `off` | The entry does not show. Use it where GitHub cannot be reached. |

The server does not start with any other value.

### Sign-in, provisioning and email

These are optional and set up after the server runs over HTTPS:

- [SAML single sign-on](saml.md) lets one workspace trust its own identity provider. A workspace administrator sets it up in **Settings → Workspace**; the server needs only its external HTTPS origin.
- [SCIM 2.0 provisioning](api.md#scim-20-provisioning) lets the identity provider create and deactivate members and map groups to access, with a token created in **Settings → SCIM provisioning**.
- [Outgoing email](notifications.md) sends digests, invitations, password reset links and Trust Center update emails. Without it, visitors can read Trust Center updates but cannot subscribe to them.
- [Languages](languages.md): each member picks an interface language, and a workspace administrator sets the default.

## Connector credentials

See the [self-hosted connector setup guide](connector-setup.md) for bring-your-own Google credentials and optional Doppler injection. Google Workspace collects on a schedule from an operator's one-time consent: Open Compliance keeps an encrypted refresh token, never the token in clear, and disconnecting revokes it at Google.

The GitHub connector collects the repositories an operator selects in the app, not a configured one. `OPEN_COMPLIANCE_GITHUB_REPOSITORY` is read only to upgrade a deployment that collected one repository: the first verification or scheduled job selects that repository by its ID, and collection no longer reads the variable after that. See [Select repositories](connectors/github-app-setup.md#select-repositories).

To get a first GitHub check and a first Google Workspace run from a fresh clone, follow [First result from a clean install](connector-setup.md#first-result-from-a-clean-install). `deploy/compose/github.yaml` mounts the GitHub App's private key, `deploy/compose/google-workspace.yaml` the Google OAuth client secret and `compose.encryption-secret.yaml` the server encryption secret, each read-only as a Compose secret.

Set `OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES` to a whole number of bytes greater than zero to bound every HTTP connector response body (and OIDC provider responses) with one deployment-wide limit. When unset, nothing changes (readers with a built-in limit keep it and uncapped readers stay uncapped). When set, it replaces built-in reader limits; invalid values stop startup, and an oversized response ends only that read as incomplete with a reason stating that the response was larger than the deployment allows. See [Connector response size limit](connector-setup.md#connector-response-size-limit).
