# Backup, restore, and upgrade

The PostgreSQL database holds checks, normalized evidence, collection history, workspace memberships, reviewer grants, identity links, access events, and migration history. It also holds audit engagements, their exact evidence selections, external report records, restore-drill records, and feedback. A backup preserves the authentication mode safeguards and excludes browser sessions, unused sign-in codes, unused identity invitations, and pending OIDC exchanges. Restored users sign in again, and invited members who had not yet signed in need a new invitation link.

Keep snapshots in private encrypted storage. They contain evidence and account metadata. Keep deployment credentials and the [server encryption secret](server-encryption.md) in separate protected storage. Record which secret version or envelope matches each backup. Without the same encryption secret on restore, sealed workspace handoff signing keys and stored connector credentials cannot be opened. Save any downloaded verification bundles separately if you use them outside the application.

`scripts/workspace-recovery.sh` supports:
- **Bundled Compose PostgreSQL** (`compose.yaml`, optionally with `compose.evidence-store.yaml`)
- **External PostgreSQL via Compose** (`compose.yaml` + `deploy/compose/external-postgres.yaml`, or an external `DATABASE_URL` / `DATABASE_URL_FILE`)
- **Direct external PostgreSQL** (`--database-url-file PATH`, optionally with `--evidence-dir PATH`, requiring `psql`, `pg_dump`, `pg_restore`, and Python 3 without Docker Compose)

## Supported external PostgreSQL major versions

PostgreSQL requires `pg_dump` to be the same or a newer major version than the server it backs up ([PostgreSQL `pg_dump` documentation](https://www.postgresql.org/docs/current/app-pgdump.html)). Before writing any backup files or modifying a restore target, `scripts/workspace-recovery.sh` reads `SHOW server_version_num` from the external server, selects a matching client, and refuses clearly if no compatible client is available.

- **Supported external PostgreSQL major versions (Compose Docker client):** **15, 16, 17, and 18** (all actively supported releases per the [PostgreSQL versioning policy](https://www.postgresql.org/support/versioning/)). In Compose external mode, the script runs the matching `postgres:<major>-alpine` client image (and mounts any `sslrootcert`, `sslcert`, or `sslkey` files configured on `services.app` read-only into that container).
- **Host PostgreSQL client (direct mode or loopback external hosts):** requires host `psql`, `pg_dump`, and `pg_restore` of the server's major version or newer.

## Take a backup

Run the helper on the deployment host with Python 3 and the same project, Compose files, and environment used to start the deployment. PostgreSQL takes a consistent snapshot while the app continues running. [PostgreSQL backup documentation](https://www.postgresql.org/docs/current/app-pgdump.html)

The examples name the Compose project and files. Replace them with your own: `docker compose ls` prints the
project (without `-p` it is the checkout's folder name in lower case) and the files it was started with. Name
every overlay the deployment uses, such as `compose.image.yaml`, `compose.evidence-store.yaml` and
`compose.encryption-secret.yaml`; the helper refuses a backup that leaves out the evidence volume.

### Back up every night

For a Docker Compose install with the bundled database. A [cloud install](../deploy/cloud/README.md) backs up to its bucket every night already.

Make an empty folder for the backups of this server alone, best on another disk or a mounted network share, and turn the backup on. It works for a new server and for one that runs already:

```sh
mkdir -p /mnt/backups/open-compliance
scripts/setup.sh --nightly-backup /mnt/backups/open-compliance
docker compose up -d --wait
```

The start builds a small image on your machine: the PostgreSQL image with Python added from Alpine Linux's package server, `dl-cdn.alpinelinux.org`, which the machine must reach for that. The first backup starts right away, then one every night at 02:30 UTC. A server that was off at that time makes it when it is back. `docker compose logs backup` shows each one.

- **What is in it.** Each backup is a folder named after its time, such as `20261225T023000Z`, with every record (`database.dump`), every uploaded document (`evidence.tar`), the `manifest` and a note on how to restore. It belongs to the owner of the backup folder and is not encrypted.
- **What is not in it.** The server's encryption secret, on purpose: whoever finds a backup should not find the secret beside it. Without the secret, saved connector credentials and signing keys cannot be opened after a restore. Keep a copy of `secrets/encryption-secret` and `.env` in your password manager. The other files `.env` names are not in it either, such as the key files of connectors, sign-in and email: keep copies of those too, or make new ones after a restore.
- **Which are kept.** The newest 14. An older one is removed only after a new backup has finished, so failing backups never use up the good ones. Nothing else in the folder is touched.
- **When it fails.** It tries again after 1, 5 and 15 minutes, then every hour. When no backup has finished for 28 hours, or for 4 hours after you turned it on, workspace administrators get a notice in the app, and by email if the server sends email. After a failed try it comes sooner: 25 hours after the last backup, or an hour after you turned it on. The time your last backup took is added to the 28 and the 25 hours, so a long backup is not called late every night. They get it again every week until a backup finishes. This also covers a backup container that does not run. **Setup check** in the app and `check-deployment --live` show when the last backup was made, and a failed try at once. On a [shared installation](self-hosting.md#deployment-mode) only the server's log says it.
- **When the disk is not mounted.** `setup.sh` leaves a file named `.open-compliance-backups` in the folder. Without it the backup fails instead of filling the server's own disk. The container does not see a disk you mount after it started: run `docker compose restart backup` then.
- **On a network share.** A Windows share or a USB disk without Linux rights decides itself who can read its files, and the log says so: let only the people who may see every record open it. An NFS server treats root as a stranger by default. Let its export map root to the owner of the folder (`root_squash,anonuid=…,anongid=…`), or the backup may not write there.

A folder on the same disk does not survive that disk. Use another one, or copy the folder elsewhere with a tool such as [restic](https://restic.net/), which also encrypts it.

To change the time or the number, add `OPEN_COMPLIANCE_BACKUP_TIME=04:00` (in UTC) or `OPEN_COMPLIANCE_BACKUP_KEEP=30` to `.env` and run `docker compose up -d --wait`. To move to another folder, move the old folder's contents there, also `.open-compliance-backups`, and change `OPEN_COMPLIANCE_BACKUP_DIRECTORY`. To stop, remove `:deploy/compose/nightly-backup.yaml` from `COMPOSE_FILE` and run `docker compose up -d --wait --remove-orphans`.

[Restore a backup](#restore-a-backup) works the same for these backups. Try it once before you need it. On the restored server, turn the nightly backup on again with a new empty folder: two servers never share one.

### Bundled Compose PostgreSQL

On a server set up with `scripts/setup.sh`, the settings are in `.env` and no options are needed:

```sh
scripts/workspace-recovery.sh backup /secure/backups/open-compliance/2026-12-07
```

Otherwise pass the deployment's `OPEN_COMPLIANCE_POSTGRES_PASSWORD` (via `.env` or the shell environment) and its files:

```sh
scripts/workspace-recovery.sh backup /secure/backups/open-compliance/2026-12-07 \
  -p open-compliance -f compose.yaml
```

### External PostgreSQL (Compose overlay)

```sh
OPEN_COMPLIANCE_DATABASE_URL_FILE=/secure/secrets/database_url \
  scripts/workspace-recovery.sh backup /secure/backups/open-compliance/2026-12-07 \
  -p open-compliance -f compose.yaml -f deploy/compose/external-postgres.yaml
```

### External PostgreSQL (direct without Compose)

```sh
scripts/workspace-recovery.sh backup /secure/backups/open-compliance/2026-12-07 \
  --database-url-file /secure/secrets/database_url
```

For separated private evidence storage in direct mode, add `--evidence-dir /var/lib/open-compliance/evidence`.

The scripts of 0.1.0 to 0.3.1 cannot restore such a backup into a Docker Compose install: they stop with "invalid evidence archive terminator" and write nothing. The backup is complete. Restore it with a newer `scripts/workspace-recovery.sh`, or with the same two options into a database you reach directly.

### Backup manifest and secret references

The helper creates a new directory containing `database.dump`, optional `evidence.tar`, and a JSON file named `manifest` (`open-compliance-postgres-v3`) containing:
- `format`: `open-compliance-postgres-v3`
- `storageMode`: `inline` or `external`
- `databaseDigest`: SHA-256 of `database.dump`
- `evidenceDigest`: SHA-256 of `evidence.tar` (when `storageMode` is `external`)
- `backupTakenAt`: UTC timestamp when the backup was taken
- `secretReferences`: list of secret reference **names** used by the deployment (environment secret names such as `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`, Compose secret declarations on `app` and `proxy`, and `connector_inventory.secret_reference` names). **No secret values are ever written to the manifest.** Keep the referenced secret files—especially the server encryption secret (`OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`)—with your backup secrets so they can be supplied on restore.

Legacy single-line v1 (`open-compliance-postgres-v1`) and v2 (`open-compliance-postgres-evidence-v2`) manifests remain accepted on restore.

### Keep normalized evidence on a separate volume

Add `-f compose.evidence-store.yaml` after your other Compose files when building and starting the app. New GitHub captures, every uploaded [evidence document](evidence-documents.md) version, external finding report files, and imported Prowler scan reports (`prowler_scan_imports.source_sha256`) use the private `evidence-data` volume. Existing captures remain readable from PostgreSQL. Before serving traffic, the app checks that the volume contains every artifact, document version, report file, and Prowler scan report referenced by the database, and `verify-recovery` runs the same check. Exports and downloads check access and verify the bytes against the stored digest.

Pass the same overlay to the backup helper. The snapshot contains `database.dump`, `evidence.tar`, and one manifest that binds their digests. Keep the three files together. The helper takes the database snapshot first, then archives the immutable artifacts and checks that every database reference is present.

### A backup stops after a file was deleted

On 0.1.5 and older, a backup of a server that keeps evidence on its own volume stops with "Private evidence
archive is missing a database-referenced object" once retention or an erasure has deleted an uploaded file.
`opencompliance update` takes a backup first, so the update stops too, and so does the nightly backup. The script of 0.2.0 leaves deleted files
out. Fetch only that script, then update.

On a cloud install:

```sh
sudo git -C /opt/opencompliance/src fetch --depth 1 origin tag v0.2.0
sudo git -C /opt/opencompliance/src checkout FETCH_HEAD -- scripts/workspace-recovery.sh
sudo opencompliance update 0.2.0
```

The update then reports the fetched script as "edited by hand" and puts it back as released. That is expected.

With Docker Compose and `compose.evidence-store.yaml`, run this in your copy of the repository, take the backup
as usual and then update:

```sh
git fetch --depth 1 origin tag v0.2.0
git checkout FETCH_HEAD -- scripts/workspace-recovery.sh
```

The new script reports the same error for a file that is missing although nothing deleted it. That is a real
problem: restore the file before you rely on a backup.

## Restore without duplicate collection

Every restored or cloned database starts with **collection paused** (`mode = unconfirmed`), recording the source backup timestamp (`restoredFromBackupAt`) and digest (`sourceBackupDigest`). While paused:
- Every background connector schedule, catch-up loop, evidence-schedule job, AI reading of new evidence, and notification delivery worker skips work and makes **zero provider requests**.
- Every interactive connector run, verification, capture, secret validation, AI draft or connection test, and live connector setup probe refuses or skips with `collection_paused` (`HTTP 409`) so a drill copy or unconfirmed restore cannot collect alongside production.
- The Trust Center approves no request on its own, also not one from an approved domain: it waits for a member. On a shared installation with [open sign-up](self-hosting.md#deployment-mode), confirmed company requests are kept, the newest of each address, until the copy is confirmed as production; on a drill copy they expire. The running app keeps them, so start it before you confirm the copy. An invitation the server still had to send again waits on a clone or snapshot for up to 24 hours after it was queued. After that, and on a copy restored from a backup made by the script, which holds no unused invitations, issue it again.
- **Add domain**, **Read again** and **Check website** on a vendor refuse the same way, and a recorded vendor review keeps the [public signals](vendor-register.md#public-signals) read before.
- Even if a database is cloned or restored outside `scripts/workspace-recovery.sh` (for example, via managed cloud snapshots or raw `pg_restore` into a new database, cluster, or `APP_ORIGIN`), startup detects the environment fingerprint change and automatically transitions the instance into `unconfirmed` paused mode before starting any scheduler.

### Restore a backup

On a server installed with the [cloud install](../deploy/cloud/README.md#restore-a-backup), run
`sudo opencompliance restore DIR --encryption-secret FILE`. It does the steps below with that server's
own project, Compose files and database password, runs `verify-recovery`, and refuses to start the app
when the encryption secret does not open what the backup holds sealed. The rest of this section is
for an install you run with Compose yourself.

Use a separate Compose project and a new empty database (and new evidence volume if split). Copy the original server's encryption secret to it as well, or saved credentials and signing keys cannot be opened. Keep the restored service on loopback while checking it. Stop `app` before restoring.

For a server installed with `scripts/setup.sh`, as the [quick start](install.md#start-a-local-server) does, clone the release that server ran, or a newer one, into a new folder. The folder's name becomes the project's name. `/secure/encryption-secret` stands for your copy of the original server's `secrets/encryption-secret`:

```sh
git clone --depth 1 --branch v0.5.0 https://github.com/1lker/openCompliance.git open-compliance-recovered
cd open-compliance-recovered
scripts/setup.sh --new
echo 'OPEN_COMPLIANCE_PORT=3001' >> .env
install -m 0444 /secure/encryption-secret secrets/encryption-secret
docker compose pull app
docker compose up -d --wait db
scripts/workspace-recovery.sh restore /secure/backups/open-compliance/2026-12-07
```

`--new` lets the script make one more server on a machine that already has one, and the port keeps the two apart. The restore reads the Compose files from `.env`, so it finds the evidence volume. Go on with [Verify an isolated restore](#verify-an-isolated-restore), then start the app with `docker compose up -d --wait`. If this release is newer than the one that made the backup, start the app first and verify it afterwards, before anyone signs in.

For any other install, name every Compose file the original server used, also `compose.evidence-store.yaml` when the backup has an `evidence.tar`. Restoring that file, and [Verify an isolated restore](#verify-an-isolated-restore), run the app's image and never download it. Get it first with `docker compose pull app`, or `docker compose build app` for a server built from source, with the same `-p` and `-f`:

```sh
# Bundled Compose PostgreSQL (set OPEN_COMPLIANCE_POSTGRES_PASSWORD in .env or the environment)
OPEN_COMPLIANCE_POSTGRES_PASSWORD=$(openssl rand -hex 24)
export OPEN_COMPLIANCE_POSTGRES_PASSWORD
docker compose -p open-compliance-recovered -f compose.yaml up -d --wait db
scripts/workspace-recovery.sh restore /secure/backups/open-compliance/2026-12-07 \
  -p open-compliance-recovered -f compose.yaml

# External PostgreSQL (Compose overlay)
OPEN_COMPLIANCE_DATABASE_URL_FILE=/secure/secrets/target_database_url \
  scripts/workspace-recovery.sh restore /secure/backups/open-compliance/2026-12-07 \
  -p open-compliance-recovered -f compose.yaml -f deploy/compose/external-postgres.yaml

# External PostgreSQL (direct without Compose)
scripts/workspace-recovery.sh restore /secure/backups/open-compliance/2026-12-07 \
  --database-url-file /secure/secrets/target_database_url
```

Restore verifies the manifest format, SHA-256 checksums for `database.dump` (and `evidence.tar`), rejects archived transient sign-in tables (`sessions`, `access_codes`, `oidc_login_attempts`, `identity_invitations`, `first_setup_token`), checks external PostgreSQL major-version compatibility before writing anything, verifies the target database is empty, applies `pg_restore --no-owner --no-privileges` and records the paused `unconfirmed` state (with backup timestamp and digest) atomically inside one `psql --single-transaction` transaction, and prints any `secretReferences` from the manifest that are missing on the target (names only, never secret values; unmounted target `*_FILE` paths fail safe and are reported missing). Because restore and pause commit in the same transaction, no concurrent reader can observe the restored copy as active `production`, and any error rolls back the entire restore.

Restore the original server encryption secret before opening traffic. For file deployments supply the matching file through `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`. For a managed key service restore the matching ciphertext, key reference and permission to decrypt or unwrap. Without it, signed audit handoff exports fail with `409 handoff_signing_not_configured` (or `handoff_signing_key_unreadable` if a different secret is supplied) and sealed connector credentials cannot be opened.

## Undo an update

These steps are not for a [cloud install](../deploy/cloud/README.md): its updates write `.env` again, and the newer version would come back. There, [restore the backup](../deploy/cloud/README.md#restore-a-backup) the update took into a new install of the version you had.

Migrations only go forward. Before an update applies new migrations, the app copies its database on the same PostgreSQL server, as `<database>_before_<migration>`: with the bundled database that is `portable_before_576`, for a database that had applied migration 576. The log says when it copies and which copy it keeps.

- **One copy at a time.** The app drops its earlier copy before it makes a new one, so the server holds the database and one copy. Each copy's comment names the database it came from and, until the update finishes, the migration the update was going to (`\l+` in `psql`). The app only ever reuses or drops databases whose comment names its own.
- **A failed update keeps its copy.** An update that fails part way leaves a half-updated database. Each start after it, until one succeeds, keeps that copy rather than copying the half-updated database. Once any version has started on the database again, for example after you went back to the previous one, the next update drops that copy and makes a new one, so it never misses what was written in between.
- **`<database>_before_partial` is the app's own working name** while it makes a copy. A database left under that name is unfinished, safe to drop, and dropped by the next update.
- **Sign-in state is left out,** as in a backup: the copy holds no sessions, sign-in codes, password resets, passkey challenges, embed links or unused invitations, and other roles cannot connect to it. After an undo, everyone signs in again.
- **It is not a backup.** It lives on the same server, holds no evidence files and uses as much disk as the database. Keep taking [backups](#take-a-backup). Records erased after the update, for example for a privacy request, stay in the copy until the next update replaces it or you drop it.
- **It keeps values as they were stored.** On a server that got its [encryption secret](sign-in-and-access.md#a-server-without-an-encryption-secret) only later, the copy can still hold sign-in secrets without encryption. Drop it once you are sure you will not go back: `DROP DATABASE portable_before_576`.
- **When it cannot be made, nothing is migrated.** The app waits about a minute for other connections to the database to close (a `psql` session, a backup, a connection pooler) and then stops, as it does when the disk is full or another database already has the copy's name. The message says which. Fix that and start again, or take a backup and set `OPEN_COMPLIANCE_COPY_BEFORE_MIGRATIONS=off`.
- **More than one server** of the app on one database: a copy needs every connection closed, so set `OPEN_COMPLIANCE_COPY_BEFORE_MIGRATIONS=off` and take a backup before updates.
- **Your own PostgreSQL:** the role needs `CREATEDB` and the rights of the database's owner, which managed services (Amazon RDS, Cloud SQL, Azure) usually give their administrator role. A role without them gets no copy: the app logs a warning and updates, so take a snapshot first. A copy does not carry database-level `GRANT`s or `ALTER DATABASE … SET` settings.
- Set `OPEN_COMPLIANCE_COPY_BEFORE_MIGRATIONS=off` to turn the copy off. Any other value than `on` or `off` stops the start.

To go back to the version you had, stop automatic updates first, so the newer version is not started again, then stop the app, swap the databases, name the previous version in `.env` and start it.

Before you paste the commands below, which are for the bundled database:

- Put in the number of the copy your server has, which the log and `docker compose exec -T db psql -U portable -l` name, and the release you had.
- `.env` needs an `OPEN_COMPLIANCE_VERSION` line. If yours has none, add it, naming the version you had. Without it the commands print no version, leave the app running and swap nothing.
- If `.env` has no `COMPOSE_FILE` line, add `-f` for each file the server uses, such as `docker compose -f compose.yaml -f compose.image.yaml stop app`.

```sh
# Only with automatic updates:
docker compose stop watchtower

grep '^OPEN_COMPLIANCE_VERSION=' .env &&
  docker compose stop app &&
  docker compose exec -T db psql -U portable -d postgres -v ON_ERROR_STOP=1 --single-transaction \
    -c 'ALTER DATABASE portable RENAME TO portable_after_update' \
    -c 'ALTER DATABASE portable_before_576 RENAME TO portable' \
    -c 'COMMENT ON DATABASE portable IS NULL' \
    -c 'GRANT CONNECT, TEMPORARY ON DATABASE portable TO PUBLIC' &&
  sed -i.bak 's/^OPEN_COMPLIANCE_VERSION=.*/OPEN_COMPLIANCE_VERSION=0.1.5/' .env &&
  rm .env.bak &&
  docker compose up -d app
```

The databases are swapped together or not at all. If the swap fails, `.env` stays as it is and the app stays stopped: correct what the error names, then run the block again.

Keep that version in `.env` until the problem is fixed: a later `docker compose up` starts the version `.env` names. On your own PostgreSQL server, apply database-level grants and settings again to the renamed database. Records written after the update are only in `portable_after_update`. Drop it with `DROP DATABASE portable_after_update` once you no longer need it, and before you undo another update: while it is there, the swap fails with "already exists".

## Verify an isolated restore

If a managed key cannot be unwrapped, the command stops before producing a report. Resolve access and configuration errors before proceeding.

With the restored database, any private evidence volume, and the server encryption secret ready, run `verify-recovery` before opening traffic. If you restored into a newer release than the one that made the backup, start the app first with `docker compose up -d --wait`: only its start brings the database up to date, and until then the command reports `database: pending` and exits 1. The copy stays paused. Let nobody sign in before the check has passed.

```sh
docker compose run --rm --no-deps --pull never -T app verify-recovery
```

Run it, and the commands below, in the restored server's folder. If its `.env` has no `COMPOSE_FILE` line, put `-p open-compliance-recovered` and a `-f` for each Compose file after `docker compose`, also `-f compose.evidence-store.yaml` and `-f compose.encryption-secret.yaml` (with `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`) whenever the source deployment used them.

Exit 0 requires `database: current`, `transientSignIn: absent`, and `privateEvidence: verified` or `not_referenced`. `verify-recovery` also checks every active signing key and sealed connector credential in the restored database and reports `encryptionSecret`:
- `verified` or `not_referenced`: every stored signing key and sealed credential opens with the configured secret, or none exist in the database.
- `secret_required`, `invalid_secret`, or `unverified`: the database holds signing keys or sealed credentials and `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` is missing, unreadable/invalid, or cannot open them. `verify-recovery` prints a `WARNING:` on `stderr` without printing any secret or key. Supply the original encryption secret before cutting over to production.

The command is strictly read-only and makes zero connector requests.

Two things to know when you script it:

- A wrong encryption secret does not change the exit code. Read `encryptionSecret` from the JSON line
  and stop unless it is `verified` or `not_referenced`. A new install generates a secret of its own,
  so the wrong secret is what a restore target has until you put the kept one in place.
- Run it before the app serves sign-ins. Once someone has signed in, or the app has written a setup
  link because no administrator exists, it reports `transientSignIn: present` and exits 1.

## Sign in after a restore

A backup holds no sessions, sign-in codes or unused invitations, so nobody is signed in on the
restored copy. With shared sign-in (OIDC or SAML) people sign in through the identity provider as
before. With invitation links and access codes, issue a 15-minute code for an administrator on the
host; they give the other members a new link under **Settings > Members**. The setup link is not
offered, because an administrator exists.

```sh
docker compose exec -T app open-compliance-api sign-in-code
```

It finds the administrator. When there are several it lists them, and you add the workspace and member ID
of one. It never makes a new member. On an installed server, `sudo opencompliance sign-in-code` does the same.

The same command on your running server lets an administrator back in who has lost their password or
authenticator. For ten minutes after signing in with the code, **Settings**, **Account**, **Password**
offers **Set a new password** in its menu.

## Confirm instance identity (`production` vs `drill`)

Inspect the paused state at any time without modifying the database. The commands in this section
run inside the app container: put `docker compose exec -T app` before them.
On an installed server, `sudo opencompliance status` shows a paused copy and
`sudo opencompliance confirm production` or `confirm drill` confirms it.

```sh
open-compliance-api instance-identity
```

Only a workspace administrator (or an operator with database CLI access) can confirm whether the restored instance is `production` or a `drill` copy:
- **Drill copy (keeps collection paused permanently):**
  - CLI: `open-compliance-api confirm-instance drill`
  - API: `POST /api/installation/identity` with `{"workspaceId": "...", "memberId": "...", "mode": "drill"}` (requires `workspace_administration:workspace`)
  - Drill mode is final: a database confirmed as `drill` stays paused permanently and refuses any later `production` confirmation (`409 drill_mode_permanent`, CLI exit 1). To obtain a production copy, restore the backup again into a clean target database and confirm it as `production`.
- **Production cutover (resumes collection):**
  - First stop the old production instance so only one instance collects.
  - CLI: `open-compliance-api confirm-instance production`
  - API: `POST /api/installation/identity` with `{"workspaceId": "...", "memberId": "...", "mode": "production"}` (requires `workspace_administration:workspace`)
  - On a shared installation with open sign-up, the company requests that were kept now go through: each new company gets its workspace, and its first administrator an invitation by email.

Reading identity via API (`GET /api/installation/identity`) also requires `workspace_administration:workspace`.

## Record restore drills as control evidence

After running a restore drill and `verify-recovery`, an administrator can record the drill result (`who`, `when`, `sourceBackupDigest`, `verifyRecoveryResult`, `durationSeconds`, and optional `notes`):
- `POST /api/recovery/drills` (requires `workspace_administration:workspace`) records the drill and emits a `restore_drill_recorded` entry in Workspace Activity (`GET /api/workspace/activity`).
- `GET /api/recovery/drills` and `GET /api/recovery/drills/{id}` require `workspace_administration:workspace` so workspace administrators can review drill records. Members without workspace administration and external reviewers are refused (`403 role_not_allowed`).
- `POST /api/controls/{id}/restore-drills` (requires `workspace_administration:workspace` and `contribution:own_controls`, plus control ownership when contribution reach is limited to `own_controls`) attaches a drill record to a control as evidence. `GET /api/controls/{id}/restore-drills` (requires `contribution:own_controls`) lists drills attached to a control. Callers who do not meet these requirements—including external reviewers—are refused (`403 role_not_allowed`). Attached drills whose `verifyRecoveryResult` passed count toward control evidence freshness and readiness.

## Testing recovery

- `deploy/cloud/test/upgrade-e2e.sh` is the whole path an installed server takes: the example program's data on the oldest release, restored onto a server installed by the host script, updated release by release as `opencompliance update` does (no table may lose rows, and each newer image verifies offline a verification bundle the oldest release exported), then rebuilt from its last backup with `opencompliance restore` on a new, running server and the kept encryption secret (the same row counts, collection paused until confirmed) and refused by the previous version. The [Upgrade and restore](../.github/workflows/upgrade-restore.yml) workflow runs it every week through the last two releases and `main`. The [recovery drill](recovery-drill.md) records a run with its timings.

- `scripts/test-workspace-recovery.sh` tests bundled PostgreSQL upgrade, manifest checks, transient credential rejection, paused post-restore state, permanent `drill` confirmation refusal, external PostgreSQL overlay recovery, and starting a restored Compose project against a synthetic outbound source to assert its request log stays empty until confirmation.
- `scripts/test-separated-evidence-recovery.sh` tests split database + evidence volume recovery, external PostgreSQL separated-evidence recovery, and offline replay.
- `apps/api/tests/cli/installation_recovery.rs` and `apps/api/tests/cli/recovery_script_fixes.rs` exercise external PostgreSQL backup/restore via `scripts/workspace-recovery.sh`, atomic restore-pause transaction isolation, secret-manifest coverage against `apps/api`, TLS mount resolution, Docker network handling, malformed URL redaction, direct evidence-store parity, and unsupported PostgreSQL major-version refusal.
