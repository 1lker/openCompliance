# Backup, restore, and upgrade

The bundled PostgreSQL database holds checks, normalized evidence, collection history, workspace memberships, reviewer grants, identity links, access events, and migration history. It also holds audit engagements, their exact evidence selections, external report records, and feedback. A backup preserves the authentication mode safeguards and excludes browser sessions, unused preview codes, and pending OIDC exchanges. Restored users sign in again.

Keep snapshots in private encrypted storage. They contain evidence and account metadata. Keep deployment configuration and provider credentials in your secret manager. Save any downloaded verification bundles separately if you use them outside the application. The bundled recovery script refuses the external database overlay, a file-configured database URL, or a URL that points away from the bundled service. Use the [external PostgreSQL procedure](#recover-external-postgresql-and-its-evidence-volume) for those deployments.

## Take a backup

Run the helper on the deployment host with Python 3 and the same project, Compose files, and environment used to start the bundled database. PostgreSQL takes a consistent snapshot while the app continues running. [PostgreSQL backup documentation](https://www.postgresql.org/docs/16/app-pgdump.html)

```sh
scripts/workspace-recovery.sh backup /secure/backups/open-compliance/2026-12-02 \
  -p open-compliance -f compose.yaml
```

The helper creates a new directory containing `database.dump` and a versioned SHA-256 manifest. Keep both files together. Record the application release, PostgreSQL major version, Compose files, database volume, and secret references alongside the backup. The bundled database uses PostgreSQL 16. Use a trusted copy of your own backup when restoring. The checksum detects changed bytes.

### Keep normalized evidence on a separate volume

Add `-f compose.evidence-store.yaml` after your other Compose files when building and starting the app. New GitHub captures and every uploaded [evidence document](evidence-documents.md) version use the private `evidence-data` volume. Existing captures remain readable from PostgreSQL. Before serving traffic, the app checks that the volume contains every artifact and document version referenced by the database. Exports and document downloads check access and verify the bytes against the stored digest.

Pass the same overlay to the backup helper. The snapshot contains `database.dump`, `evidence.tar`, and one manifest that binds their digests. Keep the three files together. The helper takes the database snapshot first, then archives the immutable artifacts and checks that every database reference is present.

## Restore and verify an upgrade

Use a separate Compose project and a new database volume. Keep the restored service on loopback while checking it. Start only the database, restore, then start the app from the release you are upgrading to. The app applies SQLx migrations at startup.

```sh
docker compose -p open-compliance-recovered -f compose.yaml up -d --wait db

scripts/workspace-recovery.sh restore /secure/backups/open-compliance/2026-12-02 \
  -p open-compliance-recovered -f compose.yaml

OPEN_COMPLIANCE_PORT=3100 docker compose -p open-compliance-recovered -f compose.yaml up -d --build app
curl --fail --retry 15 --retry-all-errors --retry-delay 1 http://127.0.0.1:3100/api/health
```

Pass every Compose override to each command. Check their volume names before starting the recovery project. Restore your authentication settings from your secret manager before starting a protected installation. Confirm evidence dates as an operator, then check reviewer grants and identity links against your current access list. Open a restored audit engagement as its assigned reviewer and compare its handoff with a download from the same source snapshot. Check capture history and rerun a representative [verification bundle offline](../README.md#verify-an-evidence-bundle-offline) before switching traffic. Keep the source database or its pre-upgrade snapshot and the previous release available for rollback.

For a snapshot with `evidence.tar`, add `-f compose.evidence-store.yaml` to the recovery project commands. Build the target app image using `docker compose build app` with the same project and files. Use a new evidence volume alongside the new database volume. Restore verifies and publishes the evidence volume before loading the database. If the database load rolls back, the retry verifies the files in place and reuses them.

Restore checks the version, the digest, and the archive contents before applying it in one PostgreSQL transaction. It rejects archived sign-in credentials. If an archive fails to restore, the transaction rolls back. Start the app after the restore succeeds. [PostgreSQL restore documentation](https://www.postgresql.org/docs/16/app-pgrestore.html)

Run `scripts/test-workspace-recovery.sh` for the database upgrade and `scripts/test-separated-evidence-recovery.sh` for recovery with a separate evidence volume. Both use synthetic data in disposable Docker projects.

## Verify an isolated restore

With the restored database and any private evidence volume ready, use the same project, configuration, and Compose files as the restore. If the backup matches a release that includes `verify-recovery`, run that release's command before starting the app. For an older backup, start the upgrade only in the isolated project with connectors and public ingress disabled. Let startup apply migrations, stop the app and its jobs, then run the upgraded image's verifier before opening traffic. Clear any transient sign-in state on the isolated target before verification. The base Compose example assumes that the app image has already been built.

```sh
docker compose -p open-compliance-recovered -f compose.yaml run --rm --no-deps --pull never -T app verify-recovery
```

Exit 0 requires `database: current`, `transientSignIn: absent`, and `privateEvidence: verified` or `not_referenced`. The command checks the ledger, saved sessions, access codes, and pending OIDC exchanges in one read-only PostgreSQL snapshot. It reads and hashes every private capture artifact and every stored document version referenced by that snapshot. The report gives one JSON object with status labels. Continue the cutover only after an exit of 0. The command performs no migrations, seeding, connector requests, or database and evidence writes.

Check the target and release if the database state is `unavailable`, `empty`, `pending`, or `incompatible`. If transient sign-in is `present`, recover without those records or clear them on the isolated target. `store_required` means the snapshot references private files and needs its paired volume. `invalid_store` indicates an invalid or inaccessible private directory. `unverified` means a referenced file could not be read and verified. Restore its original bytes from the paired archive and rerun the check. This command covers app-managed private capture files. The signed-in recovery exercise still checks reviewer access, handoffs, and offline replay.

## Recover external PostgreSQL and its evidence volume

Use your database provider's restore tools with a new target database and a separate Compose project. For a cutover, fence all source app instances and job writers before taking the final database snapshot. Record the app release, database snapshot ID or dump SHA-256, and evidence archive SHA-256 together. Capture PostgreSQL first, then archive the immutable private files. Keep the source stopped until you've selected the active deployment.

With private PostgreSQL client service profiles and a private backup directory already configured, this logical backup example keeps the application schema and excludes transient sign-in rows. [PostgreSQL backup documentation](https://www.postgresql.org/docs/16/app-pgdump.html)

```sh
umask 077
PGSERVICE=open-compliance-source pg_dump --format=custom \
  --exclude-table-data=public.sessions --exclude-table-data=public.access_codes \
  --exclude-table-data=public.oidc_login_attempts --file="$backup/database.dump"
```

For separate evidence storage, use the same Compose files as the source deployment and the source PostgreSQL URL file. Build or pin the matching app image before archiving and recovering.

```sh
OPEN_COMPLIANCE_DATABASE_URL_FILE="$source_url_file" \
  docker compose -p open-compliance-external -f compose.yaml -f compose.external-postgres.yaml \
  -f compose.evidence-store.yaml run --rm --no-deps --pull never -T app archive-evidence >"$backup/evidence.tar"
```

Verify the dump checksum against the backup record. Restore into an empty database owned by the target application role. [PostgreSQL restore documentation](https://www.postgresql.org/docs/16/app-pgrestore.html)

```sh
pg_restore --dbname='service=open-compliance-target' \
  --single-transaction --no-owner --no-acl "$backup/database.dump"
```

A provider snapshot can contain previous sign-in rows. After confirming you are connected to the isolated restored database, remove only those rows in one transaction and retain membership, reviewer grants, identity links, and the saved authentication policy. Users must sign in again.

```sql
BEGIN;
DELETE FROM public.sessions;
DELETE FROM public.access_codes;
DELETE FROM public.oidc_login_attempts;
COMMIT;
```

Configure the [external PostgreSQL overlay](../README.md#use-external-postgresql) with the recovered PostgreSQL URL file. Keep the fresh target volume separate from the source. Publish the archive into that volume with the paired SHA-256 from your backup record, then verify the pair.

```sh
OPEN_COMPLIANCE_DATABASE_URL_FILE="$target_url_file" \
  docker compose -p open-compliance-recovered -f compose.yaml -f compose.external-postgres.yaml \
  -f compose.evidence-store.yaml run --rm --no-deps --pull never -T app restore-evidence "$evidence_sha256" <"$backup/evidence.tar"

OPEN_COMPLIANCE_DATABASE_URL_FILE="$target_url_file" \
  docker compose -p open-compliance-recovered -f compose.yaml -f compose.external-postgres.yaml \
  -f compose.evidence-store.yaml run --rm --no-deps --pull never -T app verify-recovery
```

For inline storage, skip the archive and use the same verifier without the evidence-store overlay. After verification, rehearse the signed-in recovery checks in isolation with connectors disabled. Verify the intended settings with `check-deployment` before routing traffic, then send traffic and scheduled collection only to the selected target. Roll back to the fenced source pair before accepting production changes on the target. After new production writes, plan a new transfer before switching back so neither history is lost.
