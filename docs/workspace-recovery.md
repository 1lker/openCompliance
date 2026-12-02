# Backup, restore, and upgrade

The bundled PostgreSQL database holds checks, normalized evidence, collection history, workspace memberships, reviewer grants, identity links, access events, and migration history. A backup preserves the authentication mode safeguards and excludes browser sessions, unused preview codes, and pending OIDC exchanges. Restored users sign in again.

Keep snapshots in private encrypted storage. They contain evidence and account metadata. Keep deployment configuration and provider credentials in your secret manager. Save any downloaded verification bundles separately if you use them outside the application. For deployments with an external PostgreSQL service, use that service's backup and restore tooling on the database configured in `OPEN_COMPLIANCE_DATABASE_URL`.

## Take a backup

Run the helper on the deployment host with Python 3 and the same project, Compose files, and environment used to start the bundled database. PostgreSQL takes a consistent snapshot while the app continues running. [PostgreSQL backup documentation](https://www.postgresql.org/docs/16/app-pgdump.html)

```sh
scripts/workspace-recovery.sh backup /secure/backups/open-compliance/2026-12-02 \
  -p open-compliance -f compose.yaml
```

The helper creates a new directory containing `database.dump` and a versioned SHA-256 manifest. Keep both files together. Record the application release, PostgreSQL major version, Compose files, database volume, and secret references alongside the backup. The bundled database uses PostgreSQL 16. Use a trusted copy of your own backup when restoring. The checksum detects changed bytes.

## Restore and verify an upgrade

Use a separate Compose project and a new database volume. Keep the restored service on loopback while checking it. Start only the database, restore, then start the app from the release you are upgrading to. The app applies SQLx migrations at startup.

```sh
docker compose -p open-compliance-recovered -f compose.yaml up -d --wait db

scripts/workspace-recovery.sh restore /secure/backups/open-compliance/2026-12-02 \
  -p open-compliance-recovered -f compose.yaml

OPEN_COMPLIANCE_PORT=3100 docker compose -p open-compliance-recovered -f compose.yaml up -d --build app
curl --fail --retry 15 --retry-all-errors --retry-delay 1 http://127.0.0.1:3100/api/health
```

Pass every Compose override to each command. Check their volume names before starting the recovery project. Restore your authentication settings from your secret manager before starting a protected installation. Confirm evidence dates as an operator, then check reviewer grants and identity links against your current access list. Check capture history and rerun a representative [verification bundle offline](../README.md#verify-an-evidence-bundle-offline) before switching traffic. Keep the source database or its pre-upgrade snapshot and the previous release available for rollback.

Restore checks the version, the digest, and the archive contents before applying it in one PostgreSQL transaction. It rejects archived sign-in credentials. If an archive fails to restore, the transaction rolls back. Start the app after the restore succeeds. [PostgreSQL restore documentation](https://www.postgresql.org/docs/16/app-pgrestore.html)

Run `scripts/test-workspace-recovery.sh` to exercise a synthetic backup and recovery in disposable Docker projects.
