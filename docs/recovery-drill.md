# Recovery drill

A record of the recovery exercise for a self-hosted Open Compliance server: what was lost, what was
restored, how long it took and what changed afterwards. Run it again after a release that changes
the backup, the restore or the host script, and at least every quarter. The
[Upgrade and restore](../.github/workflows/upgrade-restore.yml) workflow repeats the technical part
every week; this page records the exercise and its findings.

## How to run it

```sh
sudo OC_TEST_HTTPS_PORT=18443 deploy/cloud/test/upgrade-e2e.sh ghcr.io/1lker/opencompliance 0.1.0 0.1.1 main
```

It needs root, Docker with Compose, git, curl, openssl and python3, and refuses to run where a Compose
project named `opencompliance` already exists. It removes everything it made. What it does is
described at the top of [`deploy/cloud/test/upgrade-e2e.sh`](../deploy/cloud/test/upgrade-e2e.sh) and in
[Backup, restore, and upgrade](workspace-recovery.md#testing-recovery).

## Drill 2026-12-15: lost server, rebuilt from its last backup

| | |
| --- | --- |
| Type | Technical restore |
| Owner | ilker |
| Where | A build VM (Docker 29), four runs, and a GitHub-hosted runner, same result |
| Versions | 0.1.0 (`d0346dc`) → 0.1.1 (`5f41de4`) → main (`66be0cb`) |
| Data | The approval example (Open Compliance's own program): 396 tables at 0.1.0, 1,365 rows outside sign-in state and migration bookkeeping, with private evidence files |

**Scenario.** A server installed by the host script runs 0.1.0 with its records. It is updated
twice with `opencompliance update`. Then the server and its data disk are lost. The operator still has
the last backup and the encryption secret from the password manager.

**Targets.** Recovery point: the last backup (nightly at 02:30 UTC, so at most a day of changes).
Recovery time: under 30 minutes from a new server to a ready app, not counting the cloud creating the
server.

**What happened.**

1. The example's backup from 0.1.0 restored onto a fresh 0.1.0 server with every row.
2. Each update took a backup with the old version's tools, moved the checkout to the image's commit
   and restarted: 34 to 40 s each, backup included. No table lost a row; the database password and the
   encryption secret were kept. 0.1.1 added 11 tables (migrations 0252 to 0256).
3. The last backup restored onto a new server with the kept encryption secret. `verify-recovery`
   reported `database: current`, `transientSignIn: absent`, `privateEvidence: verified` and
   `encryptionSecret: not_referenced`. The new server was ready **69 to 73 s** after the rebuild started,
   images already pulled, with every row of the backup and collection paused until an administrator
   confirms it as production or drill.

**Results.** Recovery point met (no change after the last backup was lost). Recovery time met: about 70 s of
the 30-minute target, plus the time to create a server and pull the image.

**Findings and changes.**

- An update stopped when a file in the server's checkout had been edited by hand. Fixed: the edit is
  saved as a patch under `/var/lib/opencompliance/local-changes/` and the file is put back.
- Nothing checked that the image an update pulls was built by this repository. Added
  `opencompliance update --verify` and `OC_VERIFY_IMAGE`.
- The upgrade path between releases had never been tested end to end. The weekly Upgrade and restore
  workflow now runs it.
- Going back is refused: 0.1.0 started on main's database stops with `Error: VersionMissing(252)`
  (0.1.1 and main share their migrations, so main to 0.1.1 is not a schema downgrade). The message
  does not yet say which versions are involved or what to do; it should.

**Approval.** Pending a second person's review.
