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
project named `opencompliance` already exists. It removes everything it made, and only that. Two runs
on one Docker daemon need a project name and ports each (`OC_TEST_PROJECT`, `OC_TEST_HTTPS_PORT`,
`OC_TEST_EXAMPLE_PORT`) or a Docker daemon each. What it does is
described at the top of [`deploy/cloud/test/upgrade-e2e.sh`](../deploy/cloud/test/upgrade-e2e.sh) and in
[Backup, restore, and upgrade](workspace-recovery.md#testing-recovery).

## Drill 2026-12-17: real records, sign-in and the encryption secret

| | |
| --- | --- |
| Type | Technical restore, by hand from the documents only |
| Owner | ilker |
| Where | A build VM (Docker 29), servers built with the host script's own steps |
| Version | main (`4634f3f` image); a 0.1.2 backup for the older-version path |
| Data | A workspace set up through the setup link: an administrator, a member who had signed in, an invited member, a control, a risk, a policy, a vendor, an audit engagement, an evidence document on the evidence volume, a handoff signing key pair, a sealed AI drafting key and a sealed webhook destination. 498 tables |

**Scenario.** The server and its data disk are lost. The operator has the last backup, the
encryption secret, a new server that is already installed and running, and the documents.

**What the first drill had not shown.** Its data sealed nothing (`encryptionSecret: not_referenced`),
nobody signed in afterwards, and it restored with the test's own helper before the new server's
app had ever started, which an operator cannot do.

**What happened.**

1. Backup 4 s. The manifest names secrets and holds none.
2. Every row outside sign-in state came back; a risk added after the backup did not. The evidence
   document was byte-identical. The signing key fingerprints were the same, and a handoff package
   signed after the restore verified offline against the fingerprint kept from before.
   `verify-recovery`: `database: current`, `transientSignIn: absent`, `privateEvidence: verified`,
   `encryptionSecret: verified`.
3. Old session cookies were refused. The administrator signed in with a host-issued code, gave the
   member a new code and the invited member a new link; the old invitation was refused.
4. Collection stayed paused (`409 collection_paused`) until the copy was confirmed as production.
5. The server's own backup worked again after the restore.

**Results.** Recovery point met. Recovery time: 73 to 78 s from the restore command to a ready app
with `opencompliance restore`, images already pulled; 89 s for a backup of 0.1.2, which the app
brings up to date first.

**Findings and changes.**

- The documented restore did not apply to an installed server. Its commands made a second Compose
  project, and on the server itself stopped at a running app and a database that is not empty; no
  document gave the working order. Added `sudo opencompliance restore DIR --encryption-secret FILE`
  and [Restore a backup](../deploy/cloud/README.md#restore-a-backup).
- Nothing said how an administrator signs in after a restore: the setup link is refused because an
  administrator exists. Added `sudo opencompliance sign-in-code` and
  [Sign in after a restore](workspace-recovery.md#sign-in-after-a-restore).
- `verify-recovery` exits 0 with the wrong encryption secret, which is what a new server has.
  `opencompliance restore` reads the report, stops and keeps the app off until a restore finishes. The exit code is
  unchanged and now documented.
- Confirming the copy was not reachable from the installed-server documents. Added
  `sudo opencompliance confirm production|drill`; `status` shows a copy that is still paused.
- `opencompliance status` read health on port 443 even when `settings.env` moved the port. Fixed.
- Two runs of `upgrade-e2e.sh` on one Docker host take each other's Compose project down: its
  check for an existing project has no lock. Since the upgrade check below a run removes only what
  it started and takes a project name of its own (`OC_TEST_PROJECT`).
- The weekly test now restores the way an operator does: onto a new server that is already
  running, with `opencompliance restore`, then `confirm production`.

**Approval.** Pending a second person's review.

## Upgrade check 2026-12-17: 0.1.0 to main in one step

| | |
| --- | --- |
| Type | One-off upgrade check with a comparison of the data, then the technical restore |
| Owner | ilker |
| Where | A build VM, each run in a Docker daemon of its own (Docker 29) |
| Versions | 0.1.0 (`d0346dc`, 195 migrations) → main (`d178e06`, 284 migrations) in one update; also 0.1.0 → 0.1.1 → 0.1.2 (`3f715fa`) → main, 0.1.1 → 0.1.2 → main and 0.1.2 → main |
| Data | The approval example plus records its operator made by hand through the oldest version's API: a scope entry, a risk with a treatment, a vendor, a policy with two versions, a control with a framework reference, a document, an incident, four comments, a training, a change, a finding, a vulnerability, a processing activity, an audit engagement and a member, with Turkish letters, an emoji, quotes and texts at their length limits |

The comparison of rows and of API answers was done with scripts kept outside the repository; the
weekly test still compares row counts only.

**What happened.**

1. The update from 0.1.0 straight to main ran the 89 migrations 0252 to 0503 in 1.0 to 1.6 s (the
   slowest took 40 ms; the example is a small database, so this measures the schema changes, not a
   large workspace). The whole update took 34 to 38 s with its backup, and 61 s as the unmodified
   `sudo opencompliance update` on a server that 0.1.0's own `install.sh` had installed in a
   container with systemd.
2. No table lost a row. Of 1,437 rows compared over the columns both versions have, the only changes
   were the built-in framework packs (migration 0260 gives their requirements a description and new
   notes) and `notification_events.processed_at`, which the running server sets.
   `record_comments.record_id` changed its type from a number to text (migration 0254) and kept its
   values.
3. The new API returned all 31 answers about the hand-made records as the old one had. A record's
   comments now come as `threads`, each with its first comment (since 0.1.1), with the same content.
4. On the upgraded server `/api/health/ready`, `check-deployment` and `verify-recovery` passed, the
   app's log held no error and no repeated warning in eight minutes, and 39 screens opened as the
   operator in Chromium, the hand-made records' pages among them, without a failed request or a
   failure banner.
5. Main started with the approval example on the 0.1.0 example database added its newer example
   records and overwrote none of the hand-made ones. It does reset the names of the four example
   members to the current roster's.

**Findings and changes.**

- Two runs of the upgrade test on one Docker daemon shared the project name `opencompliance`, and
  the run that ended first removed the other's stack. Fixed: a run removes a project only when it
  started it and every container in it comes from its own directory, and `OC_TEST_PROJECT` names
  another project.
- A new 0.1.0 or 0.1.1 server installed through cloud-init does not start its proxy: the checkout is
  cloned with umask 077 and the proxy cannot read its entrypoint. 0.1.2 fixed it (`readable_checkout`).
  For this check the files were made readable by hand and the proxy container was recreated.
- Every screen logs one console error: the Content Security Policy (`font-src 'self'`) blocks a font
  embedded as a `data:` URL. Not caused by the upgrade; still open.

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
