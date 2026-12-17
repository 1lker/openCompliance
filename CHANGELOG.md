# Changelog

What changed in each release, for the people who run Open Compliance. Every week a test upgrades a server with
data through the last two releases to `main` and restores it onto a new server (see
[Recovery drill](docs/recovery-drill.md)). Migrations only go forward: to go back, restore the
backup taken before the update into a new install ([Backup, restore, and upgrade](docs/workspace-recovery.md)).

## Unreleased

- Settings has a company profile: a few questions about the company and its systems, saved step by step,
  suggest the frameworks to activate and the connectors to turn on. Home's setup checklist links to it until
  it is done.
- Audits: frozen populations that the audit team samples from.
- Offboarding: a leaver's overdue access removals and tasks are on Home and My work and are announced
  once; a removal confirmation can carry a proof document; the audit team opens the offboarding record of a
  leaver it sampled in an engagement (migration `0450_offboarding_follow_ups`).
- Google Cloud checks security contacts and threat detection, is a row on Connectors, and stops
  collecting when disconnected.
- The public demo serves the full example app, read-only.
- The proxy compresses the web app's files; a cloud install refuses wrong connector settings before it
  stops the server.
- `opencompliance update --verify` checks the image's build provenance before it changes anything;
  `OC_VERIFY_IMAGE='true'` does so for every update.
- A file edited by hand in the server's copy of the repository no longer stops an update. It is saved
  as a patch under `/var/lib/opencompliance/local-changes/` and put back as released.
- A version started on a database that a newer version has migrated stops with a message that names
  the migration, both releases and what to do.
- The server names its release (`0.1.2`, `main-<commit>`, or `dev` for a build of your own) on
  `/api/health`, in `check-deployment`, in `opencompliance status` and in About.

**Upgrade notes:** two migrations: 0257 (audit populations: new tables and two new kinds of access
event) and 0258 (a list of the releases that have served the database, with no workspace data). No
settings to change.

## 0.1.1 (2026-12-14)

- The public demo can answer on an HTTPS address.
- Trust Center access requests with an NDA, and the frameworks a Trust Center lists.
- Comments on tests and evidence requests, with threads that resolve and reopen.
- A file can be uploaded as a training's material.
- Offboarding access records, and ChatGPT and claude.ai can connect to the read-only AI assistant server.
- A server installed with the cloud installer can turn connectors on with `OC_CONNECTORS` in `settings.env`.
- The example workspace is Open Compliance's own compliance program.
- Many fixes to forms, lists, first-run wording and connector pages.

**Upgrade notes:** five migrations, 0252 to 0256 (offboarding access, AI assistant sign-in, comment
threads, Trust Center access requests, training material files). They add tables only. No settings to
change. 0.1.0 refuses a database 0.1.1 has migrated.

## 0.1.0 (2026-12-14)

The first release: the image `ghcr.io/1lker/opencompliance:0.1.0`, one-step installs for Google Cloud,
AWS and Oracle Cloud, and migrations up to 0251.
