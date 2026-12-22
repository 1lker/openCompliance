# Changelog

What changed in each release, for the people who run Open Compliance. Every week a test upgrades a server with
data through the last two releases to `main` and restores it onto a new server (see
[Recovery drill](docs/recovery-drill.md)). Migrations only go forward: to go back, restore the
backup taken before the update into a new install ([Backup, restore, and upgrade](docs/workspace-recovery.md)).

## Unreleased

- Import from CSV on Risks, Vendors and Assets: each register has a template and reads files of up to 1,000 rows.
  Before anything is saved, a review names each problem by its line and shows which records are already there.
  An import only adds records: one with the same name stays as it is, so the same file can be imported again.
