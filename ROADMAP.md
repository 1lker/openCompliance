# Roadmap

Open Compliance is young: the first release was in December 2026 and versions are still 0.1.x. This page says what we are working on and what comes next. It is a statement of direction, not a promise of dates; the [open issues](https://github.com/1lker/openCompliance/issues) are the detailed list, and [CHANGELOG.md](CHANGELOG.md) says what has shipped.

## How releases work

A release is cut about once a week from `main`, after a maintainer has read the draft notes. Security fixes do not wait for the weekly release. Until 1.0, a release can include database migrations and small interface changes; the changelog's upgrade notes list every migration.

## Recently shipped

[0.1.4](CHANGELOG.md#014-2026-12-19) (19 December 2026) added sign-in without an identity provider (password with an authenticator code, passkeys, password reset by email, sessions that end after a time without use), rotation of the server encryption secret, 14 more connectors and the ISO 22301 pack. Everything merged since 0.1.4 is under Unreleased in the changelog until the next release. [0.1.3](CHANGELOG.md#013-2026-12-18) (18 December 2026) completed the token API (service accounts, writes to controls, risks, policies, vendors and tasks, frameworks, record-event webhooks, the published OpenAPI document and generated clients), the post-quantum work (cryptography inventory, hybrid key exchange on outbound and inbound TLS, an ML-DSA signature on handoff packages), the platform API for shared installations and the embedded view.

## Now

- **What you install matches what you read.** The README, the website and the published image name the same release, and the site's numbers come from one place.
- **A fuller public demo.** The [live demo](https://compliance.secoa.ai) gets a richer library of example documents ([#1322](https://github.com/1lker/openCompliance/issues/1322)).

## Next

- **Service accounts in access reviews.** Who answers for each workspace service account, its grants and last use, and a keep, revoke or reassign decision ([#1384](https://github.com/1lker/openCompliance/issues/1384)).
- **Security questionnaires from real workbooks.** Read every sheet, show what was read and skipped, let you match the columns in any language the app supports, then write the answers back into the original workbook.
- **Running Open Compliance for several companies.** Per-workspace connector settings ([#1338](https://github.com/1lker/openCompliance/issues/1338)), per-workspace limits and usage counts ([#1339](https://github.com/1lker/openCompliance/issues/1339)) and a recovery export of one workspace ([#1401](https://github.com/1lker/openCompliance/issues/1401)).
- **More connectors and framework packs**, led by what people ask for. Tell us which one you need in [Discussions](https://github.com/1lker/openCompliance/discussions).

## Later

- **1.0**, once upgrades, the API and the framework pack format have been stable across several releases.

## What will not change

- Apache 2.0, with no paid edition.
- Self-hosting with Docker Compose stays a first-class way to run it.
- Connectors ask only for the read access their checks need, and incomplete evidence never passes a check by default.
- The audit opinion belongs to your independent auditor. Open Compliance prepares the evidence; it does not issue a verdict.

## Have a say

Open an issue for a concrete bug or request, or start a thread in [Discussions](https://github.com/1lker/openCompliance/discussions) for anything less defined. Issues labelled [`good first issue`](https://github.com/1lker/openCompliance/labels/good%20first%20issue) are a good place to start contributing; see [CONTRIBUTING.md](CONTRIBUTING.md).
