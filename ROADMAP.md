# Roadmap

Open Compliance is young: the first release was in December 2026 and versions are still 0.x. This page says what we are working on and what comes next. It is a statement of direction, not a promise of dates; the [open issues](https://github.com/1lker/openCompliance/issues) are the detailed list, and [CHANGELOG.md](CHANGELOG.md) says what has shipped.

## How releases work

Releases are small and frequent. Each one is cut from `main` after a maintainer has read the draft notes: about one a day while a lot is changing, about one a week when less is. Security fixes do not wait for the next planned release. Until 1.0, a release can include database migrations and small interface changes; the changelog's upgrade notes list every migration.

## Recently shipped

[0.5.0](CHANGELOG.md#050-2026-12-26) (26 December 2026) is the newest release. It corrects tests that passed by mistake, says which vulnerabilities are known to be exploited, runs custom tests on your own data, reuses your controls for another framework, keeps a DORA register of information, connects HiBob and your own websites, and starts a new workspace with drafts of controls, policies, risks and vendors. [0.4.0](CHANGELOG.md#040-2026-12-25), the day before, fixed security problems, read policies from PDF files and answers from earlier questionnaires, published policies on the Trust Center, connected Hetzner Cloud and HCP Terraform, listed every account in one place, counted the NIS2 and DORA reports of an incident, and set up HTTPS and a nightly backup with one command each. [0.3.1](CHANGELOG.md#031-2026-12-24) held fixes for custom roles and Task sync. Earlier releases are in the [changelog](CHANGELOG.md).

## Now

- **What you install matches what you read.** The README, the website and the published image name the same release, and the site's numbers come from one place.

## Next

- **Running Open Compliance for several companies.** Per-workspace settings for every connector ([#1338](https://github.com/1lker/openCompliance/issues/1338)) and a recovery export of one workspace ([#1401](https://github.com/1lker/openCompliance/issues/1401)).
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
