# Roadmap

Open Compliance is young: the first release was in December 2026 and versions are still 0.1.x. This page says what we are working on and what comes next. It is a statement of direction, not a promise of dates; the [open issues](https://github.com/1lker/openCompliance/issues) are the detailed list, and [CHANGELOG.md](CHANGELOG.md) says what has shipped.

## How releases work

A release is cut about once a week from `main`, after a maintainer has read the draft notes. Security fixes do not wait for the weekly release. Until 1.0, a release can include database migrations and small interface changes; the changelog's upgrade notes list every migration.

## Now

- **A fuller public demo and a shorter first run.** The [live demo](https://compliance.secoa.ai) gets a richer library of example documents ([#1322](https://github.com/1lker/openCompliance/issues/1322)) and example data that stays fresh ([#1318](https://github.com/1lker/openCompliance/issues/1318)).
- **Interface consistency.** One pattern for links, badges and cards ([#1071](https://github.com/1lker/openCompliance/issues/1071)), shared page states ([#1059](https://github.com/1lker/openCompliance/issues/1059)) and data screens that work well on phones ([#1060](https://github.com/1lker/openCompliance/issues/1060)).
- **Optional AI drafting** of policy text and questionnaire answers, off by default ([#1088](https://github.com/1lker/openCompliance/issues/1088)).

## Next

- **A complete token API.** Service accounts ([#1331](https://github.com/1lker/openCompliance/issues/1331)), write access to controls, risks, policies, vendors and tasks ([#1332](https://github.com/1lker/openCompliance/issues/1332)), frameworks ([#1333](https://github.com/1lker/openCompliance/issues/1333)), record-event webhooks ([#1334](https://github.com/1lker/openCompliance/issues/1334)), and a published OpenAPI document with generated clients ([#1335](https://github.com/1lker/openCompliance/issues/1335)).
- **Post-quantum readiness.** A documented cryptography inventory ([#1315](https://github.com/1lker/openCompliance/issues/1315)), hybrid key exchange on outbound and inbound TLS ([#1314](https://github.com/1lker/openCompliance/issues/1314), [#1312](https://github.com/1lker/openCompliance/issues/1312)) and an ML-DSA signature on handoff packages ([#1317](https://github.com/1lker/openCompliance/issues/1317)).
- **More connectors and framework packs**, led by what people ask for. Tell us which one you need in [Discussions](https://github.com/1lker/openCompliance/discussions).

## Later

- **Running Open Compliance inside another platform.** Workspace management through an API ([#1337](https://github.com/1lker/openCompliance/issues/1337)), per-workspace connector settings and limits ([#1338](https://github.com/1lker/openCompliance/issues/1338), [#1339](https://github.com/1lker/openCompliance/issues/1339)) and an embedded view ([#1340](https://github.com/1lker/openCompliance/issues/1340)).
- **1.0**, once upgrades, the API and the framework pack format have been stable across several releases.

## What will not change

- Apache 2.0, with no paid edition.
- Self-hosting with Docker Compose stays a first-class way to run it.
- Connectors ask only for the read access their checks need, and incomplete evidence never passes a check by default.
- The audit opinion belongs to your independent auditor. Open Compliance prepares the evidence; it does not issue a verdict.

## Have a say

Open an issue for a concrete bug or request, or start a thread in [Discussions](https://github.com/1lker/openCompliance/discussions) for anything less defined. Issues labelled [`good first issue`](https://github.com/1lker/openCompliance/labels/good%20first%20issue) are a good place to start contributing; see [CONTRIBUTING.md](CONTRIBUTING.md).
