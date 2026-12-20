<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/mark-dark.svg">
    <img src="docs/brand/mark-light.svg" alt="" width="72" height="72">
  </picture>
</p>

<h1 align="center">Open Compliance</h1>

<p align="center">
  Open-source, self-hosted compliance automation for SOC 2, ISO 27001, GDPR and 27 more frameworks.<br>
  <a href="https://compliance.secoa.ai"><strong>Live demo</strong></a> ·
  <a href="https://secoa.ai"><strong>Website</strong></a> ·
  <a href="#quick-start"><strong>Quick start</strong></a> ·
  <a href="#deploy-to-your-cloud"><strong>Deploy to your cloud</strong></a> ·
  <a href="https://1lker.github.io/openCompliance/docs/"><strong>Documentation</strong></a>
</p>

<p align="center">
  <a href="#quick-start">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/images/banner-dark.png">
      <img src="docs/images/banner-light.png" alt="Open Compliance: compliance, automated, on your own servers. 30 frameworks, 57 connectors, self-hosted, Apache 2.0. Screens of Frameworks, Controls and Evidence." width="100%">
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://compliance.secoa.ai">
    <img src="docs/images/demo.gif" alt="A 70-second tour of the live demo: install with Docker Compose, Home, previewing a framework, controls, connectors, an AWS connector's tests, evidence and the public Trust Center." width="100%">
  </a>
</p>

<p align="center">
  <a href="https://github.com/1lker/openCompliance/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/1lker/openCompliance?style=social"></a>
  <a href="https://github.com/1lker/openCompliance/forks"><img alt="GitHub forks" src="https://img.shields.io/github/forks/1lker/openCompliance?style=social"></a>
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-blue"></a>
  <a href="docs/self-hosting.md"><img alt="Self-hosted with Docker Compose" src="https://img.shields.io/badge/self--hosted-Docker%20Compose-2496ED?logo=docker&logoColor=white"></a>
  <a href="deploy/cloud/README.md"><img alt="One-step deploy on GCP, AWS and Oracle Cloud" src="https://img.shields.io/badge/deploy-GCP%20%7C%20AWS%20%7C%20Oracle-555"></a>
  <img alt="Built with Rust and React" src="https://img.shields.io/badge/built%20with-Rust%20%2B%20React-B7410E?logo=rust&logoColor=white">

  <a href="https://github.com/1lker/openCompliance/actions/workflows/checks.yml">
    <img alt="Checks" src="https://github.com/1lker/openCompliance/actions/workflows/checks.yml/badge.svg">
  </a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/1lker/openCompliance">
    <img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/1lker/openCompliance/badge">
  </a>
  <a href="https://www.bestpractices.dev/projects/18247">
    <img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/18247/badge">
  </a>
  <a href="https://github.com/1lker/openCompliance/releases/latest">
    <img alt="Latest release" src="https://img.shields.io/github/v/release/1lker/openCompliance?display_name=tag">
  </a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/home-dark.png">
    <img src="docs/images/home.png" alt="Home: the next audit, overdue work, failed checks and audit requests in a summary band, then what needs attention and each active framework's progress" width="100%">
  </picture>
</p>

## Why Open Compliance

- **Yours to run.** Your evidence, credentials and audit records stay on your own server. No per-seat pricing, no vendor lock-in.
- **Evidence that proves itself.** Every check stores what it observed and which rule version judged it. Incomplete evidence never passes by default, and auditors can verify exported evidence offline.
- **Built for the people who do the work.** Each person sees only what is theirs to do, and auditors get a scoped, time-limited view of exactly the evidence you share.

## What it costs

Nothing for the software. Open Compliance is Apache 2.0, with no paid edition, no per-seat pricing and no hosted version to upsell you to.

| | Hosted compliance platform | Open Compliance |
| --- | --- | --- |
| Software | A yearly subscription, usually quoted by sales. Vanta's AWS Marketplace listing starts at $14,000 for 12 months, and the median Vanta contract reported by Vendr is $21,000 a year ([figures collected by soc2auditors.org](https://soc2auditors.org/insights/vanta-pricing/), checked 17 December 2026). | $0 |
| Where it runs | The vendor's cloud | Your own server: a small VM is enough, and the Oracle Cloud Always Free tier costs $0 |
| Your evidence and credentials | Held by the vendor | Stay with you |
| Single sign-on, SCIM, API, Trust Center | Depends on the plan | Included |
| The audit itself | Paid to an independent auditor | Paid to an independent auditor |

Open Compliance prepares you for the audit; it does not replace the auditor, and the audit opinion is theirs. What it replaces is the subscription. Side-by-side comparisons: [Vanta](https://secoa.ai/vanta-alternative), [Drata](https://secoa.ai/drata-alternative), [Secureframe](https://secoa.ai/secureframe-alternative).

## Features

Grouped the way the app's sidebar is.

**Overview**

- **Home.** The next audit, overdue work, failed checks and audit requests at a glance, then what needs attention and each active framework's progress.
- **My work and Inbox.** Everyone gets one list of what is overdue, due soon and waiting on them, plus an inbox, a daily email digest and Slack, Teams or webhook alerts.

**Evidence**

- **57 read-only connectors.** AWS, Azure, Google Cloud, GitHub, GitLab, Bitbucket, Okta, Microsoft Entra ID, Google Workspace, Jamf, Intune, CrowdStrike, Snyk, Datadog, Slack, Jira and more collect evidence on a schedule. Custom checks can push results through the API.
- **Checks, tests and documents.** Every check stores what it observed and which rule version judged it. Evidence requests, uploaded documents, retention and a vulnerability register sit beside them.

**Program**

- **30 frameworks.** SOC 2 (all five Trust Services Categories), ISO/IEC 27001, 27701 and 42001, ISO 22301, PCI DSS, NIST CSF 2.0, NIST SP 800-53 and 800-171, HIPAA, GDPR, UK GDPR, PIPEDA, CCPA/CPRA, NIS2, DORA, EU AI Act, Cyber Resilience Act, FedRAMP, CMMC 2.0, NYDFS 500, FTC Safeguards, Essential Eight, Cyber Essentials, NIST AI RMF, KVKK and more, or your own pack. Starter controls come mapped to each framework.
- **Controls and policies.** Controls with owners, review dates and evidence health. Policies with an editor, named approvers, signatures and acknowledgements.
- **Risks, vendors and governance.** A risk register with a matrix and treatments, vendor reviews with subprocessors and agreements, contractual obligations and an AI systems register.
- **Incidents, changes and access reviews.** Incident timelines, response and recovery exercises, follow-ups, change records, corrective actions, and access reviews started from connected accounts or an imported list.
- **Privacy.** Processing activities with impact assessments, data subject requests with deadlines, and a cookie banner with consent records.

**Audits**

- **Audits.** Invite auditors with scoped, time-boxed access, track their follow-ups and findings, and export a signed handoff package they can verify offline. Internal audits, management reviews and security questionnaires too.
- **Trust Center.** A public security page for your customers, on its own domain if you like, with published documents, updates visitors can subscribe to, and a form for privacy requests. No sign-in or API surface is exposed.

**Settings and access**

- **Sign-in.** Invitation links, OpenID Connect with MFA, SAML single sign-on per workspace and SCIM 2.0 provisioning. Separate roles for your team, auditors, testers and policy signers, custom roles, and a full activity log.
- **Automation and AI.** A versioned API with scoped tokens, the `oc` command-line client for scripts and CI, task sync with Linear and Asana, and an MCP server so AI assistants can answer questions about your program and, when a member allows it, comment on its records.
- **Your brand and language.** Your logo in the app, the Trust Center, emails and exports, an interface in nine languages, and a public Trust Center visitors can read in fourteen.

<table>
  <tr>
    <td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/controls-dark.png"><img src="docs/images/controls.png" alt="Controls grouped by what needs attention, with owners, mapped requirements and evidence state"></picture></td>
    <td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/record-dark.png"><img src="docs/images/record.png" alt="A control's page with its evidence items, linked checks and a properties panel"></picture></td>
  </tr>
  <tr>
    <td align="center">Controls, with what needs attention first</td>
    <td align="center">A record page: evidence, checks and properties together</td>
  </tr>
  <tr>
    <td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/frameworks-dark.png"><img src="docs/images/frameworks.png" alt="Frameworks: three active with their progress, and the rest ready to add"></picture></td>
    <td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/trust-center-dark.png"><img src="docs/images/trust-center.png" alt="Trust Center settings: the public page address, what is ready to share and what visitors can see"></picture></td>
  </tr>
  <tr>
    <td align="center">30 frameworks, ready to add</td>
    <td align="center">A Trust Center for your customers</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/evidence.png" alt="A check with its rule, coverage and the observations behind it"></td>
    <td width="50%"><img src="docs/images/audits.png" alt="Audit engagements with review progress"></td>
  </tr>
  <tr>
    <td align="center">Evidence that shows what was checked and why</td>
    <td align="center">Audits with your auditor in the same place</td>
  </tr>
</table>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/phone-dark.png">
    <img src="docs/images/phone-light.png" alt="Home, Controls, a control's page and Frameworks on a 360 px wide phone" width="100%">
  </picture>
  <br>Every screen works on a phone.
</p>

## Languages

The interface ships in English, Turkish, German, French, Spanish, Italian, Brazilian Portuguese, Dutch and Japanese. Each member picks a language under **Settings → Account**, or leaves it on **Auto** to follow the browser; a workspace administrator sets the default. A text not translated yet appears in English. See [languages](docs/languages.md) to add or improve a translation.

## Quick start

You need Docker Engine 28 or newer with Compose. This runs the published image of the latest release, with the Compose files of the same release, so nothing is built on your machine:

```sh
git clone --depth 1 --branch v0.1.5 https://github.com/1lker/openCompliance.git
cd openCompliance
export OPEN_COMPLIANCE_VERSION=0.1.5
export OPEN_COMPLIANCE_POSTGRES_PASSWORD=$(openssl rand -hex 24)
docker compose -f compose.yaml -f compose.image.yaml up -d
```

Open [http://127.0.0.1:3000](http://127.0.0.1:3000). The first start prints a one-time setup link that makes you the administrator:

```sh
docker compose logs app | grep -A1 "no administrator yet"
```

Want to look around first? Open the [live demo](https://compliance.secoa.ai): a read-only workspace with fictional records where you pick a role and click through every page. Or start the demo workspace with synthetic data on port 3001, with the same password variable set:

```sh
OPEN_COMPLIANCE_PORT=3001 docker compose -f compose.yaml -f compose.image.yaml -f compose.demo.yaml up -d
```

To follow `main` instead, clone without `--branch` and set `OPEN_COMPLIANCE_VERSION=main`; to build from source, leave out `-f compose.image.yaml` and add `--build`. What `main` holds beyond the release is under Unreleased in [CHANGELOG.md](CHANGELOG.md).

For HTTPS, single sign-on, external PostgreSQL, backups and every setting, see the [self-hosting guide](docs/self-hosting.md). On Kubernetes, install the Helm chart published with each release: see [Kubernetes with Helm](docs/helm.md).

## Deploy to your cloud

One step creates a server in your own account with HTTPS, a separate data disk and nightly backups. You enter a region, a domain and an email.

| Cloud | Deploy | Runs on |
| --- | --- | --- |
| Google Cloud | [![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://shell.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https://github.com/1lker/openCompliance&cloudshell_git_branch=main&cloudshell_workspace=deploy/cloud/gcp&cloudshell_tutorial=tutorial.md&show=terminal) | e2-small, or the free e2-micro |
| AWS | [CloudFormation template](deploy/cloud/README.md#aws) | t3.small |
| Oracle Cloud | [![Deploy to Oracle Cloud](https://oci-resourcemanager-plugin.plugins.oci.oraclecloud.com/latest/deploy-to-oracle-cloud.svg)](https://cloud.oracle.com/resourcemanager/stacks/create?zipUrl=https://github.com/1lker/openCompliance/releases/latest/download/opencompliance-oracle-stack.zip) | Arm A1, $0 in the Always Free tier |

Details, costs and updates: [deploy/cloud](deploy/cloud/README.md).

## Documentation

The docs are published at [1lker.github.io/openCompliance/docs](https://1lker.github.io/openCompliance/docs/) and live in [`docs/`](docs/README.md).

- Get started: [install](docs/install.md), [first framework](docs/first-framework.md), [first connector](docs/first-connector.md), [first audit](docs/first-audit.md)
- [Self-hosting](docs/self-hosting.md): install, HTTPS, external PostgreSQL, Trust Center domain, settings
- [Kubernetes with Helm](docs/helm.md)
- [Sign-in and access](docs/sign-in-and-access.md): members, roles, invitations and OpenID Connect, with [SAML](docs/saml.md) and [SCIM provisioning](docs/api.md#scim-20-provisioning)
- [Connector setup](docs/connector-setup.md): credentials and permissions for each integration
- [Embed Open Compliance in another platform](docs/embedding.md)
- [API tokens](docs/api.md), the [`oc` command-line client](docs/cli.md) and [AI assistants](docs/api.md#ai-assistants-mcp-server)
- [Languages](docs/languages.md)
- [Backup, restore and upgrade](docs/workspace-recovery.md)
- [All documentation](docs/README.md)

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) to get started, and [docs/development.md](docs/development.md) for the build and test commands. Every pull request needs green checks and a review from a [code owner](.github/CODEOWNERS).

Where the project is going: [ROADMAP.md](ROADMAP.md). Questions and ideas are welcome in [Discussions](https://github.com/1lker/openCompliance/discussions).

Found a security issue? Please report it privately, as described in [SECURITY.md](SECURITY.md).

We aim for WCAG 2.2 AA. [ACCESSIBILITY.md](ACCESSIBILITY.md) says what we check today, what is still missing, and how to report a barrier.

If Open Compliance saves your team time, you can support it through [GitHub Sponsors](https://github.com/sponsors/1lker). A star helps too.

## License

[Apache License 2.0](LICENSE). The interface is built on [Astryx](https://github.com/meta/astryx) by Meta Open Source (MIT); see [DESIGN.md](DESIGN.md).
