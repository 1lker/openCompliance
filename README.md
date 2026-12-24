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
  <a href="https://1lker.github.io/openCompliance/"><strong>Website</strong></a> ·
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
  <a href="https://github.com/1lker/openCompliance/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/1lker/openCompliance?display_name=tag"></a>
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-blue"></a>
  <a href="https://github.com/1lker/openCompliance/actions/workflows/checks.yml"><img alt="Checks" src="https://github.com/1lker/openCompliance/actions/workflows/checks.yml/badge.svg"></a>
  <a href="https://www.bestpractices.dev/projects/18247"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/18247/badge"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/1lker/openCompliance"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/1lker/openCompliance/badge"></a>
  <a href="https://github.com/1lker/openCompliance/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/1lker/openCompliance?style=social"></a>
</p>

> **Alpha.** Screens and features still change quickly between releases. Keep backups, and read the upgrade notes in the [changelog](CHANGELOG.md) before you update. See [release stages](docs/maintainers.md#release-stages).

## Why Open Compliance

- **Yours to run.** Your evidence, credentials and audit records stay on your own server. No per-seat pricing, no vendor lock-in.
- **Evidence that proves itself.** Every check stores what it observed and which rule version judged it. Incomplete evidence never passes by default, and auditors can verify exported evidence offline.
- **Built for the people who do the work.** Each person sees only what is theirs to do, and auditors get a scoped, time-limited view of exactly the evidence you share.

## Quick start

You need Docker Engine 28 or newer with Compose. This runs the published image of the latest release, with the Compose files of the same release, so nothing is built on your machine:

```sh
git clone --depth 1 --branch v0.3.0 https://github.com/1lker/openCompliance.git
cd openCompliance
scripts/setup.sh
docker compose up -d --wait
```

`scripts/setup.sh` saves the settings in `.env` and makes the server's encryption secret in `secrets/`, once. Keep a copy of both in your password manager.

Open [http://127.0.0.1:3000](http://127.0.0.1:3000). The first start prints a one-time setup link that makes you the administrator:

```sh
docker compose logs app | grep -A1 "no administrator yet"
```

Want to look around first? Open the [live demo](https://compliance.secoa.ai): a read-only workspace with fictional records where you pick a role and click through every page. Or start the demo workspace with synthetic data on port 3001, from the same folder:

```sh
OPEN_COMPLIANCE_PORT=3001 docker compose -f compose.yaml -f compose.image.yaml -f compose.demo.yaml up -d
```

Installed with 0.1.5 or earlier? [Add uploads and saved connector credentials](docs/install.md#add-storage-to-a-server-you-already-have) to it. To follow `main` instead, clone without `--branch`; to build from source, see [Install](docs/install.md#start-a-local-server). What `main` holds beyond the release is under Unreleased in [CHANGELOG.md](CHANGELOG.md). For HTTPS, single sign-on, external PostgreSQL, backups and every setting, see the [self-hosting guide](docs/self-hosting.md); on Kubernetes, use the [Helm chart](docs/helm.md).

## Deploy to your cloud

One step creates a server in your own account with HTTPS, a separate data disk and nightly backups. You enter a region, a domain and an email. Details, costs and updates: [deploy/cloud](deploy/cloud/README.md).

| Cloud | Deploy | Runs on |
| --- | --- | --- |
| Google Cloud | [![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://shell.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https://github.com/1lker/openCompliance&cloudshell_git_branch=main&cloudshell_workspace=deploy/cloud/gcp&cloudshell_tutorial=tutorial.md&show=terminal) | e2-small, or the free e2-micro |
| AWS | [CloudFormation template](deploy/cloud/README.md#aws) | t3.small |
| Oracle Cloud | [![Deploy to Oracle Cloud](https://oci-resourcemanager-plugin.plugins.oci.oraclecloud.com/latest/deploy-to-oracle-cloud.svg)](https://cloud.oracle.com/resourcemanager/stacks/create?zipUrl=https://github.com/1lker/openCompliance/releases/latest/download/opencompliance-oracle-stack.zip) | Arm A1, $0 in the Always Free tier |

## Features

<table>
  <tr>
    <td width="50%" valign="top"><b>Home, My work and Inbox</b><br>The next audit, overdue work, failed checks and audit requests at a glance. Everyone gets one list of what is overdue, due soon and waiting on them, plus an inbox, a daily email digest and Slack, Teams or webhook alerts.</td>
    <td width="50%" valign="top"><b>57 read-only connectors</b><br>AWS, Azure, Google Cloud, GitHub, GitLab, Bitbucket, Okta, Microsoft Entra ID, Google Workspace, Jamf, Intune, CrowdStrike, Snyk, Datadog, Slack, Jira and more collect evidence on a schedule. Custom checks can push results through the API.</td>
  </tr>
  <tr>
    <td valign="top"><b>Checks, tests and documents</b><br>Every check stores what it observed and which rule version judged it. Evidence requests, uploaded documents, retention and a vulnerability register sit beside them.</td>
    <td valign="top"><b>30 frameworks</b><br>SOC 2 (all five Trust Services Categories), ISO/IEC 27001, 27701 and 42001, ISO 22301, PCI DSS, NIST CSF 2.0, NIST SP 800-53 and 800-171, HIPAA, GDPR, UK GDPR, PIPEDA, CCPA/CPRA, NIS2, DORA, EU AI Act, Cyber Resilience Act, FedRAMP, CMMC 2.0, NYDFS 500, FTC Safeguards, Essential Eight, Cyber Essentials, NIST AI RMF, KVKK and <a href="docs/framework-packs.md">more</a>, or your own pack. Starter controls come mapped to each framework.</td>
  </tr>
  <tr>
    <td valign="top"><b>Controls and policies</b><br>Controls with owners, review dates and evidence health. Policies with an editor, named approvers, signatures and acknowledgements.</td>
    <td valign="top"><b>Risks, vendors and governance</b><br>A risk register with a matrix and treatments, vendor reviews with subprocessors and agreements, contractual obligations and an AI systems register.</td>
  </tr>
  <tr>
    <td valign="top"><b>Incidents, changes and access reviews</b><br>Incident timelines, response and recovery exercises, follow-ups, change records, corrective actions, and access reviews started from connected accounts or an imported list.</td>
    <td valign="top"><b>Privacy</b><br>Processing activities with impact assessments, data subject requests with deadlines, and a cookie banner with consent records.</td>
  </tr>
  <tr>
    <td valign="top"><b>Audits</b><br>Invite auditors with scoped, time-boxed access, track their follow-ups and findings, and export a signed handoff package they can verify offline. Internal audits, management reviews and security questionnaires too.</td>
    <td valign="top"><b>Trust Center</b><br>A public security page for your customers, on its own domain if you like, with published documents, updates visitors can subscribe to, and a form for privacy requests. No sign-in or API surface is exposed.</td>
  </tr>
  <tr>
    <td valign="top"><b>Sign-in and roles</b><br>Invitation links, OpenID Connect with MFA, SAML single sign-on per workspace and SCIM 2.0 provisioning. Separate roles for your team, auditors, testers and policy signers, custom roles, and a full activity log.</td>
    <td valign="top"><b>Automation and AI</b><br>A versioned API with scoped tokens, the <code>oc</code> command-line client for scripts and CI, task sync with Linear and Asana, and an MCP server so AI assistants can answer questions about your program and, when a member allows it, comment on its records.</td>
  </tr>
  <tr>
    <td colspan="2" valign="top"><b>Your brand and language</b><br>Your logo in the app, the Trust Center, emails and exports. The interface ships in English, Turkish, German, French, Spanish, Italian, Brazilian Portuguese, Dutch and Japanese, and the public Trust Center in fourteen languages; a text not translated yet appears in English. Each member picks a language under <b>Settings → Account</b>, or leaves it on <b>Auto</b> to follow the browser; a workspace administrator sets the default (see <a href="docs/languages.md">languages</a>).</td>
  </tr>
</table>

## Screenshots

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/home-dark.png">
    <img src="docs/images/home.png" alt="Home: the next audit, overdue work, failed checks and audit requests in a summary band, then what needs attention and each active framework's progress" width="100%">
  </picture>
</p>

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

## What it costs

Nothing for the software. Open Compliance is Apache 2.0, with no paid edition, no per-seat pricing and no hosted version to upsell you to.

| | Hosted compliance platform | Open Compliance |
| --- | --- | --- |
| Software | A yearly subscription, usually quoted by sales. Vanta's AWS Marketplace listing starts at $14,000 for 12 months, and the median Vanta contract reported by Vendr is $21,000 a year ([figures collected by soc2auditors.org](https://soc2auditors.org/insights/vanta-pricing/), checked 17 December 2026). | $0 |
| Where it runs | The vendor's cloud | Your own server: a small VM is enough, and the Oracle Cloud Always Free tier costs $0 |
| Your evidence and credentials | Held by the vendor | Stay with you |
| Single sign-on, SCIM, API, Trust Center | Depends on the plan | Included |
| The audit itself | Paid to an independent auditor | Paid to an independent auditor |

Open Compliance prepares you for the audit; it does not replace the auditor, and the audit opinion is theirs. What it replaces is the subscription. Side-by-side comparisons: [Vanta](https://1lker.github.io/openCompliance/vanta-alternative/), [Drata](https://1lker.github.io/openCompliance/drata-alternative/), [Secureframe](https://1lker.github.io/openCompliance/secureframe-alternative/).

## Documentation

Published at [1lker.github.io/openCompliance/docs](https://1lker.github.io/openCompliance/docs/), with the sources in [`docs/`](docs/README.md).

| Get started | Run it | Integrate |
| --- | --- | --- |
| [Install](docs/install.md) | [Self-hosting](docs/self-hosting.md) | [API tokens](docs/api.md) |
| [First framework](docs/first-framework.md) | [Kubernetes with Helm](docs/helm.md) | [`oc` command-line client](docs/cli.md) |
| [First connector](docs/first-connector.md) | [Sign-in and access](docs/sign-in-and-access.md), [SAML](docs/saml.md), [SCIM](docs/api.md#scim-20-provisioning) | [AI assistants (MCP)](docs/api.md#ai-assistants-mcp-server) |
| [First audit](docs/first-audit.md) | [Backup, restore and upgrade](docs/workspace-recovery.md) | [Embed in another platform](docs/embedding.md) |
| [Connector setup](docs/connector-setup.md) | [Languages](docs/languages.md) | [All documentation](docs/README.md) |

## Community

- **Contribute:** read [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/development.md](docs/development.md) for the build and test commands. Every pull request needs green checks and a review from a [code owner](.github/CODEOWNERS).
- **Plans and questions:** the [roadmap](ROADMAP.md), and [Discussions](https://github.com/1lker/openCompliance/discussions) for questions and ideas.
- **Security:** report a vulnerability privately, as described in [SECURITY.md](SECURITY.md).
- **Accessibility:** we aim for WCAG 2.2 AA; [ACCESSIBILITY.md](ACCESSIBILITY.md) says what we check today, what is still missing, and how to report a barrier.
- **Support the project:** through [GitHub Sponsors](https://github.com/sponsors/1lker). A star helps too.

## License

[Apache License 2.0](LICENSE). Built with Rust and React; the interface is built on [Astryx](https://github.com/meta/astryx) by Meta Open Source (MIT); see [DESIGN.md](DESIGN.md).
