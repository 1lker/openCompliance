<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/mark-dark.svg">
    <img src="docs/brand/mark-light.svg" alt="" width="72" height="72">
  </picture>
</p>

<h1 align="center">Open Compliance</h1>

<p align="center">
  Open-source, self-hosted compliance automation for SOC 2, ISO 27001, GDPR and 27 more frameworks.<br>
  Connect your tools, collect evidence on a schedule and give your auditor everything in one place.
</p>

<p align="center">
  <a href="https://compliance.secoa.ai"><strong>Live demo</strong></a> ·
  <a href="#quick-start"><strong>Quick start</strong></a> ·
  <a href="#deploy-to-your-cloud"><strong>Deploy to your cloud</strong></a> ·
  <a href="https://secoa.ai/docs"><strong>Documentation</strong></a> ·
  <a href="https://secoa.ai"><strong>Website</strong></a>
</p>

<p align="center">
  <a href="https://github.com/1lker/openCompliance/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/1lker/openCompliance?display_name=tag"></a>
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-blue"></a>
  <a href="https://github.com/1lker/openCompliance/actions/workflows/checks.yml"><img alt="Checks" src="https://github.com/1lker/openCompliance/actions/workflows/checks.yml/badge.svg"></a>
  <a href="https://www.bestpractices.dev/projects/18247"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/18247/badge"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/1lker/openCompliance"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/1lker/openCompliance/badge"></a>
  <a href="https://github.com/1lker/openCompliance"><img alt="GitHub stars" src="https://img.shields.io/github/stars/1lker/openCompliance?style=social"></a>
</p>

<p align="center">
  <a href="https://compliance.secoa.ai">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.png">
      <img src="docs/images/hero.png" alt="Home in Open Compliance: the next audit, failed tests and audit requests, then what needs attention and each active framework's progress" width="100%">
    </picture>
  </a>
</p>

> **Alpha.** Screens and features still change quickly between releases. Keep backups, and read the upgrade notes in the [changelog](CHANGELOG.md) before you update. See [release stages](docs/maintainers.md#release-stages).

## Why Open Compliance

- **Yours to run.** Your evidence, credentials and audit records stay on your own server. No per-seat pricing, no vendor lock-in.
- **Evidence that proves itself.** Every check stores what it observed and which rule version judged it. Incomplete evidence never passes by default, and auditors can verify exported evidence offline.
- **Built for the people who do the work.** Each person sees only what is theirs to do, and auditors get a scoped, time-limited view of exactly the evidence you share.

## Quick start

You need Git, Bash, OpenSSL and Docker Engine 28 or newer with Compose. This runs the published image of the latest release, with the Compose files of the same release, so nothing is built on your machine:

```sh
git clone --depth 1 --branch v0.6.0 https://github.com/1lker/openCompliance.git
cd openCompliance
scripts/setup.sh
docker compose up -d --wait
```

`scripts/setup.sh` saves the settings in `.env` and makes the server's encryption secret in `secrets/`, once. Keep a copy of both in your password manager.

Open [http://127.0.0.1:3000](http://127.0.0.1:3000). The first start prints a one-time setup link that makes you the administrator:

```sh
docker compose logs app | grep -A1 "no administrator yet"
```

The link works once, so set a password under **Settings → Account** while you are signed in. If you are the only administrator and get locked out, `docker compose exec app open-compliance-api sign-in-code` prints a new code.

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

## See it work

<p align="center">
  <a href="https://compliance.secoa.ai">
    <img src="docs/images/demo.gif" alt="A short tour of the live demo: install with Docker Compose, Home, previewing a framework, controls, connectors, an AWS connector's tests, evidence and the public Trust Center." width="100%">
  </a>
</p>

### Connect your tools

59 read-only connectors collect evidence on a schedule, from AWS, Google Cloud and Azure to GitHub, Okta, Jira and Slack.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-connectors-dark.png">
    <img src="docs/images/feature-connectors.png" alt="The AWS connector: its account, schedule and the result of each of its tests" width="100%">
  </picture>
</p>

### See what fails, and why it matters

Every test names the resources behind a failure, what it checks and why it matters. What could not be read says so; it never counts as a pass.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-test-dark.png">
    <img src="docs/images/feature-test.png" alt="A failed test: which administrator has no MFA, and what the test checks" width="100%">
  </picture>
</p>

### Map a control once, use it in every framework

30 frameworks ship with their requirements and starter controls. One control and its evidence can answer SOC 2, ISO 27001 and GDPR together.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-frameworks-dark.png">
    <img src="docs/images/feature-frameworks.png" alt="SOC 2 with its categories and ISO/IEC 27001, each with its requirements met and controls with current evidence" width="100%">
  </picture>
</p>

### Work with your auditor in the same place

Auditors see exactly the evidence you share, for as long as you allow, and raise requests and findings next to it.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-audit-dark.png">
    <img src="docs/images/feature-audit.png" alt="An audit engagement with the auditor's review progress" width="100%">
  </picture>
</p>

### Show customers where you stand

A public Trust Center on your own domain, with the documents you publish and a form to request the private ones.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-trust-center-dark.png">
    <img src="docs/images/feature-trust-center.png" alt="A public Trust Center with its frameworks in progress, published documents and a request access button" width="100%">
  </picture>
</p>

### Take it with you

Every screen works on a phone.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/phone-dark.png">
    <img src="docs/images/phone-light.png" alt="Home, Controls, a control's page and Frameworks on a 360 px wide phone" width="100%">
  </picture>
</p>

## Everything included

| | |
| --- | --- |
| **Home, My work and Inbox** | The next audit, overdue work, failed tests and audit requests at a glance. One list per person of what is overdue, due soon and waiting on them, with a daily email digest and Slack, Teams or webhook alerts. |
| **Connectors** | AWS, Azure, Google Cloud, GitHub, GitLab, Bitbucket, Okta, Microsoft Entra ID, Google Workspace, Jamf, Intune, CrowdStrike, Snyk, Datadog, Slack, Jira and [more](docs/connector-setup.md). Prowler scans and people lists come in as files, and custom checks can push results through the API. |
| **Evidence** | Evidence requests, uploaded documents, retention and a vulnerability register beside the automated tests. |
| **Frameworks** | SOC 2 (all five Trust Services Categories), ISO/IEC 27001, 27701 and 42001, ISO 22301, PCI DSS, NIST CSF 2.0, NIST SP 800-53 and 800-171, HIPAA, GDPR, UK GDPR, PIPEDA, CCPA/CPRA, NIS2, DORA, EU AI Act, Cyber Resilience Act, FedRAMP, CMMC 2.0, NYDFS 500, FTC Safeguards, Essential Eight, Cyber Essentials, NIST AI RMF, KVKK and [more](docs/framework-packs.md), or your own pack. |
| **Controls and policies** | Controls with owners, review dates and evidence health. Policies with an editor, named approvers, signatures and acknowledgements. |
| **Risks, vendors and governance** | A risk register with a matrix and treatments, vendor reviews with subprocessors and agreements, contractual obligations, an AI systems register and a business impact analysis with recovery targets. |
| **Incidents, changes and access reviews** | Incident timelines, response and recovery exercises, follow-ups, change records, corrective actions, and access reviews started from connected accounts or an imported list. |
| **Privacy** | Processing activities with impact assessments, data subject requests with deadlines, and a cookie banner with consent records. |
| **Audits** | Scoped, time-boxed auditor access, follow-ups and findings, and a signed handoff package auditors can verify offline. Internal audits, management reviews and security questionnaires too. |
| **Trust Center** | Published documents, updates visitors can subscribe to, a form for privacy requests and three page designs. No sign-in or API surface is exposed. |
| **Sign-in and roles** | Invitation links, passwords with a second step, passkeys, OpenID Connect with MFA, SAML single sign-on per workspace and SCIM 2.0 provisioning. Separate roles for your team, auditors, testers and policy signers, custom roles, and a full activity log. |
| **Automation and AI** | A versioned API with scoped tokens, the [`oc` command-line client](docs/cli.md) for scripts and CI, a [check of Terraform plans](docs/infrastructure-code.md) in pull requests, task sync with Linear and Asana, and an [MCP server](docs/api.md#ai-assistants-mcp-server): AI assistants read what their member may read and, when the member allows it, comment, create tasks and manage records. |
| **Your brand and language** | Your logo in the app, the Trust Center, emails and exports. The interface in English, Turkish, German, French, Spanish, Italian, Brazilian Portuguese, Dutch and Japanese, the public Trust Center in fourteen languages (see [languages](docs/languages.md)). |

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

## Documentation

Published at [secoa.ai/docs](https://secoa.ai/docs), with the sources in [`docs/`](docs/README.md).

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
- **Contributors:** thank you to our friends at [Valiente Technologies](https://valiente.com.tr/) and [otuva](https://github.com/otuva), who contribute security research to the project.
- **Support the project:** a star on GitHub helps other people find it.

## License

[Apache License 2.0](LICENSE). Built with Rust and React; the interface is built on [Astryx](https://github.com/meta/astryx) by Meta Open Source (MIT); see [DESIGN.md](DESIGN.md).
