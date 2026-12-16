<h1 align="center">Open Compliance</h1>

<p align="center">
  Open-source, self-hosted compliance automation for SOC 2, ISO 27001, GDPR and 21 more frameworks.<br>
  <a href="https://secoa.ai"><strong>Website</strong></a> ·
  <a href="#quick-start"><strong>Quick start</strong></a> ·
  <a href="#deploy-to-your-cloud"><strong>Deploy to your cloud</strong></a> ·
  <a href="docs/README.md"><strong>Docs</strong></a>
</p>

<p align="center">
  <a href="#quick-start">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/images/banner-dark.png">
      <img src="docs/images/banner-light.png" alt="Open Compliance: compliance, automated, on your own servers. 22 frameworks, 40 connectors, self-hosted, Apache 2.0. Screens of Frameworks, Controls and Evidence." width="100%">
    </picture>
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
  <img src="docs/images/tour.gif" alt="A short tour: Home, a failed check with its evidence, a control with its owner and health, Frameworks and Audits" width="100%">
</p>

## Why Open Compliance

- **Yours to run.** Your evidence, credentials and audit records stay on your own server. No per-seat pricing, no vendor lock-in.
- **Evidence that proves itself.** Every check stores what it observed and which rule version judged it. Incomplete evidence never passes by default, and auditors can verify exported evidence offline.
- **Built for the people who do the work.** Each person sees only what is theirs to do, and auditors get a scoped, time-limited view of exactly the evidence you share.

## Features

- **24 frameworks.** SOC 2 (all five Trust Services Categories), ISO/IEC 27001, PCI DSS, NIST CSF 2.0, NIST SP 800-53 and 800-171, HIPAA, GDPR, UK GDPR, PIPEDA, CCPA/CPRA, NIS2, DORA, EU AI Act, Cyber Resilience Act, FedRAMP, CMMC 2.0, NYDFS 500, FTC Safeguards, Essential Eight, Cyber Essentials, NIST AI RMF, KVKK and more. Starter controls come mapped to each framework.
- **40 read-only connectors.** AWS, Azure, Google Cloud, GitHub, GitLab, Bitbucket, Okta, Microsoft Entra ID, Google Workspace, Jamf, Intune, CrowdStrike, Snyk, Datadog, Slack, Jira and more collect evidence on a schedule. Custom checks can push results through the API.
- **Your whole program.** Controls, tests, evidence and requests, policies with acknowledgements, risks, vendors, incidents, changes, vulnerabilities, access reviews, privacy records and the Statement of Applicability.
- **Audits.** Invite auditors with scoped, time-boxed access, track their follow-ups and findings, and export a signed handoff package they can verify offline. Internal audits too.
- **Trust Center.** A public security page for your customers, served on its own domain if you like, with no sign-in or API surface exposed.
- **My work.** Everyone gets one list of what is overdue, due soon and waiting on them, plus a daily email digest and Slack, Teams or webhook alerts.
- **Access.** Single sign-on with OpenID Connect and MFA, invitation links, separate roles for your team, auditors, testers and policy signers, and a full activity log.
- **Automation and AI.** A versioned API with scoped tokens, and an MCP server so AI assistants can answer questions about your program and, when a member allows it, comment on its records.

<table>
  <tr>
    <td width="50%"><img src="docs/images/evidence.png" alt="A check with its rule, coverage and the observations behind it"></td>
    <td width="50%"><img src="docs/images/controls.png" alt="Controls with owners, mapped requirements and evidence state"></td>
  </tr>
  <tr>
    <td align="center">Evidence that shows what was checked and why</td>
    <td align="center">Controls with owners, review dates and evidence state</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/frameworks.png" alt="22 frameworks with readiness for the active ones"></td>
    <td width="50%"><img src="docs/images/audits.png" alt="Audit engagements with review progress"></td>
  </tr>
  <tr>
    <td align="center">22 frameworks, ready to activate</td>
    <td align="center">Audits with your auditor in the same place</td>
  </tr>
</table>

## Quick start

You need Docker Engine 28 or newer with Compose.

```sh
git clone https://github.com/1lker/openCompliance.git
cd openCompliance
export OPEN_COMPLIANCE_POSTGRES_PASSWORD=$(openssl rand -hex 24)
docker compose up --build -d
```

Open [http://127.0.0.1:3000](http://127.0.0.1:3000). The first start prints a one-time setup link that makes you the administrator:

```sh
docker compose logs app | grep -A1 "no administrator yet"
```

Want to look around first? Start the demo workspace with synthetic data on port 3001:

```sh
docker compose -f compose.yaml -f compose.demo.yaml up --build -d
```

For HTTPS, single sign-on, external PostgreSQL, backups and every setting, see the [self-hosting guide](docs/self-hosting.md).

## Deploy to your cloud

One step creates a server in your own account with HTTPS, a separate data disk and nightly backups. You enter a region, a domain and an email.

| Cloud | Deploy | Runs on |
| --- | --- | --- |
| Google Cloud | [![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://shell.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https://github.com/1lker/openCompliance&cloudshell_git_branch=main&cloudshell_workspace=deploy/cloud/gcp&cloudshell_tutorial=tutorial.md&show=terminal) | e2-small, or the free e2-micro |
| AWS | [CloudFormation template](deploy/cloud/README.md#aws) | t3.small |
| Oracle Cloud | [![Deploy to Oracle Cloud](https://oci-resourcemanager-plugin.plugins.oci.oraclecloud.com/latest/deploy-to-oracle-cloud.svg)](https://cloud.oracle.com/resourcemanager/stacks/create?zipUrl=https://github.com/1lker/openCompliance/releases/latest/download/opencompliance-oracle-stack.zip) | Arm A1, $0 in the Always Free tier |

Details, costs and updates: [deploy/cloud](deploy/cloud/README.md).

## Documentation

- [Kubernetes with Helm](docs/helm.md)
- [Self-hosting](docs/self-hosting.md): install, HTTPS, external PostgreSQL, Trust Center domain, settings
- [Sign-in and access](docs/sign-in-and-access.md): members, roles, invitations, single sign-on
- [Connector setup](docs/connector-setup.md): credentials and permissions for each integration
- [Backup, restore and upgrade](docs/workspace-recovery.md)
- [All documentation](docs/README.md)

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) to get started, and [docs/development.md](docs/development.md) for the build and test commands. Every pull request needs green checks and a review from a [code owner](.github/CODEOWNERS).

Found a security issue? Please report it privately, as described in [SECURITY.md](SECURITY.md).

We aim for WCAG 2.2 AA. [ACCESSIBILITY.md](ACCESSIBILITY.md) says what we check today, what is still missing, and how to report a barrier.

If Open Compliance saves your team time, you can support it through [GitHub Sponsors](https://github.com/sponsors/1lker). A star helps too.

## License

[Apache License 2.0](LICENSE). The interface is built on [Astryx](https://github.com/meta/astryx) by Meta Open Source (MIT); see [DESIGN.md](DESIGN.md).
