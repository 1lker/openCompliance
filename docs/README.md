# Documentation

How to install, run and use Open Compliance: frameworks, controls, evidence, connectors, audits and the upkeep of your own server.

The guides describe the `main` branch. If you run a release, read them [as they were at that release](https://github.com/1lker/openCompliance/tags): open its tag and then the `docs` folder. The [changelog](../CHANGELOG.md) lists what came after it under **Unreleased**.

## Get started

1. [Install Open Compliance](install.md)
2. [Your first framework](first-framework.md)
3. [Your first connector](first-connector.md)
4. [Your first audit](first-audit.md)

## Use Open Compliance

- [Find your way around](find-your-way.md): Home, My work, the Inbox and the search window
- [Scope and controls](controls.md)
- [ISO 27001](iso-27001.md): the Statement of Applicability, the risk assessment and the records of clauses 4 to 10
- [HIPAA risk assessment](hipaa-risk-assessment.md)
- [Governance](governance.md): obligations, AI systems and the business impact analysis
- [Risks and treatment](risks.md)
- [Policies and acknowledgements](policies.md)
- [Tests and exceptions](tests.md): what a result means, which tests count, and what to do about a failure
- [People, onboarding and offboarding](people.md): where people come from, new hires, leavers and trainings
- [Access reviews](access-reviews.md): reviews from connected accounts or an exported list
- [Vulnerabilities](vulnerabilities.md): findings from scanners and penetration tests, with their deadlines
- [Changes](changes.md): approvals for changes made outside a code host
- [Internal audits, management reviews and trends](internal-audits.md)
- [Incidents, exercises and findings](response.md)
- [Privacy](privacy.md): processing activities, impact assessments, requests and the cookie banner
- [Trust Center and questionnaires](trust-center.md): public documents, updates, email subscriptions and privacy requests
- [Languages](languages.md): the nine interface languages and where to change yours
- [Concepts](concepts.md) and [glossary](glossary.md)

## Run it

- [Self-hosting](self-hosting.md): local and demo installs, deployment checks, external PostgreSQL, HTTPS, the Trust Center on its own address, resource limits and workspace settings
- [Hardening checklist](hardening.md): what the defaults protect and what to do yourself before you invite people
- [Install and upgrade on Kubernetes with Helm](helm.md)
- [Install on Google Cloud, AWS or Oracle Cloud](../deploy/cloud/README.md): one-step installs with HTTPS and nightly backups
- [Where to keep the server encryption secret](server-encryption.md): a mounted file or envelope encryption with a cloud key service, and [how to rotate it](encryption-rotation.md)
- [Backup, restore and upgrade](workspace-recovery.md)
- [Keep Open Compliance up to date](updates.md): image tags, updating by hand and automatic updates with Watchtower or Renovate
- [Recovery drill](recovery-drill.md): the last lost-server exercise, its timings and findings
- [Optional Compose overlays](../deploy/compose/README.md): external PostgreSQL and connector secrets
- [Operations](operations.md): health probes, metrics, logs and alerting
- [Cryptography inventory and post-quantum status](cryptography.md)
- [Scheduled security scans](security-scans.md)

## Sign-in and people

- [Sign-in, members and access](sign-in-and-access.md): invitations, sign-in codes, auditor access, what happens when somebody leaves, and single sign-on with OIDC
- [SAML single sign-on](saml.md): one identity provider per workspace, with a recovery administrator
- [SCIM 2.0 provisioning](api.md#scim-20-provisioning): create and deactivate members and map groups to access from your identity provider
- [Permissions](permissions.md): what each role can see and do

## Connectors

- [Connector setup](connector-setup.md): every connector's credentials, permissions and checks
- Guides for [Jamf Pro](jamf-pro-setup.md), [Kandji (Iru)](kandji-setup.md), [Microsoft Intune](microsoft-intune-setup.md), [Qualys VMDR](qualys-vmdr-setup.md), [Snowflake](snowflake-setup.md), [Snyk](snyk-setup.md) and [Tenable VM](tenable-vm-setup.md)

## Features

- [Framework packs](framework-packs.md)
- [Import data](migrations.md): controls, evidence, policies and mappings from another platform, or a list from a CSV file
- [Evidence documents](evidence-documents.md)
- [Signature requests](signature-requests.md): collect signatures on a policy or agreement PDF and verify the sealed file offline
- [Vendor register](vendor-register.md)
- [Notifications](notifications.md): email digests, Slack, Teams and signed webhooks
- [Embed Open Compliance in another platform](embedding.md): a backend with a service account and signed webhooks
- [AI drafting](ai-drafting.md): optional policy and questionnaire drafts with your own provider and key, off by default
- [API tokens](api.md): the versioned API, custom rules, evidence uploads and the MCP server for AI assistants
- [The oc command-line client](cli.md): read records, submit evidence, run connector checks and export an audit handoff from scripts and CI
- [Check infrastructure code before it goes live](infrastructure-code.md): which requirements a Terraform change would break, on your computer or in a pull request
- [Task sync and Slack commands](task-sync.md): Linear issues and Asana tasks that follow a task's owner and completion state
- [Verify evidence offline](offline-verification.md): evidence bundles and signed audit handoff packages
- [Change approval example](approval-example.md): a synthetic workspace with one member per role

## Contribute

- [Contributing guide](../CONTRIBUTING.md)
- [Development](development.md): build and test commands, Windows, CI
- [Glossary](glossary.md): the compliance terms used in the code and the interface
- [Translations](languages.md#add-or-improve-a-translation): add a language or improve one, with a glossary per language in [translation](translation)
- [Accessibility](../ACCESSIBILITY.md): our target, what we check and how to report a barrier
- [Design language](../DESIGN.md)
- [Connector and check plan](connector-and-check-plan.md)
- [Maintainers](maintainers.md): repository settings and release steps
- Decisions: [runtime](decisions/0001-runtime.md), [authentication](decisions/0002-authentication.md), [cloud install](decisions/0003-cloud-install.md)
