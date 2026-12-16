# Documentation

## Get started

1. [Install Open Compliance](install.md)
2. [Your first framework](first-framework.md)
3. [Your first connector](first-connector.md)
4. [Your first audit](first-audit.md)

## Use Open Compliance

- [Scope and controls](controls.md)
- [Risks and treatment](risks.md)
- [Policies and acknowledgements](policies.md)
- [People and access reviews](access-reviews.md)
- [Incidents and findings](response.md)
- [Privacy requests](privacy.md)
- [Trust Center and questionnaires](trust-center.md)
- [Concepts](concepts.md) and [glossary](glossary.md)

## Run it

- [Self-hosting](self-hosting.md): local and demo installs, deployment checks, external PostgreSQL, HTTPS, the Trust Center on its own address, resource limits and workspace settings
- [Install and upgrade on Kubernetes with Helm](helm.md)
- [Install on Google Cloud, AWS or Oracle Cloud](../deploy/cloud/README.md): one-step installs with HTTPS and nightly backups
- [Backup, restore and upgrade](workspace-recovery.md)
- [Recovery drill](recovery-drill.md): the last lost-server exercise, its timings and findings
- [Optional Compose overlays](../deploy/compose/README.md): external PostgreSQL and connector secrets
- [Operations](operations.md): health probes, metrics, logs and alerting
- [Scheduled security scans](security-scans.md)

## Sign-in and people

- [Sign-in, members and access](sign-in-and-access.md): invitations, sign-in codes, auditor access and single sign-on with OIDC
- [Permissions](permissions.md): what each role can see and do

## Connectors

- [Connector setup](connector-setup.md): every connector's credentials, permissions and checks
- Guides for [Jamf Pro](jamf-pro-setup.md), [Kandji (Iru)](kandji-setup.md), [Microsoft Intune](microsoft-intune-setup.md), [Qualys VMDR](qualys-vmdr-setup.md), [Snowflake](snowflake-setup.md), [Snyk](snyk-setup.md) and [Tenable VM](tenable-vm-setup.md)

## Features

- [Framework packs](framework-packs.md)
- [Import from another platform](migrations.md): controls, evidence, policies and mappings
- [Evidence documents](evidence-documents.md)
- [Vendor register](vendor-register.md)
- [Notifications](notifications.md): email digests, Slack, Teams and signed webhooks
- [API tokens](api.md): the versioned API, custom rules and evidence uploads
- [Verify evidence offline](offline-verification.md): evidence bundles and signed audit handoff packages
- [Change approval example](approval-example.md): a synthetic workspace with one member per role

## Contribute

- [Contributing guide](../CONTRIBUTING.md)
- [Development](development.md): build and test commands, Windows, CI
- [Glossary](glossary.md): the compliance terms used in the code and the interface
- [Accessibility](../ACCESSIBILITY.md): our target, what we check and how to report a barrier
- [Design language](../DESIGN.md) and the [Astryx workflow audit](astryx-workflow-and-theme-audit.md)
- [Connector and check plan](connector-and-check-plan.md)
- [Maintainers](maintainers.md): repository settings and release steps
- Decisions: [runtime](decisions/0001-runtime.md), [authentication](decisions/0002-authentication.md), [cloud install](decisions/0003-cloud-install.md)
