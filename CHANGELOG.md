# Changelog

What changed in each release, for the people who run Open Compliance. Every week a test upgrades a server with
data through the last two releases to `main` and restores it onto a new server (see
[Recovery drill](docs/recovery-drill.md)). Migrations only go forward: to go back, restore the
backup taken before the update into a new install ([Backup, restore, and upgrade](docs/workspace-recovery.md)).

## Unreleased

- Installed servers: `sudo opencompliance restore DIR --encryption-secret FILE` puts a backup on a new
  server and starts the app only when the evidence files match and the encryption secret opens what
  the backup holds sealed. `sudo opencompliance sign-in-code` gives an administrator a way back in
  after a restore, and `sudo opencompliance confirm production|drill` ends the pause on collection.
  `opencompliance status` shows a copy that is still paused and reads health on the port you set.
- Outbound TLS now offers X25519MLKEM768 first for TLS 1.3 and keeps classical groups and TLS 1.2 available.
  `check-deployment --live` reports the group negotiated with the app origin and warns if it is not hybrid.
- Documents: macro-free DOCX, PPTX and XLSX files are accepted by default. To turn them off, set
  `OPEN_COMPLIANCE_DOCUMENT_CONTENT_TYPES=application/pdf,image/png,image/jpeg,text/plain,text/csv`
  and restart the server. Office packages with macros, ActiveX or linked outside content (a remote
  template, another workbook, an online or linked video) are refused. Hyperlink addresses, embedded
  OLE objects, embedded HTML or RTF, DDE links and Excel data connections are not inspected. The same
  check now applies to training materials and to questionnaires that visitors upload on the Trust
  Center.

- Sign-in: a SAML sign-in and an access-code sign-in that arrive at the same moment for a member who has
  never signed in no longer end one of them with a server error.
- Responsibilities: a policy published from a template is owned by the holder of its main control's
  responsibility, the evidence request form suggests that holder as assignee, an audit engagement can share the
  holders and their changes for its period with the audit team, and every holder change is on Activity.
  Upgrade applies migration `0442_responsibility_defaults`.
- Audits: four more frozen populations (policy acknowledgements, check exceptions, remediation tasks and
  Google Workspace administrators), and each sample the audit team draws opens an evidence request unless the
  row is its own evidence. Upgrade applies migration `0433_audit_population_kinds`.
- Offboarding: a leaver's overdue access removals and tasks are on Home and My work and are announced
  once; a removal confirmation can carry a proof document; the audit team opens the offboarding record of a
  leaver it sampled in an engagement. Upgrade applies migration `0434_offboarding_follow_ups`.
- People: a person's panel lists what a connected training tool (KnowBe4) recorded for them, the list
  filters by group, a recorded training completion can carry a proof file, and a training shows who changed
  what. Upgrade applies migration `0435_training_follow_ups`.
- People: training tool records load when a person's panel opens, the panel says when the tool holds
  nothing or its last collection did not finish, and a proof file added to a completion already recorded for
  that day is kept and listed in the training's activity. Upgrade applies migration `0436_training_proof_added`.

## 0.1.2 (2026-12-17)

- A new look across the app: Indigo colour and Inter type, one size of control, a rebuilt sidebar, side
  panels as floating cards, record pages with a Properties panel and tabs, one scroller per view, and
  loading states in the shape of the page.
- Home is a summary band with one work card; My work is a dense list in groups; registers list what
  needs work first.
- Languages: Turkish across the app, and interface text in Spanish, French, German, Dutch, Italian,
  Japanese and Brazilian Portuguese. Each member saves a language and a workspace sets its default.
- Sign-in and people: workspace SAML single sign-on with audited break-glass access, SCIM 2.0
  provisioning with group mapping, custom roles, members added in bulk, an organisation chart,
  offboarding checklists and device posture per person.
- A first sign-in setup beside a live preview of the workspace, a company profile that suggests
  frameworks and connectors, and a workspace website and logo. The logo shows in the sidebar, on the
  public Trust Center, in emails, PDFs and the Word export.
- Access reviews start campaigns from connected accounts and export their decisions.
- Policies: a visual editor with earlier revisions, named approvals and signatures before publication,
  PDF download, Markdown and Word import, bulk decisions, and KVKK templates.
- Risks are scored on a 5x5 scale and record threat scenarios; obligations and AI systems have registers.
- Frameworks: custom frameworks made in the app, publishers' crosswalks, and packs for ISO 42001,
  ISO 27701, 21 CFR Part 11, FERPA, HDS, PIPEDA, PCI DSS 4.0.1, the SOC 2 categories, BSI C5 and VDA ISA.
  SOC 2 is one framework on every screen.
- ISO 27001 Clauses 4 to 10 registers with approval and export, a versioned HIPAA Security Rule risk
  assessment, and a GDPR overview.
- Privacy: DPIA residual risk and transfer assessments, cookie banners with recorded choices, and saved
  records-of-processing exports.
- Incidents: follow-up items across all incidents, and response and recovery exercises.
- Audits: frozen populations that the audit team samples from, the audit team's request list with a
  SOC 2 starter list, multi-year audit programmes, and editable auditor message templates.
- Vendors: services, subprocessors, agreements and stakeholders, public security signals, suggested
  review answers, and inbound security questionnaires answered from an answer library.
- Trust Center: updates with confirmed email subscriptions, privacy requests, branding, FAQ, a custom
  domain, an NDA record, and watermarked PDF downloads.
- Connectors: every connector connects from the app and can be turned off, a searchable provider
  catalogue, AWS with an access key and asset discovery, more Google Cloud checks, a Fleet check, and
  an asset inventory with owners and scope.
- Evidence: a rebuilt check page, a list of every check exception, typed evidence forms, and evidence
  requirements enforced across 13 GitHub checks.
- Tasks sync status and assignees with Linear and Asana, with Slack commands; a failing test opens a
  task for its owner. Notifications have an inbox and per-channel choices.
- A command line client automates records, evidence, connector checks and audit exports with scoped
  tokens. The AI assistant server reads evidence and, with explicit consent, changes records.
- Install on Kubernetes with the Helm chart (`docs/helm.md`).
- The public demo serves the full example app, read-only.
- The proxy compresses the web app's files; a cloud install refuses wrong connector settings before it
  stops the server.
- `opencompliance update --verify` checks the image's build provenance before it changes anything;
  `OC_VERIFY_IMAGE='true'` does so for every update.
- A file edited by hand in the server's copy of the repository no longer stops an update. It is saved
  as a patch under `/var/lib/opencompliance/local-changes/` and put back as released.
- A version started on a database that a newer version has migrated stops with a message that names
  the migration, both releases and what to do.
- The server names its release (`0.1.2`, `main-<commit>`, or `dev` for a build of your own) on
  `/api/health`, in `check-deployment`, in `opencompliance status` and in About.

**Upgrade notes:** 61 migrations, 0257 to 0432; the numbers have gaps, and every file is listed by
`git diff --name-only v0.1.1 v0.1.2 -- apps/api/migrations`. They add tables, columns and new kinds
of access event. One replaces a column: 0262 turns the notification email switch, which nothing
wrote before, into a three-way choice. Back up before the update: 0.1.1 refuses a database
0.1.2 has migrated. No setting has to change. SAML, SCIM, task sync, the Fleet connector and the AWS
access key are off until you set them up; `docs/` describes each. A server that ran a build of `main`
applies the migrations it has not run yet on start, also those numbered below its newest one.

## 0.1.1 (2026-12-14)

- The public demo can answer on an HTTPS address.
- Trust Center access requests with an NDA, and the frameworks a Trust Center lists.
- Comments on tests and evidence requests, with threads that resolve and reopen.
- A file can be uploaded as a training's material.
- Offboarding access records, and ChatGPT and claude.ai can connect to the read-only AI assistant server.
- A server installed with the cloud installer can turn connectors on with `OC_CONNECTORS` in `settings.env`.
- The example workspace is Open Compliance's own compliance program.
- Many fixes to forms, lists, first-run wording and connector pages.

**Upgrade notes:** five migrations, 0252 to 0256 (offboarding access, AI assistant sign-in, comment
threads, Trust Center access requests, training material files). They add tables only. No settings to
change. 0.1.0 refuses a database 0.1.1 has migrated.

## 0.1.0 (2026-12-14)

The first release: the image `ghcr.io/1lker/opencompliance:0.1.0`, one-step installs for Google Cloud,
AWS and Oracle Cloud, and migrations up to 0251.
