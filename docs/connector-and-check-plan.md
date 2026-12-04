# Connectors and compliance checks

The first release proves one end-to-end control. A self-hosted install collects a scoped GitHub change snapshot, evaluates it, and exports enough information for a second install to reproduce the result offline. Independent reviewers record their conclusions separately.

## Initial assurance programs

| Program | First workflow | Acceptance |
| --- | --- | --- |
| SOC 2 readiness, starting with Security | Sample changes during an audit period, inspect independent approval, and pin the evidence and control revision to the engagement. | A reviewer can trace an explicitly selected receipt to its control and versioned criterion. Record incomplete collection windows and preserve separate reviewer conclusions. |
| ISO/IEC 27001:2022 readiness | Define the ISMS scope, record risks and treatment controls, and export a dated Statement of Applicability. | A later control edit leaves the selected statement, citations and evidence associations intact. The engagement exposes only its authorized selections. |

Store the edition and criterion identifier with each mapping. Operators supply their own control descriptions and supporting records. Management review, risk acceptance, and independent assessment require human evidence. Live connector acceptance requires a consenting test installation and a record of the exact scope observed. [AICPA Trust Services Criteria](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022) · [ISO/IEC 27001:2022](https://www.iso.org/standard/27001)

## Sprint 1 · Secure evidence access

- Require authenticated workspace access before handling real evidence. Check object membership before any detail, edit, export, or reviewer download. Define operator and independent reviewer capabilities explicitly. Configure secure sessions, CSRF protection for writes, effective revocation, and audit events for sensitive operations.
- Keep provider keys in operator-managed secret files or a secret store. Keep them out of the UI, snapshot exports, URLs, and logs. Bind preview deployments to loopback and use synthetic data. Require TLS and authentication for a shared installation.
- Acceptance: direct requests across workspaces cannot read or infer the target. A revoked or expired session cannot read or export. A secret-scrubbing test shows that provider failure messages and evidence never contain credentials. Exercise each role in Chromium and WebKit.

## Sprint 2 · GitHub connector and first check

- Install one read-only GitHub App on explicitly selected repositories. Use installation tokens and the smallest permission set needed for metadata and pull-request review history. Start with scheduled polling and explicit date windows. Add signed webhooks when there is a demonstrated need.
- Share a narrow connector contract of scope, observed records, origin identifiers, collection time, schema version, and source coverage. Repeated pages or retries must produce the same normalized observations. Advance the checkpoint only after a complete collection window. Record missing scopes, pagination or freshness gaps, rate limits, and unavailable sources independently from check results. [GitHub App permissions](https://docs.github.com/en/apps/creating-github-apps/about-creating-github-apps/deciding-when-to-build-a-github-app) · [REST API practices](https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api)
- Verify that a reviewer with a different immutable actor ID approved the final pull request head before merge. Retain the reviewed commit, final head, review and dismissal events, and their timestamps. A later effective changes request from the same reviewer supersedes their approval. The rule covers final-head approval. GitHub branch protection, CODEOWNERS, and required-review counts are separate controls. Report missing or ambiguous evidence as Insufficient evidence. [GitHub pull request API](https://docs.github.com/en/rest/pulls/pulls#get-a-pull-request) · [GitHub review API](https://docs.github.com/en/rest/pulls/reviews) · [GitHub issue events API](https://docs.github.com/en/rest/issues/events#list-issue-events-for-an-issue)
- Acceptance: exercise empty and multi-page responses, deletion or revocation during collection, missing scopes, expired credentials, rate limits, retries, deduplication, and a live test installation. Check author-only approval, independent approval before and after merge, missing review events, dismissed reviews, temporal ties under the rule, and repeated runs against identical input.

## Sprint 3 · Portable evidence and recovery

- Export the rule and collector versions, scope and collection window, observations, outcome, and artifact digests. Validate the manifest and check the artifacts before evaluation. Use a separately trusted verification key if the recipient must authenticate the exporter.
- Restore a pre-upgrade snapshot into a clean installation. Test separate database and evidence storage, restore failure, and rerun equivalence with networking disabled.
- Acceptance: a clean second install reproduces the result and distinguishes corrupted, missing, and unsupported input. Preserve exact observation timestamps and review revisions through backup and upgrade.

## Sprint 4 · Continuous checks and audit handoff

- Record a run history and a dated coverage window. Deduplicate scheduled work, expose failed collections, and make retry safe. Preserve raw results when an operator accepts an exception. Record the owner, rationale, approval, and expiry. Let an independent reviewer request, inspect, and disposition the exact evidence revision.
- Support manual evidence and documented attestations alongside automated checks. Visible states include the last run, covered scope, source freshness, and missing evidence. Treat evidence review, automated test output, and formal conclusion as separate fields. [Vanta automated test evidence](https://help.vanta.com/en/articles/11345529-automated-test-evidence) · [Drata custom tests](https://help.drata.com/en/articles/13401776-create-and-publish-custom-tests) · [CISO Assistant evidence revisions](https://github.com/intuitem/ciso-assistant-community/blob/main/product-docs/concepts/evidence.md)
- Acceptance: pass duplicate-job and partial-failure cases, stale evidence, exception expiry, auditable review revisions, and scoped reviewer export. A model-assisted draft retains source and prompt provenance and requires an operator decision.

### Time-limited check exceptions

For a failed GitHub change-approval check or a failed check recorded by any connector (Google Workspace included), an operator can propose an exception against the exact evidence revision. The proposal records the reason, responsible operator, and UTC expiry. A reviewer with access to the check can approve or reject it. The proposer and owner cannot decide that proposal. PostgreSQL time determines when a pending or approved exception expires, and the recorded decision remains visible after expiry. The labeled approval example supports the same workflow in its dedicated workspace with private loopback example mode enabled.

The operator readiness view groups pending and approved exceptions as open, and expired and rejected exceptions as closed. The recorded decision stays visible when an approval expires. Each row links to the exact saved failed receipt and shows whether the owner is still an active operator and a verified retest is linked.

An operator may select one current or historical control revision as a compensating control when proposing an exception. The selection stays with that proposal, and reviewers see its saved title and revision through the existing check grant.

The check retains its original outcome, observations, and review history. Remediation and later passing proof remain separate records. An operator can link one already verified scheduled remediation retest for the same immutable failed capture. The link preserves the original failed receipt and seals the current exact passing receipt at link time. The verifier and original verification time remain visible alongside the link author and time. A reviewer with the failed-check grant sees the saved proof summary. The passing check retains its own access rules.

An exception may name the risk it accepts; the risk record lists the exceptions that name it. A proposal without an expiry is refused, and so is an expiry more than 12 months after the proposal (`expiry_beyond_maximum`); the expiry picker stops at the limit the server returns. A renewal is a new proposal that names the decided or expired exception it renews and needs its own decision; the earlier exception and its decision stay unchanged. Exceptions recorded before the limit keep their expiry. An approved exception that expires while its check still fails (for a connector check: no later complete passing run of the same rule and target) returns to **Needs attention** on Overview and to its owner's **My work**, until a renewal is approved or the check passes.

For a connector check an approved exception covers later failing runs of the same rule, rule version and target, from its decision until it expires or a later complete passing run of that rule and target exists. When such a run arrives, a coverage record is written: the run, the exception, the rule version and the run's evidence fingerprint. Recording a run and approving an exception of the same rule and target are serialized, and an approval also records the runs that arrived while it was being written, so a run is covered whichever of the two commits first; a complete passing run that arrives after a later failing run ends that run's coverage, as it would have had it arrived first. The check page of a covered run names the exception, its owner, expiry and rationale, and the exception lists the runs it covered. A run of a new rule version is not covered; it may renew the newest exception of the same rule and target, so a renewal can be proposed on a later run than the one the renewed exception was decided on. While the newest exception of a rule and target waits for a decision and a reviewer can still decide it, a new proposal or renewal on another run of it is refused (`exception_pending`). Once the evidence revision of its run has moved, a decision is refused (`revision_changed`) and the exception no longer holds up proposals or renewals. A reviewer sees the earlier exceptions of the runs they review, and the exception that a renewal they decide renews, but not that exception's covered runs. The database function `connector_check_covering_exception` holds that rule. A GitHub change capture checks one pull request, so its exception covers only its own check.

### Remediation tasks for any failed check or finding

One task model covers every source. A task carries its source kind and source ID and belongs to the subject of that source, not to one run: for a connector check the subject is the rule and the target (provider, rule and target, for example one Google Workspace tenant), so every later failing run of the same rule and target shows the same open task and never opens a second one. The other sources wired today are an auditor's "exception noted" disposition on a check and a tester's external finding. Other modules open tasks for their own findings through `remediation_tasks::store::open` and `POST /api/remediations` with their own source kind.

An operator assigns a task with an owner, a severity and a due date. The severity sets a default due date counted from the day the problem was found (for a connector check, the first failing run of its rule and target since the last complete pass, whichever run the task is opened from): 30 days for critical and high, 90 for medium and 180 for low, after FedRAMP's Plan of Action and Milestones timelines. Another date needs a written reason, which the task and its history keep. Severity and due date are fixed when the task is recorded; a later change of owner keeps them, and no setting recomputes them. A due date before today (UTC) is refused, so a default that has already passed needs a new date and a reason. Assignments and owner changes are read back as the task's history, with who made them and when.

How a task closes depends on its source:

- Connector checks close by the first run of the same rule and target, later than the run the task was opened from, that collected everything it asked for and passed. Nobody records it: the task reads fixed and verified everywhere (the check page, **Needs attention**, overdue lists and **My work**) as soon as that run exists. A partial run, a later complete run that still fails, a run of another target or a run before the one the task was opened from never closes it, even one recorded late that falls after the first failure the task's due date counts from. A recorded fix is refused. The database functions `connector_check_proves` and `connector_check_fixed_by` hold that rule for remediation, Overview and exception expiry alike. A failure after that run is a new problem with a new task.
- GitHub scheduled-check tasks share the same table (`remediation_tasks`; the earlier `github_remediations` names remain as views) and keep their own rule: an operator records a later complete scheduled run, and an expired GitHub exception still clears only by a verified retest. Their tasks recorded before due dates existed show no due date.
- Findings and "exception noted" dispositions close only when an operator records the fix with an evidence document version of the workspace. The owner's word alone never closes a task.

A task whose owner loses the operator role keeps the recorded owner; when the owner leaves the workspace the owner is cleared, as it always was for GitHub tasks. Either way the task shows as needing a new owner in **Needs attention** (missing or inactive owners). An open task past its due date is listed under **Remediation tasks overdue**.

Sources for the limits: FedRAMP, "Plan of Action and Milestones" (https://www.fedramp.gov/legacy/playbook/csp/authorization/poam/), for the due dates by severity; PCI DSS v4.0.1 requirement 12.3.1, a review of each targeted risk analysis at least once every 12 months, for the maximum exception length.

### Manual control evidence

An operator can record a title, evidence date, opaque custodian document reference, and SHA-256 of the exact document bytes against the current control revision. The custodian retains the document. The record preserves the submitter and recording time separately from the evidence date. The control's evaluation and reviewer access are managed separately.

### GitHub collection windows and audit samples

An operator can pin one complete stored GitHub collection window within an engagement's UTC observation dates. The record retains the installation and repository IDs, inclusive start, exclusive end, collection time, and validated count of distinct pull requests. A complete window can contain zero pull requests. Collection coverage describes the source records collected. The sample retains each check result separately.

For a nonempty population, choose at least one exact check receipt from that window. An existing engagement can pin only receipts already selected for its reviewer. The reviewer and handoff can see the pinned scope, population count and manual sample references. Candidate discovery is restricted to operators.

### Evidence requests

An operator can assign a request for the current control revision to an active workspace operator. The request records its prompt, assignee, and inclusive UTC due date. An open request becomes overdue the next UTC day. The assignee can still submit after the due date.

A submission selects existing custody metadata for the pinned revision or records new custody metadata through that request. Later control edits leave the original ask and evidence scope intact. The saved submission retains its actor and time. Reviewers can inspect the resulting custody record when it is explicitly selected for their engagement. The evidence custodian retains the underlying file.

An operator can review the submitted custody record and either accept it for the workspace or request follow-up. A follow-up opens a linked request with its own active assignee, prompt, and due date on the original control revision. The first request remains submitted with its original custody record. Each request retains its own submission and internal review. Independent audit conclusions remain recorded through the existing review workflows.

### Overdue evidence work

Operators can see their overdue evidence requests or all overdue requests in the workspace. An open request becomes overdue after its due date passes in UTC. The queue shows the original control revision, request, due date and current assignee availability. Submitting evidence removes the request from this queue. An open overdue follow-up appears as its own request.

### Drafted follow-up requests

When a check reports insufficient evidence, an operator can ask a model to draft one follow-up evidence request from that check. Drafting is off until the API process has both `OPEN_COMPLIANCE_DRAFT_MODEL_URL` and `OPEN_COMPLIANCE_DRAFT_MODEL`. The URL is the base of an OpenAI-compatible chat completions API: plain HTTP is accepted only on a loopback address (for example a local Ollama at `http://127.0.0.1:11434/v1`), and any other host needs HTTPS. Set `OPEN_COMPLIANCE_DRAFT_MODEL_TOKEN` when the provider needs a bearer token. `OPEN_COMPLIANCE_DRAFT_MODEL_TIMEOUT_SECONDS` sets how long one model call may take, in whole seconds; unset, it is the sign-in client's request limit, so give a slow local model more time here. An incomplete or unsafe configuration, including a timeout that is not a positive whole number of seconds, leaves drafting off and logs a warning. Without a provider the check detail says drafting is not set up, and every check, review and offline verification flow works unchanged with zero model credentials.

The model receives the check's title, description, repository, rule and result and the observations of the evidence revision the operator is reading; nothing from other checks or workspaces. It replies with the request text and the IDs of the observations it relied on. A citation that names no observation of that revision is unverified, and a draft with an unverified citation or no citation cannot be approved. A check has at most one pending draft: the API refuses another until the operator approves or dismisses it. The operator edits, approves or dismisses the draft. Each version records the actor, time, action and text, and the check detail shows earlier versions and earlier drafts; the draft records the model name the provider reported, the prompt version, the evidence revision and the source observations with their recorded times. Approving requires the evidence revision to be unchanged. Drafts never change a check result, a reviewer disposition or a reviewer follow-up. Only operators can read or act on drafts.

### External finding records

An operator creates a finding with a scope, an external tester, and a remediation owner in the workspace. The assigned tester records an original assessment followed by dated retests. The API retains each report with its own ID, author, assessment date, recording time, and external outcome. Reuse the same request ID to retry an identical write.

The report reference is an opaque document key. Keep the original file with its custodian and record the SHA-256 digest of its exact bytes. The application stores the reference and digest with the report summary. Finding detail returns the latest reports first. To read older reports, pass `nextBeforeRevision` from the response as `beforeRevision` on the same finding. Revoking the tester removes active access and preserves the retained report history.

Findings and external report outcomes are separate from automated check results and auditor dispositions. Auditor access to an external report requires an explicit grant in its engagement.

### Auditor engagements

An operator selects exact check revisions and external reports for a UTC observation period and invites an audit team of one or more reviewers, one of them the lead. The team sees the engagement once the operator releases it, from its first to its last access date (UTC, both included), until it is completed or revoked; a removed reviewer loses it at once. Each engagement is judged on its own, so a reviewer who loses one engagement keeps the others. The period includes its first date and excludes its end date. GitHub evidence uses the verified merge date, other check evidence uses its recorded check date, and external reports use their assessment date. A selected revision retains its supporting observations, including events that preceded the observation period. Manual evidence uses its evidence date and retained Prowler results use their observation date. Before submitting, the form asks `POST /api/audit-engagements/period-preview` for each record's governing date, what that date is, and whether it falls inside the period; creation applies the same rule. A refused creation returns `409 selection_unavailable` with a `refused` list naming each refused record as `outside_period` (with its governing date) or `unavailable` (missing, withdrawn, or not readable, with no further detail). A failure to read selected evidence is a server error (5xx), never a refusal of the record. Every engagement carries a `periodState` (`not_started`, `in_progress` or `ended`) that the server judges on the database's UTC date; revocation does not change it.

Provision each engagement reviewer with the `reviewer` role and omit the check ID, or invite a new reviewer from the engagement. The engagement grants access through its own routes. It shares only the chosen report revisions, even when the finding has later retests. Revoking the engagement ends that access. Separately issued check grants can be revoked through workspace access management.

Engagement feedback records an auditor’s disposition or request against one selected revision. Operators append replies to the original request, and a reviewer on the audit team can resolve it. Each event retains its author, role, and recording time. Reuse the request ID for an identical retry. Engagement feedback stays with its selected evidence when a check is updated or a retest is recorded.

An operator or a reviewer on the audit team can download a versioned JSON handoff with `POST /api/audit-engagements/{id}/export`. Supply the signed-in `workspaceId` and `memberId`. The download retains the engagement period, pinned evidence receipts, selected external report metadata, and complete feedback in recording order. It returns the same bytes while those records remain unchanged. Successful downloads are audited. The endpoint returns `422 audit_handoff_too_large` when the uncompressed PostgreSQL receipt text exceeds 12 MiB, the serialized download exceeds 8 MiB, or the engagement has more than 1,000 feedback events. The handoff includes receipt and report digests. The individual portable verification bundle remains the format for offline rule replay.


An engagement can also select manual evidence records whose evidence date falls inside its observation period. The assigned auditor can inspect the pinned custodian reference, submitter-provided SHA-256, evidence date, submitting actor, and control revision while the engagement grant is active. The handoff includes only the selected metadata. The custodian retains the file. Existing check and external report feedback stays scoped to those selection types.

## Program scope

Operators can record a named system, organizational entity, or environment in the workspace's program scope. Each entry has a stable ID, description, recording time, and submitting operator. Duplicate names can represent distinct entries. Reuse the same request ID to retry an unchanged entry as the same operator.

A scope assignment pins a specific entry to the current control revision alongside its written scope. Editing the control preserves its earlier assignments. Assign entries explicitly to the new revision to declare what it covers. Each assignment retains the linking operator and recording time and describes coverage for the control definition.

The operator readiness view uses the exact saved scope entry ID. It groups current applicable control revisions into three groups based on recorded evidence. A control can have evidence on its current revision, evidence only on earlier revisions assigned to the same scope, or no qualifying evidence. It separately counts applicable controls whose scope assignment exists only on earlier revisions. Recorded custody and linked check evidence contribute presence regardless of check outcome or review state.

The scope totals separately count passed, failed, and insufficient-evidence outcomes once per link to the exact current revisions of applicable controls, including controls beyond the visible page. The Overview requires a passing pinned result and holds audit selection when any scoped pinned check failed or has insufficient evidence.

## Program risks

Record a risk statement and its responsible workspace operator when the risk is identified. Include named program scope entries and qualitative likelihood or impact as available. A treatment plan records the chosen strategy and its rationale. Selecting acceptance in a plan records the proposed treatment. An independent approval or check result remains its own record.

The risk retains the original recorder, owner ID, time, and associated scope. Owner availability follows current operator membership in that workspace. Reuse the same request ID as the original recorder to retry an unchanged risk.

A reassessment records a complete new risk revision and retains its recorded owner, scope entries, assessment, treatment plan, operator, and time. The register shows the newest revision. Submit the expected revision and a request ID when recording a reassessment. Retries return their original revisions, and new writes require the current revision. History remains available even when a prior owner leaves the workspace.

Operators can link a specific control revision as a treatment control for the current risk revision. The link retains the selected title, operator, and recording time, including when either definition is revised. Attachments are explicit for each risk revision and describe the planned response. Check results and independent review dispositions remain separate records.

## Statement of Applicability

Operators can record a Statement of Applicability by explicitly selecting one current or historical revision per control. Each statement captures the original control title, scope, applicability, and rationale. Operators may add a separate rationale and report the implementation status for each entry. The statement preserves the selected definitions and authored fields as controls change. Implementation status records the operator's report alongside the control definition.

Statements hold 1–250 controls, and list and detail pages return up to 30 records. Reuse the same request ID as the original operator to retry an unchanged statement. The order of selections does not affect retries.

Operators can download the entire statement as a versioned JSON attachment. The export includes every selected control in detail-view order and returns identical bytes for the same saved statement. State and provenance remain those recorded in the statement. The download is limited to 250 entries and 8 MiB.

When creating an audit engagement, an operator can attach one saved Statement of Applicability as a selection. The assigned reviewer can read its exact pinned entries while the reviewer grant and session are active. The statement retains its own recorded date independently of the engagement observation period. The handoff includes the full statement when selected and retains the existing 8 MiB download limit. Statement reads record the engagement ID, statement ID, actor, and time so operators can tell which configuration record was accessed. Each successful export records the acting operator, time, and statement ID in workspace activity.

New statements freeze the framework citations and receipt links of each selected control revision. The handoff includes a frozen link only when the engagement also selects the same check ID and receipt digest. Statements created before snapshot capture retain their historical export shape.

An operator can also select a retained Prowler finding by control ID, control revision, and attachment ID. Its observation date must fall within the engagement period in UTC. The selection counts toward the shared 50-item limit. The assigned reviewer receives the saved scanner projection, including the source digest and reported coverage. Later source edits leave that handoff stable. The original report stays with its custodian for offline verification.

## Policy library

Operators can write plain-text policy drafts, review the current revision, and explicitly publish that exact approved revision. Each draft, review, and publication retains its actor and time. A review returned for changes preserves its reason with its original revision. A new draft starts a separate review cycle while the last published revision remains available.

Operators can assign an exact published version to an existing participant. Participants see only their live assigned revisions, and each acknowledgment records that exact version and time. Drafts and later publications require their own workflow decisions and assignments. Revoking membership removes live access and retains the operator's assignment and acknowledgment history. The self-host CLI provisions this role with `issue-access <workspace> <member> participant` in preview mode or `link-oidc-identity <workspace> <member> <subject> participant` with OIDC configured.

## Framework packs

Operators can record a citation on the current definition revision of a control. Choose SOC 2, ISO 27001, NIST CSF, or CIS Controls and enter the edition and reference code as identifiers. Use ASCII letters or digits with single `.`, `_`, or `-` separators between groups. Edition identifiers accept 1–32 characters and are stored in lowercase. Reference codes accept 1–64 characters and are stored in uppercase. Each mapping keeps the submitting operator and recorded time. Earlier revisions retain their mappings, and reattaching the same canonical citation to the same revision returns the original record. A citation records the operator’s mapping only. Framework text and assessment outcomes are outside this record.

Keep first-party checks and the versioned external references separate. Support SOC 2 time windows and evidence samples, ISO 27001 scope and Statement of Applicability, NIST CSF control mappings, and CIS IG1 prioritization before targeting sector workflows. Use OSCAL to exchange scoped catalogs and later assessment results. Ship third-party framework text only with the applicable permission. [AICPA criteria](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022) · [ISO 27001](https://www.iso.org/standard/27001) · [NIST CSF](https://www.nist.gov/cyberframework) · [OSCAL](https://pages.nist.gov/OSCAL/learn/concepts/layer/) · [CIS implementation groups](https://www.cisecurity.org/controls/implementation-groups) · [CIS reuse terms](https://www.cisecurity.org/terms-of-use-for-non-member-cis-products)

## Connector expansion

Choose the next provider by the check it enables and design-partner demand. Start with one identity directory for offboarding or multi-factor authentication evidence. Evaluate Google Workspace read scopes and Okta service app grants per check. Add one cloud control through a scoped AWS role when a partner can verify the behavior against a real account. Provider-specific access, pagination, time windows, and recovery need their own contract tests before release. [Google Directory API scopes](https://developers.google.com/workspace/admin/directory/v1/guides/authorizing) · [Okta service apps](https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/main/) · [AWS third-party roles](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_common-scenarios_third-party.html) · [NIST assessment procedures](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final)
