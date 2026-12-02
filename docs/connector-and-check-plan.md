# Connectors and compliance checks

The first release proves one end-to-end control. A self-hosted install collects a scoped GitHub change snapshot, evaluates it, and exports enough information for a second install to reproduce the result offline. Independent reviewers record their conclusions separately.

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

### External finding records

An operator creates a finding with a scope, an external tester, and a remediation owner in the workspace. The assigned tester records an original assessment followed by dated retests. The API retains each report with its own ID, author, assessment date, recording time, and external outcome. Reuse the same request ID to retry an identical write.

The report reference is an opaque document key. Keep the original file with its custodian and record the SHA-256 digest of its exact bytes. The application stores the reference and digest with the report summary. Finding detail returns the latest reports first. To read older reports, pass `nextBeforeRevision` from the response as `beforeRevision` on the same finding. Revoking the tester removes active access and preserves the retained report history.

Findings and external report outcomes are separate from automated check results and auditor dispositions. Auditor access to an external report requires an explicit grant in its engagement.

### Auditor engagements

An operator selects one reviewer and exact check revisions and external reports for a UTC observation period. The period includes its first date and excludes its end date. GitHub evidence uses the verified merge date, other check evidence uses its recorded check date, and external reports use their assessment date. A selected revision retains its supporting observations, including events that preceded the observation period.

Provision an engagement reviewer with the `reviewer` role and omit the check ID. The engagement grants access through its own routes. It shares only the chosen report revisions, even when the finding has later retests. Revoking the engagement ends that access. Separately issued check grants can be revoked through workspace access management.

Engagement feedback records an auditor’s disposition or request against one selected revision. Operators append replies to the original request, and the assigned auditor can resolve it. Each event retains its author, role, and recording time. Reuse the request ID for an identical retry. Engagement feedback stays with its selected evidence when a check is updated or a retest is recorded.

An operator or the assigned reviewer can download a versioned JSON handoff with `POST /api/audit-engagements/{id}/export`. Supply the signed-in `workspaceId` and `memberId`. The download retains the engagement period, pinned evidence receipts, selected external report metadata, and complete feedback in recording order. It returns the same bytes while those records remain unchanged. Successful downloads are audited. The endpoint returns `422 audit_handoff_too_large` when the uncompressed PostgreSQL receipt text exceeds 12 MiB, the serialized download exceeds 8 MiB, or the engagement has more than 1,000 feedback events. The handoff includes receipt and report digests. The individual portable verification bundle remains the format for offline rule replay.

### Source-linked drafts

Draft generation is off by default. To enable it, configure both `OPEN_COMPLIANCE_OLLAMA_URL` and `OPEN_COMPLIANCE_OLLAMA_MODEL` on the API process. Use an operator-controlled Ollama server reachable on a literal HTTP loopback address with an explicit port, such as `http://127.0.0.1:11434`. The model must already be installed on that server. Set `OLLAMA_NO_CLOUD=1` on the Ollama server and restart it before enabling drafts. Loopback is relative to the API process, including when it runs in a container. [Ollama local configuration](https://docs.ollama.com/faq#how-do-i-disable-ollamas-cloud-features)

For Docker Compose, add `compose.ollama.yaml` explicitly. Set `OPEN_COMPLIANCE_OLLAMA_IMAGE` to a trusted, pinned Ollama image already loaded into Docker. Set `OPEN_COMPLIANCE_OLLAMA_MODELS_DIRECTORY` to the absolute path of the existing model store, including its `blobs` and `manifests` directories. Set `OPEN_COMPLIANCE_OLLAMA_MODEL` to the installed local name and tag.

```sh
docker compose -f compose.yaml -f compose.ollama.yaml up --build -d
```

The override starts Ollama in the app container’s network namespace on loopback. It mounts the model store read-only and publishes no Ollama port. Use the normal Compose files without this override for a provider-free preview. [Ollama Docker setup](https://docs.ollama.com/docker)

An operator selects one observation and submits its current check revision. The API sends the observation's label and detail to `POST /api/generate` with the configured local model. It records the exact source, evidence revision, returned model name, prompt-template ID and prompt digest with the draft. Editing, acceptance, and rejection record the operator, timestamp, and text version. Only accepted suggestions are visible to a reviewer with access to that check. Drafts do not change check results or create reviewer follow-ups. If generation is disabled or unavailable, the manual review flow remains usable. [Ollama generate API](https://docs.ollama.com/api/generate)

## Framework packs

Keep first-party checks and the versioned external references separate. Support SOC 2 time windows and evidence samples, ISO 27001 scope and Statement of Applicability, NIST CSF control mappings, and CIS IG1 prioritization before targeting sector workflows. Use OSCAL to exchange scoped catalogs and later assessment results. Ship third-party framework text only with the applicable permission. [AICPA criteria](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022) · [ISO 27001](https://www.iso.org/standard/27001) · [NIST CSF](https://www.nist.gov/cyberframework) · [OSCAL](https://pages.nist.gov/OSCAL/learn/concepts/layer/) · [CIS implementation groups](https://www.cisecurity.org/controls/implementation-groups) · [CIS reuse terms](https://www.cisecurity.org/terms-of-use-for-non-member-cis-products)

## Connector expansion

Choose the next provider by the check it enables and design-partner demand. Start with one identity directory for offboarding or multi-factor authentication evidence. Evaluate Google Workspace read scopes and Okta service app grants per check. Add one cloud control through a scoped AWS role when a partner can verify the behavior against a real account. Provider-specific access, pagination, time windows, and recovery need their own contract tests before release. [Google Directory API scopes](https://developers.google.com/workspace/admin/directory/v1/guides/authorizing) · [Okta service apps](https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/main/) · [AWS third-party roles](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_common-scenarios_third-party.html) · [NIST assessment procedures](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final)
