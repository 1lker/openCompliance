# Permissions

Open Compliance has internal members and external members.

- **Internal members** hold one or more **presets**. A preset grants **capabilities**, each with a **reach**.
- **External members** keep their role: reviewer, tester or participant. They hold no preset, and a route names the external roles it admits.

The API enforces the matrix below on every route, and the web app hides the actions a member's capabilities do not allow. The matrix is defined once, in `apps/api/crates/core/src/capabilities.rs`. A test fails when this page and that file disagree.

## Capabilities

| Capability | Covers |
| --- | --- |
| `workspace_administration` | Members, the workspace's name, connectors and their setup, connector coverage, email domains, notifications (workspace Slack, Microsoft Teams and signed webhook destinations, reminder defaults, delivery details and manual delivery retries), the setup check, workspace activity and handoff signing keys. |
| `program_management` | Frameworks, program scope, controls (creating them and mapping them), risks, policies, the statement of applicability, vendors, audit engagements, the evidence register, reassigning evidence requests and scheduled period requests, remediation assignment, verifying the fix an assignee recorded on a remediation task (which closes it) and check drafts. Also reading the GitHub schedule and coverage, and Connector coverage; changing a connection, its schedule or its setup stays with `workspace_administration`. |
| `contribution` | Reading and changing controls, adding evidence to them, requesting evidence and reviewing submissions on them, documents, and the evidence requests and remediation tasks assigned to the member. |
| `approval` | Publishing a policy revision, recording its review, approving a vendor, approving a SOC 2 document, approving or rejecting a change, deciding a check exception, approving an ISO 27001 Statement of Applicability version or an ISMS register, and deciding the acceptance of a risk or a vulnerability. Also opens read-only access to Policies, Vendors, the ISO 27001 Statement of Applicability versions and ISMS registers (whole, because an approval signs them whole; not the readiness page or the exports), SOC 2 documents (their text and whether records changed since it was written, not what the records say now), checks with exception proposals, risks with acceptance proposals, changes that wait for a decision or carry one, and vulnerabilities with an acceptance proposal (without the evidence of a closed fix) so an approval-only member reaches and decides each item in their approval queue without editing. An external reviewer never decides an exception or a risk acceptance: they read it in the engagement and record their own disposition. |
| `test_settings` | Changing the settings a test judges with, such as a remediation time or the accounts a test leaves out, on the test's page. Holders also read the test catalogue and each test's page. Every internal member who reads a test sees its settings; an external reviewer sees only the values recorded on each result shared with them. |
| `privacy` | Reading restricted identifying requester details on data subject requests, logging and managing data subject requests, configuring retention rules, and running retention anonymisation. Configuring a class's retention rule, running retention over it and executing a data subject erasure that touches it also need read access to every record of that class: connector receipts need an operator, uploaded documents need `program_management` and `contribution` reaching `own_controls` or the workspace, and people records and the Activity log need `workspace_administration`. A compliance manager without the administrator preset therefore configures, runs and erases connector receipts and uploaded documents only, and gets **403** `role_not_allowed` for people records and the Activity log (a run that names no class covers all four, so it needs all four). Other admitted internal operators see counts, status and pseudonymous requester references only; external reviewers see only selected, pseudonymised rows in their open audit engagements. |
| `legal_hold` | Placing and releasing legal holds on evidence classes or individual records so scheduled retention and erasure runs skip held evidence until the hold is released with a reason. |

## Reach

| Reach | Means |
| --- | --- |
| `workspace` | Every record of the workspace. |
| `own_controls` | Reads every control and the test catalogue. Changes a control, adds evidence to it, requests evidence for it, and reviews submissions on it only when the member owns it. Also the work assigned to the member. |
| `assigned_work` | Only the evidence requests and remediation tasks assigned to the member, and their own work list. A remediation task shows its assignee the result and observations of the check it names, and takes their fix document; recording the fix leaves the task open until program management verifies it. While the task is open, the assignee also opens the full view of the check it names (the check, its review and its exceptions), and no other check. A task opened from an external finding shows its assignee, until it closes, the scope and severity of the finding and the summary and assessment date of its latest report, but not the finding itself or a report file. |

## Matrix

<!-- permission-matrix:start -->
| Preset | Capability | Reach |
| --- | --- | --- |
| administrator | workspace_administration | workspace |
| administrator | test_settings | workspace |
| administrator | legal_hold | workspace |
| compliance_manager | program_management | workspace |
| compliance_manager | contribution | workspace |
| compliance_manager | approval | workspace |
| compliance_manager | test_settings | workspace |
| compliance_manager | privacy | workspace |
| control_owner | contribution | own_controls |
| contributor | contribution | assigned_work |
| approver | approval | workspace |
<!-- permission-matrix:end -->

A member who holds several presets gets each capability at the widest reach any of them grants.

## Routes

Every route in the OpenAPI document (`apps/web/openapi.json`) names what it requires in `x-required-capability`:

- `public`: no session is needed;
- `<capability>:<reach>`: an internal member whose presets grant the capability at least that far;
- `any_internal_member`: every internal member, for their own work list;
- `reviewer`, `tester`, `participant`: those external roles.

Values are joined with ` | ` when a route admits more than one. A route is registered with its requirement in its feature crate's `src/routes.rs`, and `api_routes` in `apps/api/src/router.rs` assembles them; no other way to add a route exists, and the route tests fail when a route admits nobody or admits internal members by role instead of by capability.

## Refusals

- A member the route does not admit gets **403** `role_not_allowed`, before the route reads any input, so the answer carries nothing about the record.
- A record of another workspace answers exactly like a missing record: **404** with the same body.
- A record outside a narrow reach answers the same way: another member's task or evidence request, and, for an `assigned_work` member, a check no open task of theirs names.
- A request without a current session gets **401**.
- A control owner who changes, requests evidence for, or reviews a submission on a control another member owns gets **403** `role_not_allowed`.

## What an external reviewer's reads record

Opening one record shared with an audit engagement (a check, a policy, a vendor, a data subject request and so on) records an `audit_*_read` access event that names the engagement and the record. Reading a register list does not record an event, for any record type, even when a row shows a short summary such as a data subject request's matching sentence. This is deliberate:

- What a reviewer can see in a list is fixed by the engagement's selections, and each selection is already recorded (`audit_engagement_created`, `audit_engagement_evidence_added`), so the Activity log already says which rows that reviewer could read and from when.
- A list read names no single record. One event per page or per search would fill the log with entries that only repeat the selection, and one per row would multiply that by the page size.
- The full record (a request's details, events, response and documents) is only on the record page, and that read is recorded.

## Upgrades

Migration `0108_member_presets.sql` gives every existing internal member (role `operator`) the Administrator and Compliance manager presets. Together they grant every capability across the workspace, which is what an operator could do before, so nothing changes for current installs. An internal member added without presets, for example by the `grant` operator command, gets the same two.
