# Changelog

What changed in each release, for the people who run Open Compliance. Every week a test upgrades a server with
data through the last two releases to `main` and restores it onto a new server (see
[Recovery drill](docs/recovery-drill.md)). Migrations only go forward: to go back, restore the
backup taken before the update into a new install ([Backup, restore, and upgrade](docs/workspace-recovery.md)).

## Unreleased

- A server installed with a cloud template checks who built the image before it runs it and before every update.
  An update that fails the check leaves the running server as it is, also after a restart. A server you have
  already keeps its setting: add `OC_VERIFY_IMAGE='true'` to `/etc/opencompliance/deploy.env` to turn it on.
  The check now also requires the release tag or branch that belongs to the image's version.
- `scripts/verify-image.sh` checks who built the published image, for Docker Compose and Helm, and prints or starts
  exactly the image it checked ([Check who built the image](docs/updates.md#check-who-built-the-image)).
- File size limits for questionnaires and imports: the cells of a questionnaire or framework workbook may hold 64 MiB of
  text together, and the files of a staged migration archive 256 MiB, or four times its compressed size when that is
  more. A larger file is refused. One workbook and one archive are read at a time; a request that waits
  longer than 5 seconds is told that the server is busy.
- When a member account of an AWS Organization lists no IAM Identity Center instance in any Region, the three Identity
  Center tests can now read "Not applicable" for it instead of insufficient evidence. That needs another connected
  account of the same organization that read the organization's instance in full in the same run. It follows AWS's
  documentation and was not tried on a real organization yet.
- Removing the AWS connection also removes the accounts added beside it, so a later setup does not read them unasked.
  A leaver's record keeps one AWS system when the connection moves to another account.
- My work lists what it left out: evidence submitted for review, changes waiting for an approver, proposed
  acceptances and false positives of vulnerabilities, unfinished actions of a risk's treatment plan, policies whose
  periodic review is due, policies approved but not published or sent back for changes, documents that wait for
  a signature, due reviews of AI systems, obligations, data protection impact assessments and transfer
  assessments, and open actions of a management review. Each reaches only the people who can act on it. Two
  evidence requests on one control show what each asks for, and a mention in a request's comments opens in My
  work, where its assignee can answer.
- Records whose owner left, or cannot open them, no longer wait on nobody: vendors, vulnerabilities, processing
  activities, incident follow-ups and breach deadlines are in the program managers' My work, data subject requests
  in that of the members who can assign them, and such assets count as assets without an owner. A corrective
  action leaves its owner's queue once they report it completed, because only someone else may verify it.
- A message on an audit request that is sent twice, for example after a lost connection, is stored once.
  The same goes for an audit request itself when the same person sends it again within two minutes.
- Trouble in one workspace no longer keeps a server's other workspaces waiting for policy rounds,
  overdue access review notices or notices about expiring Trust Center proof.
- The exported document of an ISMS register says when a later approval replaced the one it shows, or when
  the records changed since.
- PDFs print Japanese, Chinese, Korean, Arabic, Hebrew, Thai, Hindi, Armenian and Georgian, in names too: policies,
  signature documents and their certificates, ISMS registers, SOC 2 documents, and the record of accepted Trust Center
  terms, which also prints Greek, Cyrillic and every Turkish letter now. The app names the characters a PDF still
  cannot show, such as Tamil, Khmer or emoji, before the download, and refuses them in a document that is signed.
  Records of terms accepted before the update stay as they were written.
- More unknowns stay visible. Snyk and Qualys findings with a severity, type or status the product does not know no
  longer count as nothing, so those checks can now read as insufficient evidence. A vendor's
  public signal no longer counts once the certificate or security.txt it saw has expired, the list says when the
  signals were read, and breach notices stay when the catalogue cannot be read again. Pressing **Finish connecting
  Slack** twice now connects once.
- Open a Linear or Jira ticket from a failed test: **Open ticket** shows the text with what fails and how to fix it,
  and sends it only after you have read and confirmed it. Names of people and accounts stay out unless you add them.
  The test keeps the ticket's link and shows its status, and passes only when a new collection shows the fix. An
  administrator connects one team or project, with its own key, under **Connectors**, **Task sync**, **Tickets**
  ([Open a ticket from a failed test](docs/task-sync.md#open-a-ticket-from-a-failed-test)). It follows
  the documentation of both and was not tried with a real Linear or Jira account yet. Upgrade applies migration
  `0594_test_tickets`.
- An evidence document has its own page (**Evidence > Documents**, "Open full record"). It says which controls the
  document is evidence for and until when, and which uses do not count today: waiting for review, replaced, recorded on
  an earlier revision, a deleted file, or a retired item or control. Scripts can read the same with
  `GET /api/documents/{id}/uses`.
- Linear change approvals no longer read insufficient evidence because of an issue that is not implemented yet, or was
  implemented before the audit period, and was approved and assigned in the same step.
- Home, My work, Controls and Frameworks load much faster in a workspace with many test results.
- An audit request asks before it is withdrawn, and an auditor can no longer ask for something by a date that has
  passed, alone or in an imported list.
- Well-known public mail services such as gmail.com can no longer be added to **Approve on arrival** in the Trust
  Center. One saved before keeps working, and the page marks it.
- Choosing another file changes a title that came from the first one, and recovery codes no longer break inside a code.
- Members who manage the program are told when a visitor asks for documents of the Trust Center, and a tester is told
  when a finding is assigned to them. The notice about a visitor repeats nothing the visitor wrote, and requests that
  follow it within an hour arrive together.
- New hires: **People**, **New hires** lists everyone who starts, each with one onboarding checklist. Policies,
  trainings, background screening and the device are read from the records you already keep, and your team can add
  its own steps with an owner and a due date counted from the start date. A step's owner sees it in My work and is
  told once when it is overdue. An auditor who samples a new hire sees that person's checklist, with
  every date changed, step removed or checklist dismissed since, by whom and why. People who already
  worked for you when a source of people was first read are not new hires. Upgrade applies migration
  `0595_new_hires`.
- When the server cannot read the details of an activity record, it marks that record as unreadable in the Activity
  page, the API and the export instead of refusing the whole page.
- Everyone who wrote or edited a Statement of Applicability draft is refused as its independent approver, as for a
  policy, not only the person who edited it last. They can still record a single-operator approval. For a draft
  open during the update, the editors come from Activity, so someone whose edit was already purged there is not counted.
  Upgrade applies migration `0596_iso27001_soa_draft_editors`.
- Removing a connection ends the passes read with it on every connector, also when the server's environment goes on
  connecting it. The confirmation then says that its tests keep running with the server's own settings.
- More connector tests say "The source didn't state enough to decide" where the source answered without the needed
  detail: GitHub, Google Workspace, Okta, Render, MongoDB Atlas, Vercel, Snowflake, PagerDuty, Netlify,
  JumpCloud, Jira, Linear, Bitbucket, 1Password, KnowBe4, DigitalOcean, Doppler, Anthropic and the people joins.
  The GitHub tests name what was missing. Earlier results keep their recorded reason.
- Three cases get their own sentence: the feature a test reads isn't in use in the source (GitHub code scanning,
  Dependabot alerts, secret scanning or Issues, and Render project environments), it's too early to decide (a new
  Render database or disk), and the source's answer contradicts itself (PagerDuty, Linear, Jira and MongoDB
  Atlas). Migration `0597_answered_coverage_reasons` lets records store the three reasons.
- More connector tests read insufficient evidence, or judge the item, when the source leaves out a fact: the admin
  role of an active Slack member, the status of a Google Workspace device, the type of a Chrome app, a
  Conditional Access condition in Microsoft Entra ID that this release does not know, the kind of an Entra group
  member, the platform of an AWS managed server, a GuardDuty finding or an EMR primary node that AWS lists nowhere,
  the state of the AWS root user's access keys, the attributes of an AWS SNS topic, and the status of a Google Cloud VM or App Engine version or the
  operating system of a VM.
- The name, email and department of a person added by hand or by file can be corrected from the People list. The
  Activity page names the corrected details, and shows the old and the new value to people who may open People. People
  read from a directory are still corrected in that directory.
- A policy link sent by email follows the person's current address: when the address changes, by hand or from a
  directory, the open links end and the policies are sent to the new one.
- The Activity page records a scope entry added, changed, retired or put back in scope, a framework turned on or off,
  a person added by hand, marked as left or given another manager, and an access review started, signed off, set to
  repeat or no longer repeated. People that a file import or a directory adds are not listed one by one. An access
  review is named by its number only.
- An AI assistant can read an audit of any size: `get_audit` returns the records 50 at a time, with the total and the
  offset of the next ones.
- An Okta private key that cannot be used is refused when it is saved, instead of being saved and failing at the first
  run.
- My work and Home load faster in a workspace with many open remediation tasks (migration
  `0600_faster_proof_lookup`).
- While a new workspace is being set up, Home leads with the next setup step. Work that is overdue, due within
  7 days or waiting on you comes first, and so do failed checks and broken connections. The step stops leading once
  an auditor joins an engagement, or 90 days after the first framework was activated.
- Trust Center: Edit details keeps what was typed when someone else changed the document meanwhile, and shows the
  newer values beside it.
- The server log gives a reason of its own when the shared OIDC provider could not be reached during a sign-in.
- An edit form for the risk method, a processing activity, its review interval or a training no longer saves over
  a change someone else made while it was open. The form keeps what was typed and shows what changed. Scripts that update
  a training through `/api` must send its `updatedAt` as `expectedUpdatedAt`, or get a 400 that names the field.
  The assistant tool `update_training` takes the same value as `expected_updated_at`.
- An open access review lists the accounts to look at first, then those with high access, those a system left something
  out about, and those with nothing unusual. Each is decided on its row, and the last group can be kept in one press.
- On a finished access review, an AWS account kept without a console sign-in for more than 90 days is flagged.
- Two people who change the Trust Center at the same time no longer undo each other. A form that was open while someone
  else saved the same part keeps what was typed and shows both values. Scripts that change it with
  `PUT /api/trust-center/settings` must send the settings' `updatedAt` as `expectedUpdatedAt`, or `null` when they were
  never saved.
- When the saved key or token of a source no longer works, the test result, the evidence record and the connector's
  page say so and ask for a current one. They used to say that the source could not be reached. In `/api` answers this
  is the new coverage reason `credential_refused`; results recorded before keep `source_unavailable`.
- A person without an account who has several policies to acknowledge gets one mail that lists them, each with its own
  link, instead of one mail per policy.
- An ISO 27001 register is approved as independent only by someone who wrote none of what the approval covers: every
  edit since the last independent approval counts, not only the latest one, and so does retiring a record. A
  single-operator approval stays possible, and what its approver wrote still counts as theirs afterwards.
- A monthly task due at the end of the month returns to its day after a shorter month, the offboarding list and its
  export hold every leaver instead of the first 2,000, and a retired policy no longer waits under Needs attention.
- An auditor who opens a vulnerability or a data subject request sees what was selected for them: the history no
  longer lists selections for audits, and the document that proves a closure shows once their audit selects it.
- The audit handoff package now holds the vendors, incidents, change records and vulnerabilities selected for the
  audit, one signed file each under `records/`, with no more than the audit team reads in the app. Data subject
  requests stay out, and the package says how many were selected. Packages exported earlier stay valid, and an
  earlier verifier reads the new ones.
- A member is told when they become the owner of a control, a risk, a vendor, a vulnerability or an incident they can
  open, and when an incident's follow-up, a corrective action or an action of a management review is given to them.
- A check that could not be decided is no longer announced as failed: it has a notice of its own, which says that
  the evidence was insufficient and opens those checks. Program managers are told when the lead auditor completes
  an audit. Upgrade applies migration `0603_audit_completed_notice`.
- An inbox item about a record the member can no longer open says that access ended instead of naming the record. A
  digest that is sent late, after retries, checks each update again and only counts the work that was due.
- A person in People has their own page, opened with "Open full record" in the side panel. It says which policies and
  trainings they still owe and which accounts the newest access review of each system lists for them, also after they
  left, and shows a new hire's onboarding steps. It says so when their accounts are not known. Scripts can read the
  same with `GET /api/program/people/{id}`.
- Some results can change after the update, because seven connector rules no longer pass where the source shows too
  little. Nothing changes in your systems, and stored results stay as they were recorded.
  - Tests that compare accounts or devices with a people or device list read insufficient evidence once that list is
    more than 7 days old. Google Workspace, Snowflake and Anthropic keep the age set on the test.
  - Tests for leavers read insufficient evidence while the HR system lists someone whose status Open Compliance does
    not know.
  - A vulnerability marked fixed is reopened when a later Snyk, Qualys or Tenable scan still finds it. A CSV import
    carries no scan time and reopens nothing.
  - The two DigitalOcean tests for open ports no longer pass when a public Droplet runs and the team has no Cloud
    Firewall.
  - A GitLab approval rule counts only when enough people can approve it, because GitLab approves the others by itself.
  - The Google Cloud test for vulnerability deadlines needs a vulnerability scanner that is on, or a finding.
  - Microsoft Entra ID also reads who can become an administrator through a group. Where a group holds a role, add
    `PrivilegedEligibilitySchedule.Read.AzureADGroup` to the app registration and grant admin consent; until then
    the administrator tests read insufficient evidence
    ([permissions](docs/connectors/microsoft-entra-id-setup.md#microsoft-entra-id-permissions)).
- When Snyk or Qualys rates a vulnerability differently from the recorded severity, the record shows both and keeps
  the recorded severity and deadline. An accepted risk or confirmed false positive says when the source has since
  been seen rating it higher. Upgrade applies migration `0604_vulnerability_source_severity`.
- The edit forms of a change record, a vulnerability and an impact assessment, and of the owner, scope entry,
  classification, description and review date of an asset, no longer save over a colleague's change: the newer value is
  shown beside what was typed. Scripts that change these through `/api` must send the version they read, or get a 400
  that names the field: `expectedUpdatedAt` for a change record or a vulnerability, `expectedChangedAt` for an asset, and
  `expectedVersion` for an impact assessment (0 for the first one).
  The assistant tools `update_change`, `update_vulnerability` and `update_asset` take the first three as
  `expected_updated_at` and `expected_changed_at`.
- Form fields no longer say there is nothing to choose while their choices load, or after they failed to load: lead
  reviewer, framework pack, ISO 27001 version, risk snapshots and vendors of an audit, and the systems of a change and
  of a privacy request. The approver of an impact assessment can be searched once the people have loaded, and the
  document field shows all documents again after a search is cleared.
- Permission change: a member who is only an approver can now read the ISO 27001 Statement of Applicability and the
  ISMS registers they approve, on **Frameworks**, and approve them there. They cannot change or export them, and
  see no other framework page. Nobody else gains access.
- Two people who answer the same HIPAA safeguard, rate the same threat or edit the same incident exercise record no longer
  undo each other: the second one sees the newer values beside what was typed. Scripts that change these through `/api`
  must send `expectedUpdatedAt`, or get a 400 that names the field: the answer's `answeredAt` or the rating's `ratedAt`
  (`null` when there was none), and the incident's `updatedAt` for its exercise record. The assistant tool
  `update_incident_exercise` takes it as `expected_updated_at`.
- A vendor's and an audit's sections are tabs under its title, no longer a second menu inside the sidebar. The button
  that switches to another vendor or audit stands at the end of the tabs.
- A connector's page opens with one sentence and a bar: how many tests failed or have insufficient evidence, what the last
  run could not read, and when the next run is. The tests follow by result, those that need work first, and a failed
  test names what failed. The list of connectors opens with a bar that filters it.
  GitHub's page counts each test once over all repositories, change approval included, and a repository's own results are
  one press away.
  On the pages of GitHub, Azure and Google Cloud a test no longer stands under Passed while a selected repository, a
  configured subscription or a configured project has no result for it, so some tests can stop reading "Passed" there.
  A pass older than eight days, or from before Azure or Google Cloud was disconnected, no longer counts on their pages
  either, as on Tests.
- The Trust Center of a new workspace starts closed and opens when you choose **Publish Trust Center**. Migration
  `0605_trust_center_starts_closed` keeps the page of every workspace in use as it is, so the update closes no page that
  is public now.
- Audits has a Trends tab: how test results and the requirements met in each framework changed over a chosen period, by
  connector and framework, with a PDF for a management review. It reads the results already recorded. A period without
  results is shown as a gap. Where results were deleted under the retention rules, the test counts say so and the
  requirements met have no figure. Upgrade applies migration `0606_deleted_connector_results`.
- The person named as approver of a data protection impact assessment, a transfer assessment or a decision that no
  assessment is needed now approves it from their own account. Until then the record waits: it shows the proposed
  decision, the approver finds it in the Inbox and in My work, and what was decided before stays in force. Records
  approved under the old rule stay as they are, and each says who entered the approval. An assessment that was already
  in review before the update asks its approver only once it is saved again. A workspace with one program
  manager keeps the recorded exception for deciding alone. API clients that send an approved assessment with somebody
  else as approver now get `independent_approver_required`; send it in review instead.
- The signed-in app opens faster: its code comes in a few files that load side by side instead of more than a hundred
  that waited for each other, about a quarter less to download.
- Controls and Risks read long lists in pages of 300 instead of 30, so the groups and the risk matrix of a register
  with thousands of records appear in about 3 seconds instead of up to half a minute. The API takes `pageSize` on both
  lists, at most 300; without it a page still holds 30.
- Opening a page no longer works out the readiness of every framework only to decide whether the menu shows Privacy.
  `GET /api/framework-packs?readiness=false` answers without those figures. The job that opens tasks for failing tests
  asks the database for less too.
- Evidence requests and accepted evidence show the size, fingerprint and download of a file made from an access review
  only to people who may open that file, as the list of pinned documents already did. A change record gives a linked
  document's fingerprint only to people who can open the document. The download link of a stored file, on evidence
  requests, on accepted evidence and in an audit's manual evidence, no longer shows to people who cannot open the
  document library, for whom it never worked.
- Withdrawing a Trust Center document that stands behind a framework shown as "Compliant" now asks what visitors read
  from then on: "In progress", only the framework's name, or still "Compliant". The list of frameworks marks each one
  that reads "Compliant" with no document behind it. API clients send the answer as `frameworkStatus`; without it such a
  withdrawal is refused with `framework_status_undecided`. A framework that is not active loses the status with its
  document, so it doesn't read "Compliant" when it is activated again.
- More people can open Home at the same time. The server opens up to 20 database connections instead of 5, and a
  request that still gets none after about 8 seconds answers `503 server_busy` instead of `500 access_unavailable`. In a
  large workspace that can still happen when many people open Home at the same moment. A database that admits fewer
  than 40 connections gets half of them used, and never fewer than 5. If other applications share your database, set
  `OPEN_COMPLIANCE_DATABASE_MAX_CONNECTIONS` ([Database connections](docs/self-hosting.md#database-connections)).
- A "No DPIA needed" screening that waits for approval without a reason leaves My work once its activity becomes large
  scale with special categories, because nobody can approve it any more. The activity then asks to be screened again.
- In an open access review several accounts can be selected and decided together, with one reason that is recorded on
  each of them. In the app, service accounts, members with a custom role, and accounts with a warning, with high access
  or with a role whose name reads like it are still decided on their own. For scripts:
  `POST /api/access-reviews/{id}/decisions/several`, which does not check for such accounts.
- Home and Frameworks load faster in a workspace whose controls share tests with many results.
- An AI model can read new evidence before a person does and leave a note for the reviewer: whether the file seems to
  be about what was asked, its date and period, and what seems to be missing, each with its place in the file. It is off
  until an administrator turns it on in Settings, uses the workspace's own AI model, decides nothing, and never sends
  restricted documents. A model on your own network works once the server's `OPEN_COMPLIANCE_AI_PRIVATE_ENDPOINTS`
  names its address. See [AI drafting](docs/ai-drafting.md#read-new-evidence).
- Vendors' public signals are now read on a schedule, every day by default. A new breach notice, an expired website
  certificate, lost email protection, or a `security.txt` or security page that disappeared shows under **What
  changed** on the vendor, in its owner's My work and, collected into one message a day except for a new breach notice,
  in their inbox. The first read after the update announces nothing. A vendor without a listed domain gets the one of
  its website. **Before you update:** the server now contacts vendors' domains and the breach catalogue on its own;
  set `OPEN_COMPLIANCE_VENDOR_SIGNAL_READS=off` to prevent that, or `weekly` to read less often.
- A vendor's **What changed** names what the last read left out: a security page that could not be read, and a
  `security.txt` that was not compared because its contact is not shown. A program manager who also owns vendors
  gets the changes told at the same time as one message instead of two. A new breach notice is sent at once, also to
  someone who already got a message that day.
- When a decision in an access review can't be saved because the review changed in the meantime, its dialog stays open
  with the reason that was typed and says what happened. A decision for several accounts drops those that can no longer
  be decided, and the rest can be saved again. The list keys (J, K, X, Enter and Escape) now work on the accounts of a
  review.
- An audit engagement opens for a custom role that manages the program without contributing to it. The page leaves out
  what that role cannot read: corrective actions raised from exceptions, the evidence document picker in answers, and
  the owner picker of a request with the action that raises a corrective action. Checks that it cannot add say why.
- When the server has no free database connection, starting an access review says to try again. It could name a system
  such as Okta as unreadable, although nothing was wrong with it. Policy decisions, policy imports, acknowledgements and
  changes to evidence requests that the busy server refused now say that nothing was saved.
- **Mark left** asks, already ticked, whether the person's app membership ends too, so somebody who left can no longer
  sign in. The form names the account by its email. Without the right to manage members, or when a connected directory
  reports the leaver, My work asks the administrators to close it. The last administrator, the SAML recovery account and
  your own membership are never closed this way, and the form says so. **Undo departure** puts back a person marked by
  mistake, and opens the membership that closed with the departure again with the risks and remediation tasks it owned.
  The dialog names the role it opens with. API tokens and assistant connections that have not expired work again.
  Notification choices, places on audits and assigned reviews do not come back. A membership that was ended again since,
  under Members or by the directory, stays closed, and so does one whose email another member has now.
- While an installation is paused, as after a restore, AI drafts of policies, answers and questionnaires and the AI
  connection test are refused, and the app says why. Before, a restored copy still sent their text to the AI provider.
- An audit engagement opens for a custom role that manages the program without contributing to it. It cannot
  attach evidence documents to answers, choose the owner of a request or raise a corrective action there. Internal
  audits, management reviews and corrective actions show as text instead of links, and checks it cannot add say why.
- An audit engagement offers "Open GitHub connection" only to members who can open that page, and tells other program
  managers whom to ask.
- No test result of a GitHub, GitLab, Bitbucket or Azure DevOps repository counts while the repository is out of scope,
  a failure included, because no run can replace it. The check stays readable and says since when and by whose decision.
  Back in scope, a GitHub pull request that did not pass counts again at once and everything else from the next run.
  Until that run the test shows insufficient evidence, whatever the other repositories say. A check result attached
  to a control by hand is a dated record and still counts there. A pass also stops counting for good once a connector
  reads another account than before, where the connector's settings or the source name the account. After the update the
  number of failed and passed tests can go down where a repository is out of scope. A remediation task whose source is
  gone (repository out of scope, connector or AWS account disconnected) shows "Close by decision", which closes it with
  a note. Upgrade applies migration `0611_connector_results_left_behind`.
- A published Trust Center document can have a last valid day. Program managers are told 30 days before the proof of a
  framework shown as "Compliant" ends, and once after it. After that day the public page lists the framework by name
  only, until a later day is set or the day is removed; publishing a newer version keeps the old day unless a new one
  is entered. Withdrawing a document past its day covers every part of the framework and can no longer leave
  "Compliant" behind. Documents published before have no such day and stay as they are. API clients set it as
  `validUntil`. Activity also records what a member chose for the public page when they withdrew such a proof.
- **Edit framework status** no longer saves "Compliant" for a framework whose document is taken off after its last valid
  day. Choose a valid document or another status. The list of documents says which ones have passed that day. The rule
  covers a framework stored in parts, such as SOC 2: a part that names a document without a status now shares
  "Compliant" with the others, so the public page no longer reads "Compliant" once that document ends. A save
  leaves each part with its own document unless you choose another one for the framework. When you withdraw a
  document, your answer also covers the parts that were "Compliant" without a document. Upgrade applies migration
  `0615_trust_center_shared_status`.
- On a restored or drill copy whose collection is paused, **Add domain**, **Read again** and **Check website** on a
  vendor are refused, so the copy contacts no vendor. Reviews are still recorded, with the signals read before.
- A connector's page counts a result only where the Tests screen counts it, so its totals can be lower after the update.
  Tests that no active framework needs are listed in a group of their own. The Google Workspace page shows all of its
  tests now, where it showed one, and a refused read that its notice explains is not repeated under each test.
  Email domains now counts its tests, not one row for each domain.
- No result counts any more for an Azure subscription or Google Cloud project that the connector no longer reads, as for
  a repository out of scope: it was taken out of the settings, or a complete run of the Google Cloud organization no
  longer lists it. Before, its last failure stayed on Tests, Home and the controls for good, while the connector's own
  page had dropped it. The change counts from the server's start with the new settings, or from that complete run. A
  subscription or project that is read again counts from that run. After the update the number of failed tests can go
  down. Upgrade applies migration `0614_cloud_targets_left_behind`.
- A restored copy waits for an administrator to confirm it before it approves Trust Center requests automatically or
  creates workspaces from confirmed company sign-ups. The newest sign-up of each address is kept until then; on a copy
  confirmed as a drill they expire. On a clone, invitations still to be sent again wait up to 24 hours.
- Marking a management review complete asks first: it says what can no longer be changed, and when no decision is
  recorded yet.
- A requirement that waits only for a policy says "Policy not in force" beside "Not met", or "No policy linked" when none
  is linked yet, in its panel and, on wider screens, in the list.
- An active information security objective whose target date has passed shows as overdue, and the form says so when
  such a date is chosen.
- The Vulnerabilities list keeps its named columns on a wide screen for people who can change an owner. The owner
  selector was wider than its column, so the whole list fell back to two-line rows without column names. An overdue
  deadline now puts its date under the "Overdue" chip, and a long source wraps in its column.
- When a connector has read its source but the server cannot save the result, for example because the database had no
  free connection, the next read is due within an hour instead of a whole interval later. A read that a stop or an
  unreachable database cut off is found while the server runs, not only when it starts.
- A member whom a directory added and nobody invited reads "Not signed in yet" in Members, not "Invitation expired",
  with "Create invitation" and "Deactivate" in the menu. Changing a role or permissions says when it ends a custom role,
  and Settings names the ways members really sign in: a link, a password, a passkey.
- The command menu finds every section of Settings, the pages inside an area, such as Questionnaires, access reviews by
  the system they cover, and open tasks.
- To move the GitLab connection to another GitLab address after disconnecting, give that address its own token: remove
  the connection and set GitLab up again. When the server's environment names the token file, write a new token to the
  file after disconnecting. A connected GitLab keeps running after the update, and the same address keeps its token.
  If GitLab was already disconnected before the update, write a new token once the first attempt is refused.
  Upgrade applies migration `0632_gitlab_disconnected_tokens`.
- Dates no longer move by a day around midnight. A policy's **Effective from** is a UTC date, says so, and is saved
  exactly as shown. My work and Home show since when something waits, or when a check ran, in the reader's own time
  zone, like every other screen, and the failed checks file from My work carries the time of
  each check. A policy downloaded as Markdown names people and writes dates as its PDF does.
- Two groups of tests can now read insufficient evidence where they passed or failed before. Stored results stay as
  they were recorded.
  - Device tests of Fleet, Kandji, Jamf Pro, JumpCloud, SentinelOne and Rippling, and the sensor coverage tests of
    CrowdStrike, Microsoft Defender for Endpoint and Sophos Central, treat a last contact dated in the future as
    unknown. Clocks may differ by two minutes.
  - The JumpCloud and Render tests for leavers no longer count someone as removed while an account that is still in use
    has no email address, because it could be theirs. Add the address, or close the account.
- Some results can change after the update, because rules of five connectors no longer pass, or say so, where the
  source shows too little. Nothing changes in your systems, and stored results stay as they were recorded.
  - Google Cloud: a BigQuery dataset that Google returns without its access list reads insufficient evidence. So does
    the test for Internet Explorer 11 and .NET Framework 3.5 when a Windows VM runs, because VM Manager does not list
    Windows features; projects without Windows VMs are not affected.
  - AWS: both Amazon Inspector tests name the scan types that are off. They read insufficient evidence when Inspector
    scans none of EC2, ECR and Lambda, and the test for vulnerability deadlines also while EC2 instances run and
    Inspector does not scan EC2.
  - DigitalOcean: the tests for open ports also judge a Cloud Firewall whose status is failed. The HTTPS test lists
    load balancers that only forward TCP or UDP, and reads insufficient evidence for one that lists no forwarding
    rule or forwards port 80 as TCP and not port 443.
  - Snyk: both tests read insufficient evidence while an active project names no target, because its repository is
    unknown.
  - Netlify: a site for which Netlify gives no `ssl_url` reads insufficient evidence.
- A customer's security questionnaire goes back in the Excel or Word file it came in. Upload the file, approve the
  answers, and **Download answered file** writes them into the customer's own cells, dropdowns included; everything
  else in the file stays as it was. Only approved answers are written, and never as formulas. A file with macros,
  embedded objects, data connections, links to other files or functions that fetch data is answered as before and
  exported as CSV. **Download email draft** attaches the answered file, and the CSV when something did not fit.
  Workspaces that receive questionnaires through the Trust Center keep the visitor's file until it is declined or the
  contact details are erased.
- A PDF questionnaire with form fields can be uploaded too, in the app and through the Trust Center. Its fields are
  read as questions, and **Download answered file** gives back the same PDF with the approved answers in them. A PDF
  with scripts or a signature is answered as before and exported as CSV; one without form fields can't be read.
- A test reads "Insufficient evidence" while a selected repository or project of GitHub, GitLab, Bitbucket or Azure
  DevOps was never read, instead of "Passed" on the strength of the others. An AWS account already worked that way.
  Tests names the repository and says that the next run reads it. After the update, passed tests, control figures and
  framework progress can drop until that run, and past days in Trends too. A control's change approval test
  waits for such a repository only while its schedule runs.
- A control whose test reads "Insufficient evidence" no longer counts as passing because a check of that test that passed
  is attached to it. The attached check stays, and the test counts beside it.
- A check shared with an auditor opens as a page of its own, laid out like the check page your team sees: the result
  and what it means first, then the observations and the rule, with the facts of the shared revision beside them. It
  says how much was read and whether the check still needs review, and leads to the previous and the next shared check.
- The app opens faster. The server no longer holds back small answers on a connection that is already in use, about
  40 ms for each one. The code most screens share is one file that arrives after the first page's own code, a screen
  loads ahead when you point at its link, and the sidebar's screens load while the browser is idle (not when the
  browser saves data or the connection is slow).
- No result counts any more for an email domain a member removed, for a project of an Azure DevOps organization the
  connection left, and for the account a connector read before it was set to another one (Okta, Entra ID, Google
  Workspace, AWS, Slack, Jira and the other connectors that read one account). Before, the last failures of the old one
  stayed on Tests, Home and the controls for good. The old account's results stop counting when the first run on the new
  one is stored, also when that run could not read everything; until then they stay. A custom test keeps its result.
  After the update the number of failed tests can go down, a control held back only by such a failure can read
  differently, and an open task on one offers "Close by decision". Upgrade applies migration
  `0618_connector_accounts_left_behind`.
- The same now holds for code hosts. When a GitLab, Bitbucket or Azure DevOps connection is moved to another host,
  workspace or organization, no result of the old one counts, its repositories included; for GitHub, that starts when
  the new account's repositories are listed, by a member or by the next scheduled run. A repository that a listing of
  the same account leaves out keeps its results, because lost access looks the same. An Azure DevOps project list that
  could not be read once holds its test back only until the list is read again. When an account, subscription, project,
  domain or repository is read again and still fails, people are told again. The digest email says when a due task is
  on a source nothing reads any more, so that it can be closed without proof. After the update the number of failed
  tests can go down. Upgrade applies migration `0623_code_hosts_left_behind`.
- Connector pages name what failed and say why. Cloudflare and Okta tests name failing members, zones and
  administrators by email or domain instead of their provider ID, and an Okta administrator the last run could not
  read keeps the login an earlier run saw, or shows its Okta ID. The Cloudflare zone tests say why an account without
  active zones gives no result. A pull request number GitHub does not know is reported as not found. A test setting that
  cannot be saved says which values it takes, and an empty list can be confirmed in its dialog. An Okta address
  copied from the Admin Console is saved without its "-admin" part, the form that replaces a key says how to change
  the account, and turning a connector back on waits until its connection is loaded.
- Deactivating a member names what else they still own and a handover does not move: vendors, processing activities,
  data subject requests, incidents, vulnerabilities, risk treatment actions, audit requests, tasks and assets.
- Evidence requests say where the last submission stands: waiting for review, returned for changes, accepted, rejected
  or followed up. A check linked to a control names the later result of the same test on the same target when it reads
  differently; the link keeps the result it was made with. The list to link a check from has a search and names later
  results too. The Prowler page says before an import when the server has no private evidence storage.
- An AI assistant whose connection was refreshed but which did not get the answer can ask again within a minute and gets
  the same tokens. A refresh token that was used longer ago now ends its connection, and the member connects the
  assistant again.
- People who read the app in a language other than English no longer download the English texts too, about 350 KB. A
  text their language lacks still shows in English.
- Vulnerabilities, incidents and corrective actions show their severity as the same level chip as risks: bars for low,
  medium and high, and a filled square for critical. Incidents keep their columns when a severity has a long name.
- Custom rules, HIPAA risk assessments, Prowler scans, security questionnaires, SOC 2 documents, applicability
  statements, import reports, evidence requests, external findings and a framework's preview show their facts beside
  the content without a box, as the other records do. A phone shows the two that matter most under the title and the
  rest after the content.
- A test's page opens with what its last run found, in one sentence. A test that reads several repositories or accounts
  shows how many failed, passed or have no current result, and lists each with its own state.
- Tests, connector coverage, the setup checklist and audit request lists load faster in a workspace with many test
  results, and a long activity export takes about half the time.
- A two-person team can finish an access review. When no program manager is left who took no part, one who did signs,
  also when they decided on some of the accounts. Nobody decides on their own access, the review's main reviewer never
  signs, and somebody else must have decided at least one account and every kept account that matches no member; the page
  puts those back under To decide for that person. The page says so before the sign-off, and the record,
  the evidence and the export show an auditor who decided each account and that the signer took part. The record
  and the evidence also name program managers who had taken no part but lost that role or left while the review was
  open, with the day. Somebody let in again with `issue-access` counts as working here again; the command refuses it
  while another member has the same email address.
- Undoing a departure says when the app membership stays closed, also when it was ended under Members or its custom role
  was deleted. Policies that waited for the person keep the due date they had. Activity shows when somebody left a
  leaver's app membership open on purpose (migration 0621). Somebody added again under a new member ID with the same
  email address no longer signs an access review off as if they had not taken part.
- When the answer to a change of several records is lost, the dialog says "Not confirmed. Try again." instead of
  "Nothing was changed", because the change may have been saved. Trying again finishes it without saving it twice, and
  closing the dialog reads the list again. This covers new owners, vulnerability statuses, evidence requests and the
  changes in My work. When the server loses its database connection while it saves such a change, it answers `504`
  instead of `500`, so the app no longer takes that for a change that was refused.
- One connected system whose stored data cannot be read no longer hides the other systems when an access review starts:
  it is listed as "Not working".
- With text at 200% on a phone, lists, records, My work, Inbox, Home, Frameworks, Settings and the organisation chart no
  longer split words, cut names and dates, or scroll sideways. Owner filters show each person's initials. An AWS
  asset's history says "Marked as not seen", because the same event is written when its account is no longer read.
- Keyboard and screen reader use: the focus no longer gets lost after you save an answer in a security questionnaire,
  fill its answers, or switch between the password and the sign-in link, and first setup moves it to a missing name. A
  screen reader hears the column name before each fact in a list, and which questionnaire fields are optional.
- Files downloaded in Safari stay available while it asks whether to allow downloads from the site, also the private key
  of a new GitHub App and the import templates for changes and vulnerabilities.
- A new audit engagement for a period that already runs, or is over, no longer starts with a plan that is late: a
  planning phase that would be over begins on the day the plan is made. A closed engagement no longer
  says that its report is done, and marks dates it never reached as planned.
- Only when nobody else may send it can the person who prepared an answer to an audit request send it themselves; a
  member who has not signed in yet does not count. The audit team list gives a reviewer a new sign-in link, an
  auditor's email address needs a complete domain, and a handoff package that is too large says what to do next.
- The setup checklist on Home counts finished training and approved risk acceptances, once a workspace assigns training
  or accepts a risk. A checklist that read complete can open again for them.
- Closing the panel of a new GitHub App, or leaving it with **Install the App**, asks first until its
  private key is saved to the connection or the person says they stored it. A click on **Download key** or **Copy key**
  no longer counts as stored.
- A cloud install's update removes the Open Compliance images that earlier updates replaced, except the last
  one. A server that follows `main` with automatic updates kept all of them until its disk was full and the app
  stopped.
- The Activity log says more about each change. Reviews of a control and changes of a member's own notification choices
  are recorded now, the review on the control's own Activity tab too. A row about a member names that member, and
  shows the role, the name or the holder before and after where it was recorded. Turning AI assistant access on or
  off, and creating, editing or completing a task, each has its own entry, and a task's entry opens the task. Events
  from before the update keep the words they had. A link to one event opens it however many newer events there are.
- A first setup no longer leaves the administrator without a way back in. Home and My work ask a member who came in
  with a link, and has no password, passkey or connected sign-in provider, to set a password. The setup form
  requires the work email that password belongs to, and the sign-in link page names the server command that gives the only administrator a
  new code.
- Connectors lists the tools chosen in the setup in an open group of their own, and a list with one group opens it.
  The setup checklist asks for controls before the program scope and the applicability statement. Without a document
  to choose, the document form opens on the upload.
- The public demo prepares the work list Home shows when it starts, so Home no longer says "Could not load the queue"
  on a small server.
- The example workspace shows more: a security questionnaire that arrived as a customer's Excel file and is partly
  answered, a Trust Center with the project's name, two documents about it and the status of SOC 2 (three parts),
  ISO/IEC 27001 and GDPR, and two failing Google Workspace tests. An example that is already running gets them at its
  next start; its two earlier Trust Center documents are withdrawn and stay under Evidence.
- When the server cannot save a scheduled read of GitHub, GitLab, Google Workspace or an email domain, it waits an hour
  before it reads the source again. It used to read it again every few minutes for as long as saving failed.
- A person whose earlier certificate had already lapsed when a training was assigned gets the training's full time,
  instead of being overdue the same day. A lapsed completion shows its date and can be withdrawn. Upgrade
  applies migration `0624_training_due_from_assignment`.
- Members are told when a training is assigned to them, by a change to its audience or because they joined a group that
  has it, when somebody replies in a comment thread they wrote in, and when the owner of a task they asked for finishes
  it. Each follows the member's own choice for **Assigned to me**. My work also lists open incidents whose owner left or
  cannot open them for the members who manage the program. Upgrade applies migration `0625_member_notices`.
- A linked check that passed stops counting for its control once a later result of the same test on the same target
  failed: the failure counts in its place on the control, in framework readiness and in the reports, until a later run
  replaces it. After the update a control or a readiness figure can go down for that reason, and Trends shows it from
  the day of the failure. Signed statements, closed audit periods and the requests a pass linked before the failure had
  closed stay as they were.
- An evidence request reads **Not accepted yet** instead of **Never provided** when evidence was sent but no reviewer
  accepted it, and the list can be filtered by it. Scripts that read `GET /api/workspace/evidence-requests` get the new
  state `not_accepted` and its count `notAccepted`.
- When a vendor's last review decided to end the relationship, its owner has the vendor in My work until it is
  offboarded, instead of seeing it again at the next review date. A completed action of a treatment plan shows the
  day it was completed.
- The owner of an incident follow-up or of a treatment plan action now has it in My work and can complete it there,
  whatever their presets. They read only that action, not the incident or the risk register. The owner of a treatment
  plan action also gets a notice, and completing a follow-up is recorded on the incident's timeline.
- An update of a large database is no longer reported as failed while it is still running: `docker compose up -d --wait`
  waits up to 30 minutes for the app to apply its migrations, and returns within seconds once it is ready. A cloud
  install waits as long, and `opencompliance restore` no longer stops the app while it updates an older backup.
- A migration that fails says which one and why, where the database stopped, and which copy of the database undoes the
  update. An older version that refuses a newer database names that copy too. The steps to
  [undo an update](docs/workspace-recovery.md#undo-an-update) now save the version in `.env`, and the steps to
  [restore a backup](docs/workspace-recovery.md#restore-a-backup) work as written for a server set up with
  `scripts/setup.sh`.
- An access review reads more account lists: a CSV may separate columns with semicolons or tabs, call the account
  "Email" or "Username", and hold other columns, which are left out. A refused file says what is wrong and in which
  row, and the form offers a sample file. Your own account in a review says who decides on it.
- More people can open Home at the same time. The server opens up to 20 database connections instead of 5 (fewer on a
  small server: 10 with 2 cores and 2 GB), and a request that still gets none after about 8 seconds answers `503
  server_busy` instead of `500 access_unavailable`. In a large workspace that can still happen when many people open
  Home at the same moment. A database that admits fewer than 40 connections gets half of them used, and never fewer
  than 5. If other applications share your database, set `OPEN_COMPLIANCE_DATABASE_MAX_CONNECTIONS` ([Database
  connections](docs/self-hosting.md#database-connections)).
- The other connectors name what failed too, instead of a provider ID: people by email or display name (Slack, Entra ID,
  1Password, JumpCloud, Tailscale, Google Workspace, KnowBe4, BambooHR, Rippling, Deel, Vercel, Netlify, Render),
  devices by their name (Intune, Jamf Pro, Kandji, Fleet, SentinelOne, Sophos, CrowdStrike, Microsoft Defender, Qualys,
  Tenable), and projects, sites, services, incidents and issues by their title. A record without a name keeps its ID,
  and accepted exceptions still match on the ID. When a Cloudflare account has no active domain, the test says so and
  says it once.
- When you add checks to an existing audit engagement, the Add evidence panel says that unredacted checks can show names
  and email addresses of people. An engagement limited to redacted check copies does not show it.
- `opencompliance update` on a cloud install that checks who built the image takes its backup before it downloads the
  new one. A server that restarts after a failed backup then still starts the version it had.
- Test titles are shown in your language on every screen, not only on some connector pages: Tests, Evidence, Exceptions,
  Controls, Activity and the connector pages. So are the entries the server adds to an incident's timeline, also the
  ones already recorded, what each Slack test covered, and why a connector's settings were refused. Records you write
  and exports keep their wording. The search on Evidence and My work, in Activity's record filter, in the command
  menu and in an audit's evidence picker finds a test by the title you see.
- CSV files open in Excel on Windows with names such as Şule or Çağrı intact. This covers audit populations, vendor and
  security questionnaires, the activity log, access review and policy acknowledgement evidence, processing activities,
  HIPAA risk assessments, new hires, offboarding and the import templates. Exports already stored stay as they were.
- In a vendor questionnaire, **None currently held** clears the other certifications, and picking a certification clears
  it. An older answer that held both reads as unanswered.
- A test on Azure or Google Cloud reads "Insufficient evidence" while a subscription or project the connector is to read
  was never read, instead of "Passed" on the strength of the others, as for a selected repository. Of a Google
  Cloud organization these are the projects its last complete read found, and any found since, also when the run stopped
  before it came to one. Passed tests, control figures and framework progress can drop until the next run
  reads it. Upgrade applies migration `0628_cloud_targets_never_read`.
- **Run again** on GitHub also reads the pull requests merged since the last collection, for every selected
  repository, so change approvals, coverage and the last complete run move with it. Until now only the schedule
  read them. The next scheduled run follows one interval later. It works with the schedule off too.
  In the panel of the change approval test, **Run again** starts the same run instead of asking for dates.
- After GitHub is disconnected, its page no longer shows an earlier pass when the results cannot be read again, and
  every connector's page says that it is disconnected while its results still load. On GitLab, a project taken out
  of scope no longer keeps a test failed because its last run read its merge requests in several parts.
- A leaver to whom no system or checklist item applies reads "Nothing to check" in Leavers, its counts and the CSV
  export. Until now they counted as removed on time. The API has the new state `nothing_to_check`.
- A removal of access can no longer be dated before the person's known first day, and the form points out a leaving
  day before it. A person's own page can mark them as left and undo a departure.
- Home, My work and the setup checklist answer faster in a workspace with many test results. Home reads only what its
  test counts need instead of the whole list of tests, and My work reads the details of a row only for the rows it
  shows.
- Erasing a former member, for a privacy request or when a retention period ends, also clears the name, email and
  department in their **People** entry. The entry stays under the member ID, because policy rounds and trainings refer
  to it, and the next read of an HR system or directory does not fill it again. The update finishes earlier erasures:
  migration `0630_erased_members_in_people` clears the entries of members whose details were erased before, which cannot
  be undone. It leaves alone anyone who works here again, an entry that the last read of an HR system or directory still
  lists as working here, and an entry under an open legal hold on people records. Such an entry keeps its details, and
  that member cannot be erased a second time.
  [Privacy](docs/privacy.md#erase-a-persons-details) lists what an erasure removes and what stays as evidence.
- When two people add the same HIPAA threat to the risk register, the first linked risk stays linked, and the second
  person is told. Linking another risk to that threat through `/api` answers 409 `threat_already_linked`.
- An encrypted PDF, such as a report its auditor locked against changes, can be shared on request in the Trust Center.
  It cannot carry the line that names its requester, so the app asks before it shares the file as uploaded. The
  document and its access requests say so. Upgrade applies migration `0631_trust_document_unstamped`.
- Google Cloud accepts a service account key file only with one of Google's own token addresses in it. Key files
  downloaded from Google have one, so nothing needs to be done for them.
- Scheduled retention runs every 10 minutes instead of every 30 seconds. It no longer looks again at every record of a
  class on legal hold, which kept a server with a long history busy without end, and it deletes in steps of 5,000
  records, so a first run over a long history keeps its progress when the server restarts. What is deleted, and how
  long it is kept, does not change.
- Approving a Trust Center access request covers the documents the manager saw. A request that changed in the meantime is
  not approved; the page shows the current list to look at again.
- Some connector tests that passed before can now fail or read insufficient evidence at their next run, with nothing
  changed on your side. Earlier results stay as recorded.
  - Google Cloud and Azure firewall tests (SSH, RDP and all ports open to the internet) count `::/0`, every IPv6
    address, as the internet by default. If you set `OPEN_COMPLIANCE_GCP_PUBLIC_SOURCE_RANGES` or
    `OPEN_COMPLIANCE_AZURE_INTERNET_SOURCES` to the former default, it reads as the new one. Any other list stays as you
    set it.
  - The same tests, the Cloud SQL, DigitalOcean firewall, database and Kubernetes tests, and the Supabase network
    test also fail when the ranges of one rule or list only together hold every address, such as `0.0.0.0/1` with
    `128.0.0.0/1`.
  - Confluence spaces: access given to anonymous visitors by a space role counts too. A space whose permissions or
    roles cannot be read, or name nobody, reads insufficient evidence.
  - Azure DevOps auditing: the two auditing tests count only entries of the last 8 days, so an old entry no longer
    shows that auditing is on. In an organization without a recent entry they read insufficient evidence and say what
    to check.

## 0.2.0 (2026-12-23)

Open Compliance is in **alpha**: screens and features still change quickly from one release to the next. From this
release on, a release with new features raises the middle number (0.3.0) and one with fixes only raises the
last (0.2.1). What alpha, beta and 1.0 mean is under
[Release stages](docs/maintainers.md#release-stages).

**Before you update**

- **Your team gets new email.** With email set up, notices about assignments, approvals, audit requests and access
  reviews are now sent as they happen, by default. 0.1.5 listed them but sent none. Members change this under
  **Settings**, **Notifications**, and administrators under **Defaults for members**. Work that was already open is not
  announced again; only access reviews that became overdue in the last seven days are. The daily work digest lists your
  overdue and due soon work as before, and now includes access reviews and audit requests, also ones that were already
  open.
- **The server now asks GitHub for the newest release**, at most twice a day, and sends nothing about your
  installation. It is on by default; `OPEN_COMPLIANCE_UPDATE_CHECK=off` turns it off.
- **If `opencompliance update` stops with "Private evidence archive is missing a database-referenced object"**,
  retention or an erasure has deleted an uploaded file, and the backup script of 0.1.5 or older cannot take the
  backup the update starts with. The nightly backup stops with the same message. Fetch only the new script, then
  update as usual
  ([more, also for Docker Compose](docs/workspace-recovery.md#a-backup-stops-after-a-file-was-deleted)):

  ```sh
  sudo git -C /opt/opencompliance/src fetch --depth 1 origin tag v0.2.0
  sudo git -C /opt/opencompliance/src checkout FETCH_HEAD -- scripts/workspace-recovery.sh
  sudo opencompliance update 0.2.0
  ```

  The update then reports the fetched script as "edited by hand" and puts it back as released. That is expected.
- Back up first: 0.1.5 refuses a database 0.2.0 has migrated.
- Stop the 0.1.5 server before you start 0.2.0. The app copies its database before migrating, which needs every other
  connection closed and as much free disk as the database uses. If the copy cannot be made, 0.2.0 does not start and
  migrates nothing. A database role that may not create databases gets a warning instead and no copy. With more than
  one app server on one database, set
  `OPEN_COMPLIANCE_COPY_BEFORE_MIGRATIONS=off`; with Docker Compose this takes effect only with the Compose files of
  0.2.0, because those of 0.1.5 do not pass it to the app.
- A server that follows the image tag `0.1` stays on 0.1.x: move to `0.2` or `latest`.
- A server installed from the README keeps working with no new step. To turn on document uploads and saved
  connector credentials, see
  [Add storage to a server you already have](docs/install.md#add-storage-to-a-server-you-already-have).
- Changing how long uploaded documents are kept, running retention on them and erasing them for a data subject request
  now also need program management. A custom role with only the privacy and contribution capabilities could do this
  before and no longer can; add program management to it if it should.
- Members whose role only approves can now open the changes and the vulnerabilities that wait for their decision or
  carry one, and nothing else they could not open before.
- If you connected Google Cloud with your own custom role, add the permission the firewall tests now need. For the
  role the app's commands create:

  ```sh
  gcloud iam roles update openComplianceProjectReader --project PROJECT_ID --add-permissions compute.firewallPolicies.list
  ```

  For an organization-wide role, use `--organization ORG_ID` instead of `--project PROJECT_ID`.
- **Scripts that use the API.** Updates and decisions now have to say which version they were made on, or the answer
  is a `400`, in most cases naming the missing field. A decision on a record that changed since it was read is refused
  with `409` `revision_changed`.

  | What the script does | Field to send |
  | --- | --- |
  | Update an incident, a breach assessment or a data subject request | `expectedUpdatedAt` (`null` for the first breach assessment of an incident) |
  | Approve or reject a change, approve an incident exercise | `expectedUpdatedAt` |
  | Decide on accepting a vulnerability or on a false positive (proposing needs no field) | `expectedUpdatedAt` |
  | Send `confirmNonPublicDisclosure` for a Trust Center document, also when a non-public document moves to another file version | `expectedUpdatedAt` (the `400` does not name it) |
  | Change the server address of Auth0, Fleet, Jamf Pro, Kubernetes, Okta, PostHog, SentinelOne or Sentry | the token or key in the same request, or `400` `connector_secret_required` |
  | Sign off an access review | `expectedLatestDecisionAt` |
  | Review a policy whose draft was saved again before it was submitted | `expectedDraftEdits` |
  | Review whether a corrective action was effective | `expectedRevision` |
  | Verify a fix or send it back | `expectedFixedAt` |

  For example, to approve a change, send the `updatedAt` you read from `GET /api/changes/{id}`, exactly as you read it:

  ```http
  POST /api/changes/{id}/approve
  {"requestId": "…", "expectedUpdatedAt": "2026-12-23T08:15:00.123456Z"}
  ```

  A new timeline entry or a completed follow-up now also changes an incident's `updatedAt`.
- A vendor's approval or end, an implemented change, the receipt and the answer of a data subject
  request, a completed internal audit or management review, an effectiveness check and a breach notice can no longer be
  dated in the future, and neither can the end of the period of manual evidence. The API answers `400` for such a
  date, and an import marks the row as invalid. One already saved stays as it is: if it moved the next internal audit
  or management review too far ahead, correct that date under **Set review cadences**.

**Migrations** the update applies (sixteen; there is no 0582):
`0577_trust_center_design`, `0578_document_viewed_activity`, `0579_access_review_notices`,
`0580_custom_tests_on_connected_data`, `0581_access_review_schedules`, `0583_questionnaire_suggestion_reasons`,
`0584_people_sources`, `0585_audit_request_notices`, `0586_soc2_documents`, `0587_trust_access_intake`,
`0588_aws_accounts`, `0589_notification_no_access`, `0590_access_review_evidence`,
`0591_trust_document_access_confirmation`, `0592_not_stated_coverage_reason`, `0593_connector_settings_removals`.

**Coming from 0.1.4 or older:** you can go straight to 0.2.0; read the notes of every release in between. If you
used the Heroku connector, the update deletes its connection, saved token, schedule and check results (evidence
under a legal hold or an open audit engagement is kept until it is released), and you first have to remove
`deploy/compose/heroku.yaml` and any `OPEN_COMPLIANCE_HEROKU_*` setting.

**Some results can change after the update**

Checks that read as passed can now read as failed or insufficient evidence, for example Azure storage where
anonymous access was never set. Nothing in your systems changed; the new result is the accurate one.

- GitHub's secret scanning test now counts open alerts for generic patterns and AI-detected passwords. An old pass
  stays until the next daily run replaces it, so this test can turn to failed after the update.
- Checks no longer pass on what a source did not show. This covers Tenable servers scanned more than 30 days ago,
  DigitalOcean and Render checks whose chosen scope matches nothing, CrowdStrike hosts that never state whether they
  face the internet and were not seen lately, AWS Windows servers without a role or application inventory, Azure
  servers whose last update assessment did not finish, Azure storage that never states its anonymous access setting,
  and Snowflake users without an email address when someone has left. Some of these can now read as insufficient
  evidence.
- Some connector tests now read insufficient evidence when the source leaves out a fact they need: whether a JumpCloud
  user is activated, the findings list of a DigitalOcean security scan, the level of a Supabase advisor finding,
  whether a Vercel Owner's membership is confirmed, the membership status of a Cloudflare member, the membership
  status or organization roles of a MongoDB Atlas user, the severity of an Azure DevOps security alert, and the rules
  of an Azure network security group. A
  Cloudflare zone listed without a status is now checked like any other active zone.
- Controls, scope and ISO 27001 traceability no longer count a control as evidenced while its own connector test
  fails, or while a required evidence item is missing, out of date or its document was deleted.
- A passed result stops counting on every page, total and export once its source is disconnected, turned off or
  loses its settings, and connecting it again does not bring the old pass back. A pass older than eight days also
  leaves Home, as it already left controls. The Tests page shows such a test as "No current result" and says why;
  the next run gives it a result again. Failures and insufficient evidence keep counting, so after the update the
  number of passed tests, a control, the progress of its frameworks, the Statement of Applicability and an evidence
  request it covered can go down where a source is disconnected, until it is connected and read again. Settings
  removed before the update left no record, so their passes count for up to eight more days. Upgrade applies migration
  `0593_connector_settings_removals`.
- The Google Cloud firewall tests (no public SSH, RDP or other ports) now look for firewall policies. After the
  update they can turn from passed to insufficient evidence: where a firewall policy is attached, because the rules
  inside it are not judged yet, or where the policies cannot be listed. If you made the custom role with the
  commands shown in the app, add `compute.firewallPolicies.list` to it; Security Reviewer already has it. In
  organization scope the Compute Engine API must also be on in the service account's own project.
- Offboarding no longer counts an account as removed when a later run finds it active again.
- Exceptions accepted before the update no longer cover new failures of five tests whose rule changed: GitHub secret
  scanning, the three Google Cloud firewall tests (SSH, RDP, all ports) and Linear change approvals. Accept them again
  if they still apply.
- GitHub and Google Workspace tests now run every 24 hours by default instead of only on request, also on servers
  already connected. A schedule someone turned off stays off, and the interval can be changed. Google Workspace needs
  the server encryption secret for this.
- Linear change approvals compare the approver with the person the issue was assigned to when it was approved and
  when it was implemented (rule version 3).
- AWS: the three IAM Identity Center checks read not applicable in an account that has no Identity Center access,
  instead of insufficient evidence. An own read-only policy needs `organizations:DescribeOrganization` and
  `iam:ListRoles` for it; AWS's `SecurityAudit` policy has both.
- The new Okta checks (below) can add failures and open work after the first run.
- Anthropic: when the key may not list legacy admin keys, the check reads the other key types and names the gap.

**What you will notice first**

- A new look on every screen: more room, rounded surfaces, warmer colours, named columns in lists and calmer forms.
  Sign-in, setup and sign-up have it too.
- Home opens with what to do now, and an outside auditor or penetration tester lands on what waits for them.
- Work reaches the people it waits on: audit requests, access reviews, assignments and approvals are in My work and
  the inbox.
- Risks is sorted by highest rating, and its matrices start folded.
- The summary tiles on Home are gone; their facts are in the opening sentence and the cards below.

**New**

- Record pages open with where the record stands and what needs doing: controls, risks, vendors, policies,
  incidents, audit engagements, corrective actions, changes, vulnerabilities, finished access reviews, privacy
  records, obligations and AI systems. A control's page lists what needs work before what is in place, with the
  control's own tests among them. The other record pages keep their previous layout for now.
- The Controls list opens with a bar of how the controls stand, and each row says why in words ("2 of 18 checks
  failed") instead of a status badge. The filters are together behind one button, which can also show retired controls.
- Uploaded evidence opens in the app: PDF, Excel, CSV, text, PNG and JPEG, and the text of Word and PowerPoint files,
  in the document's panel and full screen, for every stored version. Activity records a preview as viewed and a saved
  copy as downloaded.
- Custom tests on connected data: build a test in a form on **Tests**, from what the connectors already collected,
  with no script or token. A preview shows the result before the test is turned on. Data that is missing,
  incomplete or older than 8 days gives insufficient evidence, never a pass.
- Trust Center: the public page comes in three designs (Classic, Sidebar and Cards), chosen under Branding and domain;
  a page keeps Classic until someone chooses. Documents have their own buttons and **Request access** stands on the
  first screen. Subprocessors from the vendor catalogue show their logos, a shared link shows the workspace's own logo,
  and the public page loads only its own code and one language.
- Vendor catalogue: Pipedream, Apify and Qdrant Cloud, and an existing vendor can be linked to its catalogue entry.
- One workspace can read several AWS accounts, each through its own read-only role. A test passes only when every
  connected account was read and passed, an account that could not be read is named, and each check says which account
  it came from. Custom tests and access reviews cover every account. A workspace with one account keeps working as
  before ([Several accounts in one workspace](docs/connectors/aws-account-setup.md#several-accounts-in-one-workspace)).
  Upgrade applies migration `0588_aws_accounts`.
- People can come from Google Workspace, Okta or Microsoft Entra ID. Choose the source under **People**, **Source**; it
  then replaces the connected HR systems, so there is one source at any time. Accounts that are no person are left out
  and can be corrected, and a suspended or deleted account is a possible leaver until someone confirms it. The
  connectors need no new permission ([People from an identity
  provider](docs/connectors/people-joins-setup.md#people-from-an-identity-provider)). Upgrade applies migration
  `0584_people_sources`.
- Audit requests reach the people they wait on: a request is in its owner's My work until it is answered,
  requests nobody owns and prepared answers are in the program managers', and an answer that was sent is in the
  auditor's. Each side is told about new requests, answers, returned answers and messages. Only a member who
  manages the program can own a request; one that already has another owner is listed as needing an owner,
  and what follows on it goes to the program managers. A sampled request goes by its number ("Sample 7") in
  every message that leaves the app and for AI assistants, because its title often names a person.
  Upgrade applies migration `0585_audit_request_notices`.
- Notices about assignments and approvals now arrive. A member is told when an evidence request or a task is given to
  them, when a policy, a change, a risk acceptance, a check exception or a decision on a vulnerability waits for them,
  and when what they submitted was decided. Items one person hands over in one step arrive as a single notice, and so
  do the requests the evidence schedule opens together. Settings already listed these notices, but nothing sent them.
  With email set up, the notices about assignments, approvals, audit requests and access reviews are now also sent by
  email as they happen, by default; only failed checks wait for the digest. Each member changes this under
  **Settings**, **Notifications**, and administrators under **Defaults for members** there.
- Access reviews reach the reviewer: an open review is in their My work and work digest, they are told when it is
  assigned to them and when it is overdue, and a finished review asks the program managers who may sign it off.
  Upgrade applies migration `0579_access_review_notices`.
- Access reviews repeat: a review of connected systems or workspace members can start again every month, quarter,
  half year or year with the same systems and reviewers, and each connected system can have a reviewer of its own.
  When the accounts of a system cannot be read, no review starts, program managers are told once and the server
  tries again every hour. A finished review that nobody in the workspace may sign off now says so.
  Upgrade applies migration `0581_access_review_schedules`.
- Access reviews are evidence: a signed-off review can be added to a control as a restricted document, with the likely
  control already chosen. A repeating review that cannot start for any reason now says so and program managers are
  told once. Upgrade applies migration `0590_access_review_evidence`.
- SOC 2 documents under Audits: start a system description, a management assertion or a bridge letter from the
  recorded scope, vendors, policies, responsibilities and controls. The draft marks everything that is not recorded and
  every conclusion that is management's to make, and cannot be approved while a mark is left, when records changed since
  the text was written, or before its period is over. Download it as Word or PDF, and keep the signed file as an evidence
  document that retention does not delete. Upgrade applies migration `0586_soc2_documents`.
- Security questionnaires: **Suggest answers** now matches a question to an earlier answer or a policy in force
  that covers the same topics in other words or another language, shows which topics they share, and says when the
  answer is in another language than the question. It leaves out an answer that does not say how often, how long,
  how many or who when the question asks it. It runs on the server and needs no AI. With
  [AI drafting](docs/ai-drafting.md) on, **Draft with AI** writes the remaining open answers one after another.
  Every answer still waits for a person's approval.
- Okta connector: five more checks on every run. They cover the password policies, how long a session lasts,
  whether every user (not only administrators) is asked for a second factor, accounts nobody has signed in with
  for 45 days, and the number of super administrators. They need no new Okta scope. The limits are settings with
  published defaults, except the number of super administrators, which you set before that check gives a result.
  When accounts come from Active Directory or LDAP, enter the shortest password your directory allows, because
  Okta does not enforce the length for them. A pass that rests on it says that it was entered and not checked.
  A policy, account or role the connector could not read in full is insufficient evidence, never a pass.
- An audit engagement holds up to 300 records instead of 50, so the 93 controls of ISO 27001 Annex A, or a control
  register of up to 300 controls, fit in one audit. Long lists in an engagement are shown 50 at a time, controls by
  title. Each record shows the auditor's latest answer however long the feedback is, the handoff package carries up to
  6,000 feedback entries instead of 1,000, and its preview says when the package would be too large to download.
- The command menu does things as well as finding them: it lists what the open record or page offers, such as a
  status change, a new owner or a test run, and creates a risk, vendor, policy, incident or access review from any
  page. Each action is the screen's own button, so it asks for the same permission, form and confirmation.
- Offboarding: a leaver's record lists the service accounts the person answered for on their end date that still
  worked then. Each stays open, and becomes overdue like any other access, until the account is revoked,
  its token expires or an administrator hands it to another member.
- **Send feedback** in the account menu opens a bug report, an idea or a question on this project's GitHub with the
  version, page, browser and language filled in, or the private form for a security problem. The app posts nothing:
  the member reads it and sends it from their own GitHub account. Internal members see it.
  `OPEN_COMPLIANCE_FEEDBACK` points it at your own address, for every member, or turns it off
  ([Send feedback](docs/self-hosting.md#send-feedback)).
- Shared installations (`OPEN_COMPLIANCE_DEPLOYMENT_MODE=multi`): each workspace can also connect its own Render
  account from Connectors, with its own organization audit log key if it has one, its own MongoDB Atlas
  organization and its own Cloudflare account.
- An approval or decision is refused when the record changed after it was opened.
- Import from CSV on Risks, Vendors, Assets and People: each has a template and reads files of up to 1,000 rows.
  Before anything is saved, a review names each problem by its line and shows which records are already there.
  An import only adds records: one with the same name stays as it is, so the same file can be imported again.
  People are matched by work email, never by name; importing them is offered on a computer or tablet, not on a phone.

**Installing and updating**

- A new install takes one command before the start, `scripts/setup.sh`. It saves the password, the release and the
  Compose files in `.env` and makes the encryption secret, so document uploads and saved connector credentials work
  from the first start and a new terminal finds the same server. An installed server needs no step to keep working.
  To turn the two on there, see
  [Add storage to a server you already have](docs/install.md#add-storage-to-a-server-you-already-have).
- With Docker Compose, the app, the bundled database and the HTTPS proxy start again after a crash or a reboot, unless
  you stopped them.
- After an update the browser no longer keeps showing the old interface. This first time, reload the page once.
- `open-compliance-api sign-in-code` on the server gives an administrator who can no longer sign in a code that works
  once, within 15 minutes. It does not apply with a server-wide identity provider. It never makes a new member.
  [Sign-in and access](docs/sign-in-and-access.md) has the command.
- Updates keep a copy of the database. Before an update applies new migrations, the app copies its database
  on the same PostgreSQL server as `<database>_before_<migration>`, without sign-in state, and keeps one copy,
  so an update can be undone by swapping two databases ([Undo an update](docs/workspace-recovery.md#undo-an-update)).
  A failed update keeps the copy taken before it. If the copy cannot be made, the app stops before migrating and
  says why. A database role that may not create databases gets no copy and a warning.
  `OPEN_COMPLIANCE_COPY_BEFORE_MIGRATIONS=off` turns it off; use it when more than one server shares the database.
- New release notice: administrators see that a newer release is available above Settings in the sidebar, and the newest
  release with its notes under About. The server asks GitHub's public releases API at most twice a day and
  sends nothing about the installation. `OPEN_COMPLIANCE_UPDATE_CHECK=off` turns it off.
- [Keep Open Compliance up to date](docs/updates.md) explains the image tags and automatic updates with Watchtower
  or Renovate.

**Fixed**

- The Activity page opens again after somebody changes who can download a published Trust Center document, sends a
  document for signature or signs in through an embedded link. When the browser cannot read the details of a record,
  the page now lists it with its label, person and time and says so, instead of not opening.
- A field that picks a person, such as Assignee or Owner, no longer stays empty on a slow connection when the language
  settings arrive while the people load.
- A GitHub or Slack connection saved with the wrong key can be removed from its page and set up again.
- A connector reads again as soon as its credentials are changed, instead of showing the old refusal until the next
  scheduled run.
- The Slack page says when Slack refused the token or could not be read, and its tests no longer report that nobody
  was found when the member list was not read. The Okta page says when the sign-in policies could not be read.
- The activity log names the system, not the member, as the one who acted when a command on the server gave or ended
  someone's access.
- Two people editing the same policy draft no longer overwrite each other without notice: the second save is
  refused, says that the policy changed and keeps the typed text. An entry of the Statement of Applicability closes
  after it is saved, and the name and description of a program scope entry can be changed again.
- A test that could not be decided because the source answered without the needed detail now says "The source didn't
  state enough to decide" instead of "The source was unavailable", and its guidance no longer sends you to look for a
  connection fault. It applies to Okta, JumpCloud, Cloudflare and Datadog; earlier results keep their recorded
  reason. Upgrade applies migration `0592_not_stated_coverage_reason`.
- Owner choices for controls, tests, corrective actions and remediation tasks list only people who may own them, so
  the save is no longer refused.
- A control's next review date set by its last review is shown as such in the edit form, instead of an older date
  whose change did nothing.
- Submitting evidence says why a file was refused, and the control choice for a document or an evidence form searches
  the whole register.
- Once a Statement of Applicability is approved, starting again from the adopted controls asks first and says that
  the approved exclusions and justifications are not carried over.
- Audits ask before a typed reply, message or note is thrown away, and name open requests before an engagement is
  completed and a missing audit team before it is released.
- An auditor who completes an audit is told why the access ended, and the People register samples
  leave out an auditor whom the register knows only from signing in, and say how many were left out.
- The offline check of a handoff package prints the last day of the period, not the day after it.
- Changing the server address of Auth0, Fleet, Jamf Pro, Kubernetes, Okta, PostHog, SentinelOne or Sentry asks for
  its token or key again.
- A file attached to an answer in an open audit is no longer deleted when its retention period ends.
- The audit handoff package says which kinds of selected records it does not carry, and how many of each, such as
  vendors and incidents, in the export panel, in `handoff.json` and in the signed manifest. The package format is
  unchanged.
- A finding whose retest finds the problem still open after a verified fix asks for remediation again.
- A control review recorded shortly before its due day no longer keeps that day as the next review: it asks for the
  next date, or for **No next review**.
- An auditor's open audit closes within 15 seconds when their access to it ends. A refused form brings its message into
  view. An AI assistant can list the tests again, also for one connector.
- In an audit, the time after a member disconnected GitHub reads as not connected, in the continuity of its checks and
  in the gaps of a change population.
- A connector that a member disconnected no longer asks to be repaired.
- Removing a connector's settings removes all of them, so it no longer stays under **Needs attention**. What an earlier
  removal left behind is cleaned up when the server starts.
- Connector runs that a stopped server left unfinished start again after a restart instead of waiting for their next
  scheduled time.
- A failing test's task goes to its control's owner when the chosen owner has left or can no longer own it.
- **Needs attention** opens in under a second in a workspace with thousands of records. It could take fifteen.
- With `compose.https.yaml`, sign-in limits now count each visitor on their own.
- The limit of 300 sign-ins at an identity provider from one public address in 15 minutes now also covers the
  server-wide identity provider. A private address is left out, because it may be a proxy or an office network
  everybody comes through.
- Backups work again on a server where retention or an erasure has deleted an uploaded file: the backup script no
  longer expects the deleted file. It now also checks that training materials, redacted copies and signed files are
  in the backup.
- Slack, Microsoft Teams and webhook messages about an overdue leaver no longer name the leaver: they say
  "Offboarding is overdue" and link to the record. The email to the person responsible still has the name.
- A notice reaches only a member who can open its record, checked when it is written and again when it is sent. The
  delivery log says "The member can no longer open it" for one that was held back after it was queued. An
  administrator whose role cannot open any check is no longer told about failed checks. An auditor invited before
  their access starts is told the date it opens, without the audit's name.
  Upgrade applies migration `0589_notification_no_access`.
- The Trust Center's public forms now limit each visitor as well as the whole workspace, and repeated requests are
  counted correctly. The cookie banner's consent records have a daily limit for each visitor, and the banner sends a
  choice again when the server could not take it. Upgrade applies migration `0587_trust_access_intake`.
- A single sign-on that is cancelled at the identity provider, or refused, leads back to the sign-in screen with a
  message instead of ending on an error answer. An administrator's SAML connection test leads back to the
  workspace settings.
- Trust Center: publishing an internal document on request now says that only people whose request is approved can
  download it, and a waiting request whose documents were all withdrawn says so instead of offering an approval
  the server refuses. Changing a non-public document from on request to anyone asks for the same confirmation as
  publishing it, and Activity records who gave it. A change to a published document is refused when someone else
  changed it after the dialog opened; API clients send `expectedUpdatedAt` with a confirmed disclosure. Upgrade
  applies migration `0591_trust_document_access_confirmation`.
- GitHub **Run now** for change approvals no longer refuses a window with more than 50 merged pull requests: it
  collects it in parts.
- On shared installations, the server log names the workspace of a DigitalOcean run that records nothing, and
  JumpCloud's schedule no longer spends its turns on a workspace whose run cannot start.
- A connection that does not work at all reads **Not working**, apart from one that only needs attention.
- ISO 27001 numbers no longer count retired records.
- The test counts on Home are dated by the oldest result in them, not by the newest check of any connector.
- Some long or wrong Turkish wording is corrected.
- After a restore, a second app server starting at the same moment no longer fails to start.
- Titles, the sidebar, Settings, filter bars, calendars and tabs lay out correctly with larger text and on phones
  and tablets.

## 0.1.5 (2026-12-20)

- Heroku connector removed. Heroku has been in maintenance mode since February 2026 and the connector could
  not be tested. Its checks stop showing at once; evidence under a legal hold or an open audit engagement is
  kept until it is released, then expires by its retention rule. Remove `deploy/compose/heroku.yaml` and any
  `OPEN_COMPLIANCE_HEROKU_*` setting from your deployment. Upgrade applies migration
  `0573_remove_heroku_connector`.
- Doppler connector: checks that every member signs in with MFA (or through single sign-on) and reviews
  service account tokens. Upgrade applies migration `0574_doppler_connector`.
- Email and sign-in set up in the app: an administrator sets up email sending under Settings, Notifications,
  Channels, Email (presets for Resend, Amazon SES, Postmark, SendGrid, Mailgun, Brevo, Google Workspace,
  Microsoft 365 or any SMTP server, with a test email that also reads the sender domain's SPF, DKIM and
  DMARC), and connects Google or an OpenID Connect provider as a sign-in button beside links, passwords and
  passkeys. A server that sets `OPEN_COMPLIANCE_SMTP_*` keeps using it. Upgrade applies migrations
  `0566_email_settings_events` and `0568_sign_in_providers`.
- Access reviews: a workspace members review lists the workspace's working service accounts next to the
  members, with who created each one, the member who answers for it and whether that member still belongs to
  the workspace, its scopes and grants, when it was issued and last rotated, and when it was last used. The
  reviewer keeps, revokes or reassigns it like a member, and an administrator can hand an account to another
  member from Settings. Upgrade applies migration `0567_service_account_reviews`.
- Policies: people without an account can acknowledge a policy through a single-use personal link, and
  Pending acknowledgements shows who still owes one, by policy or by person, with reminders. An invitation
  stays due while a workspace is suspended. Upgrade applies migration `0575_policy_acknowledgement_links`.
- Results may change after the upgrade: an automated evidence item counts today's results of its control's
  own connector tests, and a control whose connector test fails reads Check failed instead of No evidence.
  When no HR system has shared a people roster, leaver tests say so instead of "The source was unavailable"
  and the connector's health is not lowered. Upgrade applies migration
  `0572_no_people_roster_coverage_reason`.
- Checks and tests: a failed test names the affected items and counts them, and AWS and GitHub tests explain
  the risk they guard against. Linear change approvals read issue history in batches (a large team no longer
  runs out of time) and compare the approver with the assignee. Cloudflare reports a malformed or unknown
  token as refused instead of a missing permission.
- Evidence: Documents lists the documents the workspace's controls require (missing, due soon or stale) and
  pins an upload to a control's evidence item. Frameworks shows evidence progress beside requirements met
  and previews a framework's requirements from the list.
- Security questionnaires: an uploaded workbook is read on every sheet that has a question column, not only
  the first, and the column headers are recognised in every language the app or the Trust Center is shown in
  ("Question", "Soru", "Frage", "質問"...). After choosing the file, the upload panel shows each sheet with its
  question count and lets you skip a sheet or pick its question and section columns. With more than one sheet,
  a question with no section takes its sheet's name. A cover sheet of instructions is no longer read as
  questions when another sheet has a question column.
- Also new: comment totals (with replies and resolved threads) in the Controls, Policies, Risks, Vendors and
  Evidence requests registers; Trainings filters by group and lists KnowBe4 accounts that match nobody;
  five AI and agent risks in the risk catalogue; Clerk in the vendor catalogue; every interface string
  translated in all nine languages.
- Interface: Home groups setup into four phases and shows open steps first; test and evidence side panels
  put the result and its actions first; registers keep their content and actions within reach on phones;
  connector pages share one layout.
- Shared installations (`OPEN_COMPLIANCE_DEPLOYMENT_MODE=multi`):
  - each workspace can connect its own DigitalOcean and JumpCloud account from Connectors. Saving,
    replacing, turning off or removing one affects no other workspace, and scheduled runs read each workspace
    with its own credential, JumpCloud also in its own region. The server needs its encryption secret. Other
    connectors that need a credential are still unavailable there
    ([Connector settings by workspace](docs/multi-workspace-connectors.md));
  - each workspace can publish its Trust Center on an address of its own. Set
    `OPEN_COMPLIANCE_TRUST_CENTER_BIND`; the listener serves the workspace that proved the host name a request
    names and answers 404 for any other. The proxy in front of it holds the certificates
    ([Each workspace's own address](docs/self-hosting.md#each-workspaces-own-address-on-a-shared-installation));
  - tokens of one workspace share a request budget (`OPEN_COMPLIANCE_WORKSPACE_REQUESTS_PER_MINUTE`, 1,200 by
    default), and daily usage is reported to the platform;
  - `check-deployment` names the setting that blocks multi mode. A workspace export can be queued through the
    API, but nothing produces one yet ([#1401](https://github.com/1lker/openCompliance/issues/1401)).

  Nothing changes on a single-workspace server. Upgrade applies migrations `0569_workspace_budget`,
  `0570_workspace_export_jobs` and `0576_connector_settings_by_workspace`.

**Upgrade notes:** ten migrations, 0566 to 0576 (0571 is not used); every file is listed by
`git diff --name-only v0.1.4 v0.1.5 -- apps/api/migrations`. Back up before the update: 0.1.4 refuses a
database 0.1.5 has migrated. Stop the 0.1.4 server before you start 0.1.5: after migration
`0576_connector_settings_by_workspace` it cannot save connector settings and refuses to start, so a rolling
restart does not work for this release. Only a server that used the Heroku connector has to change a
setting (see the first line above). Email and sign-in providers set in the server's environment keep working.

## 0.1.4 (2026-12-19)

- Sign-in without an identity provider: a member can sign in with a password and an authenticator code,
  with a passkey, and reset a forgotten password by email (the second step still applies). A session now
  ends after a time without use (24 hours by default) and at the latest a fixed time after sign-in (7 days
  by default); a workspace administrator chooses both. Upgrade applies migrations `0538_session_lifetime`,
  `0556_password_sign_in`, `0557_passkeys` and `0558_password_reset`.
- Server encryption secret: `open-compliance-api rotate-encryption-secret` re-encrypts everything the secret
  protects in one step with the app stopped; unsubscribe links issued before it may stop working
  ([Rotate the server encryption secret](docs/encryption-rotation.md)). The secret can also be unwrapped with
  a cloud key service ([Server encryption](docs/server-encryption.md)).
- Connectors: SentinelOne, Tailscale, Auth0, Personio, Sentry, Notion, Confluence, Zendesk, OpenAI,
  Anthropic, Oracle Cloud Infrastructure, Clerk, Kubernetes and PostHog, each read-only and connected from
  Connectors, with one setup guide per connector under [Connector setup](docs/connector-setup.md) and the
  steps to connect on each connector's page. Personio's roster counts for the leaver and account-linking
  tests, Zendesk can sign in with read-only OAuth, Supabase checks password, email and refresh token
  protections, and Clerk checks MFA for organisation administrators. Upgrade applies migrations
  `0520_sentinelone_connector`, `0521_tailscale_connector`, `0522_auth0_connector`,
  `0523_personio_connector`, `0524_sentry_notion_confluence_zendesk_connectors`,
  `0528_personio_people_roster`, `0544_openai_connector`, `0545_anthropic_connector`,
  `0548_oci_connector`, `0549_connector_constraints`, `0551_clerk_connector`, `0552_kubernetes_connector`
  and `0553_posthog_connector`.
- Connector credentials: an operator can replace a saved credential without disconnecting, and for most
  connectors the replacement is accepted only when it reaches the same account. A connection can be removed
  from its own page. Datadog, Tenable, Qualys, Rippling, Deel, KnowBe4, Notion, PagerDuty and Snyk record the
  verified account after setup and each collection. Upgrade applies migration
  `0554_verified_connector_identities`.
- Results change after the upgrade:
  - a workspace, or one connector, counts only the tests its active frameworks need, which is the default
    also for an upgraded workspace; a test left out still records its runs, and every test can be chosen
    instead;
  - a control's own passing tests count as its evidence without anyone attaching them, and a result older
    than 8 days stops counting, so framework and control progress may move.
  Upgrade applies migrations `0515_live_connector_heads`, `0530_test_selection` and
  `0534_live_connector_heads_rule`.
- Check exceptions: every connector names the resources a check failed on, and an exception can accept only
  some of them (a bucket, a repository, a user). A failed test shows why it failed and can propose an
  exception. Slack can record that nobody signs in through SSO, so two-factor off fails on every plan.
  Upgrade applies migrations `0531_slack_sso_not_used` and `0532_exception_accepted_resources`.
- Google Workspace: an operator's Run again runs under the stored grant on the next scheduler tick, whether or
  not the schedule is on. Upgrade applies migration `0537_google_workspace_run_request`.
- Task sync with Linear, Asana and Slack commands is set up in the app under Connectors; a server that sets
  `OPEN_COMPLIANCE_TASK_SYNC_CONFIG_FILE` keeps that file and the page reads it only. A workspace can hide
  optional areas from the navigation (their pages and records stay). Upgrade applies migrations
  `0516_task_sync_settings` and `0517_workspace_hidden_areas`.
- Trust Center: on a server installed from `deploy/cloud`, an administrator chooses the public address in
  the app and the server gets its certificate, and Settings shows how that request went; with Docker
  Compose nothing changes. Publishing, updating and withdrawing Trust Center documents now needs a member
  signed in directly: API tokens, the AI assistant and embedded sessions are refused. Upgrade applies
  migration `0529_trust_center_domain_certificate`.
- Frameworks: ISO 22301 (business continuity) ships as a pack, with summaries written for this project and
  starter controls mapped to it. The CIS Controls (version 8 and 8.1) can be imported from your own copy of
  the CIS Excel workbook under Import custom pack; their licence does not let this project ship them.
- Also new: AI drafting picks its provider in Settings (OpenAI, Anthropic, Gemini, Mistral or OpenRouter);
  `oc` lists and shows tasks, evidence, evidence requests and documents; People shows reporting lines in an
  organisation chart; the vendor catalog starts with 21 AI providers; Evidence groups checks by result.
- Interface: keyboard shortcuts for lists and rows, register columns sorted from their headers, applied
  filters always shown, one display menu for grouping and ordering, bulk actions at the bottom of a
  selection, Indigo as the default accent, and pages that say each fact once. Every connector's page uses
  the same screen, and the setup steps of most connectors were checked against the vendor's current
  documentation.
- Configuration: a blank setting counts as not set, and `check-deployment` reports connectors as configured
  under built-in sign-in without requiring OIDC.

## 0.1.3 (2026-12-18)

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
- Policies: collect signatures on a policy and seal the completed PDF with a completion certificate, a
  full-page editor at its own address that shows the document as an A4 sheet, starter drafts filled from
  the company profile, and a policy can be retired from its record.
- AI drafting: draft policy text and questionnaire answers with an AI provider you configure. It is off
  until you set it up.
- Trainings: six built-in security awareness lessons in English and Turkish.
- Trust Center: a redesigned public page with visitor languages, security commitments grouped under
  headings, security questionnaires that visitors upload, sections that can be left off the public page
  without deleting them, and published entries that can be embedded in another site.
- Audits: an engagement is planned in dated phases, the plan is on Home, and phase date changes are on
  Activity. Handoff packages are signed with ML-DSA-65 alongside Ed25519.
- Privacy and governance: DPIAs and transfer assessments are completed with explicit reviewer access;
  obligation and AI system reviews are tracked and share pinned revisions.
- Vendors: public breach notices show as a vendor fact, and a risk record lists its linked vendor findings.
- Access reviews include current accounts from 16 more connected systems. Assets track AWS resources by
  ARN and show how each was discovered.
- Connectors: Prowler is a file-import connector, and connector pages show an example connection.
- API and automation: a published v1 OpenAPI document with TypeScript and Python clients, scoped token
  writes for controls, risks, policies, vendors and tasks, frameworks listed and enabled with a token,
  workspace service accounts with atomic token rotation, and command line commands that list, show and
  create records. Webhooks deliver record changes, check results and audit phase changes in order to
  signed destinations. The AI assistant server reads across the workspace registers and writes to more of
  them with separate member consent.
- Embedding: a workspace administrator can name the HTTPS sites that may frame the workspace and grant a
  backend embedded sign-in for an existing member; embedded screens show without the app frame. No site
  may frame the workspace until one is named.
- Shared installations: a deployment mode for one installation that serves several companies, with
  workspaces provisioned, suspended and deleted with a deployment key, and company sign-up with email
  confirmation and optional operator approval. A single-company install is unchanged.
- Look: the Open Compliance logo, green as the default accent, workspace branding across the app, the
  workspace logo as the browser tab icon, the issuing body's logo on every framework tile, and People in
  its own place in the sidebar. Lists are easier to read: aligned columns, no lines between rows, one
  date-range filter chip, filters that name their field, and applied filters that are never hidden.
- Times show in local time with a UTC tooltip on hover, keyboard focus and tap. Members set their own name.
- Languages: complete interface translations in Spanish, French, German, Dutch, Italian, Japanese and
  Brazilian Portuguese, and the Activity log and API tokens in Turkish.
- The example workspace has an example document pack: policies and procedures, audit material, vendor and
  privacy records, synthetic evidence documents and Prowler scans.
- Faster Home, latest Evidence and My work on large workspaces. Home counts each check once, by its
  latest run.
- Fixes: an accessibility pass on the main pages, tablet-width and phone layouts, webhook evidence events
  that are resubmitted, AWS-LC for connector JWT signing, and settings the documents name now pass through
  Compose.

**Upgrade notes:** 32 migrations, 0433 to 0514; the numbers have gaps, and every file is listed by
`git diff --name-only v0.1.2 v0.1.3 -- apps/api/migrations`. They add tables, columns and new kinds of
event; none changes or removes data that 0.1.2 wrote. Back up before the update: 0.1.2 refuses a
database 0.1.3 has migrated. No setting has to change. AI drafting, embedding, shared-installation mode,
company sign-up and webhooks are off until you set them up; `docs/` describes each. Macro-free
Office files are now accepted as documents; the Documents line above names the setting that turns them
off. The default accent is now green: a member's saved Indigo or Teal becomes Green, any other saved
colour is kept, and Indigo is still in Appearance.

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
