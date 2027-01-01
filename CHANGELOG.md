# Changelog

What changed in each release, for the people who run Open Compliance. Every week a test upgrades a server with
data through the last two releases to `main` and restores it onto a new server (see
[Recovery drill](docs/recovery-drill.md)). Migrations only go forward: to go back, restore the
backup taken before the update into a new install ([Backup, restore, and upgrade](docs/workspace-recovery.md)).

## Unreleased

- Shared installations: each workspace can also connect its own HiBob company and Personio account from Connectors.
- Shared installations: each workspace can also connect its own Deel organization and Rippling company from Connectors.
- Shared installations: each workspace can also connect its own BambooHR company from Connectors.
- Shared installations: each workspace can also connect its own Zendesk account from Connectors.
- Shared installations: each workspace can also connect its own Datadog organization from Connectors, with both keys
  saved together.
- Shared installations: each workspace can also connect its own Sophos Central tenant from Connectors. On every server, a
  new Sophos client ID and secret are now saved together only when they open the tenant that was read before. Migration
  `0732_sophos_central_identity`.
- Removing the saved settings of an HR system (BambooHR, Deel, HiBob, Personio or Rippling) or turning its connector
  off now also takes the people it listed out of the tests about people, as Disconnect does. After it is connected
  again, those tests wait for its next read.
- A new audit that starts from an earlier one takes the edition of a custom framework that is in use now, not an edition
  that was replaced since, and the form says so. In the API, `carry-over` names it in `frameworkEditionInUse`.
- The page of a replaced edition of a framework says which edition it is and links to the one in use
  (`editionInUse` in the API).
- The evidence list of a new audit no longer gives the first day of the audit period as the day a policy came into force.
- Settings > Features shows no switches until the saved choice is read. Before, every feature looked like it was in the
  menu for a moment, and stayed that way when the read failed.
- Support dates of Chrome and ChromeOS run to late April 2027 (versions 161 to 167), and Tomcat 9.0 has its end date,
  31 March 2027. Which ChromeOS release is the latest or the previous one now follows Google's schedule: from 6 January
  2027 a device still on ChromeOS 156 fails that test.

## 0.7.0 (2026-12-30)

Open Compliance is still in **alpha**: keep backups, and read "Before you update" first.

You can go straight to this release from any earlier version; coming from 0.5.0 or older, read "Before you update" of
0.6.0 too.

**New in this release**

- **Move to a later edition of a framework** you imported or wrote yourself. The framework's page compares the two
  editions and moves your controls. Each framework that ships with Open Compliance has one edition so far.
- **Shared installations: eight more services connect per workspace.** Notion, Confluence, Kandji (Iru), Auth0,
  Tailscale, 1Password, KnowBe4 and Snowflake.

**Before you update**

- **Fewer evidence requests where you published your own framework again.** Its earlier edition no longer asks for
  anything in evidence requests, My work and required documents. A control mapped only to that edition is no longer
  asked for its evidence: map it to the edition in use where it still belongs.
- **Training from a KnowBe4 you removed stops counting.** Where KnowBe4 is turned off, its saved settings are removed or
  another console was entered, people can show as not trained. The training counts again from KnowBe4's next run.
- **From now on, removing or replacing the saved settings of a device manager** takes its devices off the Devices list
  and out of the endpoint security tests. The update itself removes no device.
- **Back up first**, as before every update ([Before an update](docs/updates.md#before-an-update)). 0.6.0 refuses a
  database that 0.7.0 has migrated.

**Migrations** the update applies (5):
`0667_framework_edition_moves`, `0728_own_account_identities`, `0729_replaced_editions_ask_no_test`,
`0730_code_check_settings_scope`, `0731_code_check_results`.

**Everything that changed**

- A workspace can move from one edition of a framework to a later one. The framework's page compares the two, moves
  the controls of unchanged requirements and asks where the others go. The earlier edition stays readable with its
  mappings, and an audit under way stays on it. A requirement that did not change keeps the decision that it does not
  apply, and the chosen level goes on. Lists, evidence requests, My work and new applicability statements go by the
  edition in use, also for a custom framework that was published again in the editor. Migrations
  `0667_framework_edition_moves` and `0729_replaced_editions_ask_no_test`.
- Training records that KnowBe4 delivered no longer count in the annual training check, the people list and new-hire
  steps once KnowBe4 is turned off, its saved settings are removed or another console is entered. They count again from
  its next run, and nothing stored is deleted.
- Removing the saved settings of a device manager such as Jamf Pro or Kandji (Iru), or entering another account,
  now also takes its devices off the Devices list and out of endpoint security tests.
- A custom test says that its source is connected and waits for its next read, instead of that it is not connected. In
  the API such a test has the state `source_waiting`, and its preview answers `409 source_not_read_yet`.
- The form of a custom test names a column that no record of its list holds any more.
- `oc check plan --server` applies the backup limit and the approved exceptions of your workspace to infrastructure
  code, also in the GitHub Action (`server` and `token`). It sends nothing about the plan. The new token scope
  `read_code_check_settings` reads only these settings. Migration `0730_code_check_settings_scope`. See
  [Check infrastructure code](docs/infrastructure-code.md#use-the-settings-of-your-workspace).
- The page of an AWS test lists which pull requests of infrastructure code would leave it failed, when their jobs run
  `oc check plan --report` or the GitHub Action with `report`. The results are no evidence and never change the test's
  own result. New token scope `push_code_check_results`. Migration `0731_code_check_results`. See
  [Check infrastructure code](docs/infrastructure-code.md#show-the-result-on-the-tests-page).
- Importing a policy from a PDF file with very long lines is faster. The text that is read stays the same.
- Shared installations (`OPEN_COMPLIANCE_DEPLOYMENT_MODE=multi`): each workspace can also connect its own Notion
  workspace from Connectors. Migration `0728_own_account_identities`.
- Shared installations: each workspace can also connect its own Confluence site and Kandji (Iru) tenant from
  Connectors.
- Shared installations: each workspace can also connect its own Auth0 tenant and tailnet (Tailscale) from Connectors.
- Shared installations: each workspace can also connect its own 1Password account from Connectors.
- Shared installations: each workspace can also connect its own KnowBe4 console from Connectors.
- Shared installations: each workspace can also connect its own Snowflake account from Connectors.
- Shared installations: each workspace can also connect its own Sentry organization on sentry.io from Connectors.
- Shared installations: each workspace can also connect its own PostHog project from Connectors.
- Shared installations: each workspace can also connect its own HCP Terraform organization from Connectors.
- Shared installations: each workspace can also connect its own Hetzner Cloud projects from Connectors.

## 0.6.0 (2026-12-28)

Open Compliance is still in **alpha**: keep backups, and read "Before you update" first.

This release finds AWS administrators that earlier versions missed. You can go straight to it from any earlier version;
coming from 0.4.0 or older, read "Before you update" of 0.5.0 too.

**New in this release**

- **Check infrastructure code before it goes live** with `oc check plan`, also as a GitHub Action in pull requests.
- **The `oc` command as a signed file** for Linux and macOS.
- **A menu that fits your workspace:** features you do not use can leave it, under **Settings > Features**.

**Before you update**

- **The first run of the retention can delete records.** Until now nothing in a workspace was deleted while the figure
  of an ended audit could not be stored. Now people records and the Activity log are deleted on time there too. Check
  the periods under **Settings > Evidence retention** before you update.
- **Tests on AWS administrators can turn from passed to failed**, because two policies that together give administrator
  access now count.
- **Exceptions to three AWS tests end**: the ones on MFA for administrators, on approved Identity Center administrators
  and on custom policies. Propose them again where they still hold.
- **Back up first**, as before every update ([Before an update](docs/updates.md#before-an-update)). 0.5.0 refuses a
  database that 0.6.0 has migrated.

**Migrations** the update applies (2):
`0726_workspace_areas_activity`, `0727_more_optional_areas`.

**Everything that changed**

- **Settings has a Features page.** Each feature a workspace can take off its menu says which active frameworks use it
  and what work is open, and taking it off asks first when it has either. The Trust Center stays in the menu while its
  page is public or an access request waits.
- **Five more features can leave the menu:** Changes, Internal audits and corrective actions, SOC 2 documents, Security
  questionnaires and External findings. Their Audits tabs leave with them. Upgrade applies migration 0727.
- **Shared installations choose a company's first menu:** the platform API accepts `hiddenAreas` when it creates a
  company, whose own administrators decide from then on.
- **The first setup suggests a shorter menu:** its last page names the features the chosen frameworks do not use, with one
  button that takes them off the menu. Everything stays in it unless the button is pressed.
- **An audit names the features not in the menu,** on its page and in its package, so an auditor knows what the team left
  out of its menu.
- **Features taken off the menu** are named in **Activity**, with who did it. Their pages say that they are not in the
  menu, search no longer offers to create records there, and external reviewers keep them in their menu. Upgrade applies
  migration 0726.
- **Retention goes on when an audit's figure cannot be stored.** Until now the whole workspace waited. Now only connector
  receipts and uploaded documents are kept until it is stored; people records and the Activity log are deleted on time.
  **Settings > Evidence retention** says so and lists these records as held, with the audit. **Activity** shows when an
  erasure may have lost an audit's figure, and a run during which an audit ends gives that reason
  ([Framework packs](docs/framework-packs.md#readiness)).
- **AWS administrators are found when two policies add up.** The tests on MFA for IAM administrators and on approved
  administrators in IAM Identity Center now weigh all policies of a user, those of their groups included, or of a
  permission set together. `PowerUserAccess` with `IAMFullAccess` counts as administrator access and the result names
  both, so a test that passed can fail. A `Deny` in one policy can close the IAM that another one leaves open; a
  policy that allows every action on every resource counts whatever is denied. Where a condition or an unread policy
  decides, the result is insufficient evidence. In these two tests and in the test of custom policies, permissions on
  service-linked roles no longer leave a policy unjudged. All three tests have a new version: approve exceptions to
  them again, earlier ones do not carry over.
- **Check infrastructure code before it goes live.** `oc check plan` reads the JSON of a Terraform or OpenTofu plan and
  says which framework requirements a change would break and how to fix it, with 15 of the tests the AWS connector
  runs. It tells new faults from old ones, takes exceptions with an owner and a last day, and needs no server and no
  token. A GitHub Action shows the findings beside the code of a pull request. Releases hold the signed `oc` command
  for Linux and macOS ([Use oc in scripts and CI](docs/cli.md#check-a-terraform-plan)).

## 0.5.0 (2026-12-26)

Open Compliance is still in **alpha**: keep backups, and read "In short" and "Before you update" first.

This release fixes tests that passed although they should not have. Everyone should update soon. You can go straight to
it from any earlier version; coming from 0.3.1 or older, read "Before you update" of 0.4.0 too.

**New in this release**

- **Vulnerabilities known to be exploited**, and how likely each one is to be. Findings of Amazon Inspector and
  Dependabot can enter the register by themselves.
- **Custom tests on your own data**, sent by a script, and tests that compare two sources.
- **Reuse your controls** for another framework, choose the level you work towards, and mark a requirement as not
  applicable.
- **HiBob** and your own **websites** can be connected. New tests for AWS, Microsoft Entra ID and GitHub.
- **DORA register of information** under **Vendors**, with a CSV file for each official table.
- **Questions at the end of a training**, policy exceptions, and risks linked to assets.
- **A first setup that starts with drafts** of controls, policies, risks and vendors.
- **Direct Slack messages** and a malware scan of uploaded files, both off until you set them up.

**In short: what may look different after the update**

- **Some tests turn from passed to failed with the next run**, because they passed by mistake: AWS policies that allow
  all but a few actions, and open ports behind a prefix list or split ranges. The new AWS tests and **Checks passed
  before merge** on GitHub can fail too.
- **Some tests turn from passed to insufficient evidence**: a misspelled name in a test's settings, a production branch
  that does not exist, or a list that was not read to its end.
- **A new test, Every Entra ID user has MFA set up**, counts for the starter control **Authentication standard**. A
  control that passes today can turn to insufficient evidence without Entra ID P1 or P2, and to failed where people use
  MFA at another identity provider, such as Okta.
- **Exceptions to six AWS tests end**: the ones on custom policies, on MFA for administrators, on approved Identity
  Center administrators, and on open ports (remote administration, high-risk and Redshift). Propose them again where
  they still hold.
- **Linked results count differently.** One resource no longer counts twice, and a pass no longer closes a failure it
  did not test again. Failed counts can go down, and a control can turn from green to insufficient evidence.
- **Earlier days in Trends and the figure of a past audit can change**, because they now count the test results of that
  day.
- **The figure of a workspace that excludes ISO/IEC 27001 controls** in its approved Statement of Applicability can
  change.
- **Approved changes that nobody recorded as carried out** appear in **My work** at once.

**Before you update**

- **Back up first**, as before every update ([Before an update](docs/updates.md#before-an-update)). 0.4.0 refuses a
  database that 0.5.0 has migrated.
- **The first start takes longer.** On a server with a very long activity log it can be a minute or more until the app
  answers.
- **With Docker Compose, take the files of 0.5.0 too**, not only the image
  ([steps](docs/updates.md#docker-compose-by-hand)). The bundled database has a newer image of PostgreSQL 16.
- **Two new daily reads from GitHub**: the list of exploited vulnerabilities and the EPSS scores. Nothing about your
  server is sent. `OPEN_COMPLIANCE_EXPLOITED_LIST_READS=off` turns both off. The scores take about 40 MB in the
  database.
- **A narrower AWS role than `SecurityAudit`** needs more read permissions for the new tests. The entries on AWS below
  name them.
- **Reload pages that were open** before the update. Until then some of them cannot save.
- A server that follows the image tag `0.4` stays on 0.4.x: move to `0.5` or `latest`.
- **Scripts that use the API.** A body that does not fit `POST /api/v1/evidence`, `/connector-runs` or `/audit-handoffs`
  is refused with `400` and JSON instead of `422` with plain text. Creating a DPIA record that would replace one with
  more fields is refused: save the new version through `POST /api/privacy-assessments`.

**After the update**

- Look through the tests that changed after the next run, and check the names in the settings of the undecided ones.

**Migrations** the update applies (44):
`0681_policy_pictures`, `0682_questionnaire_import_undo`, `0683_returned_and_retest_notices`, `0684_left_out_parts`,
`0685_organization_results_wait_for_no_repository`, `0686_drafts_from_setup`, `0687_policy_exceptions`,
`0688_trust_center_request_confirmation`, `0689_retrospective_approval_links`, `0690_evidence_archive_activity`,
`0691_hibob_connector`, `0692_disconnected_connector_settings`, `0693_known_exploited_vulnerabilities`,
`0694_control_suggestion_decisions`, `0695_administrator_populations`, `0696_dora_register`,
`0697_system_account_history`, `0698_control_suggestion_activity`, `0699_personal_link_and_access_deadline_activity`,
`0700_failures_not_tested_again`, `0701_dora_register_functions`, `0702_finding_report_notices`,
`0703_change_not_carried_out`, `0704_requirement_applicability`, `0705_framework_levels`, `0706_exploit_likelihood`,
`0707_training_questions`, `0708_slack_direct_messages`, `0709_risk_assets`, `0710_access_review_departures`,
`0711_device_statements`, `0712_return_activity`, `0713_dora_register_subcontractors`, `0714_websites_connector`,
`0715_malware_refused_activity`, `0716_vulnerability_feeds`, `0717_custom_lists`, `0718_linked_failures_ended`,
`0719_linked_failures_ended_together`, `0721_vulnerability_feed_waiting`, `0722_tests_followed_then`,
`0723_past_links_and_scope`, `0724_dora_register_group`, `0725_audit_engagement_figures`.

**Everything that changed**

- The hints for uploading a questionnaire and for an auditor's samples are shorter. When an audit engagement is created,
  reviewers without a name show their ID, so they can be told apart.
- **A control's page shows the state a linked check counts with.** The row of a linked check could read passed while the
  control counted it as failed or as insufficient evidence, or failed after a later run proved it fixed. It now shows what
  the control counts, and beside it the result it was linked with and the newer one, also when the AWS account of the
  newer one was removed. In the API, a control's linked checks carry `counted` where it differs from `result`. One count
  changes: when an AWS account was removed or added again, a linked failure whose resource was later left out of the
  tests, and whose test then could not be read in full, counts as insufficient evidence instead of failed, as it already
  did for every other kind of target.
- **Fixed: taking a failing target out of scope could turn a control green.** When a passed test result linked to a
  control failed later, and the AWS account was then removed or the repository, project, subscription or email domain
  was taken out of scope, the linked result read passed again. It now counts as insufficient evidence until the test
  reads the target again. Trends reads past days the same way, so earlier days can change after the update.
- **Fixed: a linked result could stay failed after its resource was left out of the tests.** When a test result linked
  to a control failed later and everything that failed was then left out of the tests, the control read failed until a
  run passed, which might never happen. The linked result now counts as not applicable from that run on, as the task on
  the failure already did, and never as passed. It is no evidence for the control either, so a control without other
  evidence lacks it. Once its source is disconnected, or its target or test no longer counts in the workspace, it
  counts as insufficient evidence. Trends reads past days the same way, so earlier days can change after the update. In
  the evidence ZIP, the note on a later pass that no longer counts also names a target or test that does not count in the
  workspace. Migrations `0718_linked_failures_ended` and `0719_linked_failures_ended_together`.
- **Malware scan of uploaded files**, off by default. Run ClamAV, for example with the new
  `deploy/compose/malware-scan.yaml`, and set `OPEN_COMPLIANCE_MALWARE_SCANNER`. A file is then kept only after the
  scanner found nothing in it. While the scanner does not answer, uploads are refused with the reason, so no unscanned
  file can pass for a clean one. Files stored before are not scanned
  ([Malware scan](docs/evidence-documents.md#malware-scan)). Migration `0715_malware_refused_activity`.
- A policy started from a template always has your workspace's name filled in, also before the company profile is
  answered, and the draft counts each blank once on every screen. **Assign policy** can create an audience group without
  leaving the form. The policy on an employee's **My work** opens with its first sentence instead of "Document Control",
  and a document published on the Trust Center says who can download it.
- **Administrators of Okta and Microsoft Entra ID as an audit population.** Under **Samples** in an audit, **Generate
  population** now offers them beside Google Workspace. The list says when it was read, from which org or tenant and
  which roles count, and holds roles given by a group and, in Entra ID, roles that can be activated on demand. A list
  that was not read to its end is refused, never shortened. No new permission is needed. An Entra ID list is offered
  after the first complete run that follows the update, also in a tenant without a licence for Privileged Identity
  Management, where no role can be activated on demand. Migration `0695_administrator_populations`
  ([Okta](docs/connectors/okta-setup.md#administrators-as-an-audit-population),
  [Microsoft Entra ID](docs/connectors/microsoft-entra-id-setup.md#administrators-as-an-audit-population)).
- Members can get their own notices as **direct Slack messages**. An administrator sets it up under **Settings >
  Notifications** with a Slack app of its own, which can find a person by email address and write to them, and reads no
  messages. The Slack connector keeps its permissions. Each member turns it on or off per kind of event. Without one
  certain match in Slack nothing is sent, and the delivery log says so. Migration `0708_slack_direct_messages`
  ([Notifications](docs/notifications.md#direct-slack-messages)).
- **Policies** and policy acknowledgements explain less: helper texts that repeated a title or a button are gone, and the
  rest are shorter.
- While ISO/IEC 27001 is not active, its page says how many versions of the Statement of Applicability are kept.
- The account menu has a **Help** entry: what is new, the full changelog of the version that is running, the documentation
  and the keyboard shortcuts. **Send feedback** and **About** moved into it. The changelog comes from the server itself, so
  it also opens without internet access. Outside auditors, testers and participants do not see the release notes.
- The public API and the `oc` command line name the field that a write was refused for: `field` and `problem` stand next
  to the error, for records, evidence, uploads, changes, webhooks, connector runs and custom test results. An AI
  assistant whose change is refused is told the same, in its tool's own names. A body that
  does not fit `POST /api/v1/evidence`, `/connector-runs` or `/audit-handoffs` is now refused with `400` and JSON; it
  was `422` with plain text. A body over the limit of `/changes` and `/custom-rules/{id}/results` is refused with
  `413 payload_too_large` as JSON too ([API](docs/api.md)).
- **Changes** explains less in its dialogs, forms and CSV import. What a decision does before it is taken is still said, in
  fewer words.
- A policy has an **Exceptions** tab. It records who or what need not follow the policy, why and until when, and who
  approved it. An approver other than the proposer and the exempt person decides; a team with no such person can approve,
  and the exception keeps a mark that says so. An exception lasts at most 12 months and ends by itself after its last
  day. The policy's owner is told before that, and can renew it. It changes no test or control result
  ([Policies](docs/policies.md#record-an-exception)). Migration `0687_policy_exceptions`.
- The auditor sees a policy's approved exceptions that were in force during the audit's period, in the audit and in its
  package. An audit that shares redacted copies only leaves out who is exempt and why.
- The first setup can start the program with ready drafts. From the company's answers it ticks the starter controls of
  the chosen frameworks, the policies those frameworks ask for, a short list of common risks and the vendors behind the
  tools. The controls come as one set; the other lists can be changed, and each can be left out before anything is
  saved. Policies start as drafts with the company's details filled in. Risks start as drafts with suggested ratings
  and count as assessed once someone reassesses them. Vendors start as proposed: the data they receive, their role and
  their country stay open until someone states them, which their tier and approval need
  ([Installation](docs/install.md)). In the API, `dataShared`, `processingRole` and `country` of a vendor can be null
  while it is proposed. Upgrade applies migration `0686_drafts_from_setup`.
- A risk that the first setup added as a draft reads as not assessed and without a treatment until someone reassesses it:
  in new risk snapshots, the risk assessment report, audit packages, past ratings, the ISO 27001 page and the filters,
  rating bar and matrix of the risk register, which shows its rating and treatment as suggested. The API marks it with
  `suggested`, and the downloaded CSV file marks it in the **Draft** column. Risks added before this update read as they did.
- The summary of an audit package names each risk's treatment. The column was always empty.
- The plan of a new audit engagement ends its follow-ups on the last day of the audit team's access. They used to start
  after it, when the auditor could no longer resolve them. Access that ends before the audited period does leaves no such
  day, so set those dates by hand. A plan whose dates were saved keeps them.
- **Leavers** says **Nothing tracked** where no system or item applies to somebody, in place of **Nothing to check**, and
  the side panel names the accounts still to check, as the person's own page does.
- Suggested evidence that a control does not have reads **Not added** instead of **Missing**, since the control does not
  require it. **Select all active people** leaves out external auditors and testers. Inviting somebody as an
  administrator alone says that they cannot open controls, policies or audits.
- In the API, creating a policy or vendor takes `onlyIfNew`, which answers `409 already_on_register` when the register
  holds a policy from the same template or a vendor linked to the same catalog vendor. Editing a vendor answers
  `400 vendor_details_required` when the request leaves out data shared, processing role or country although the vendor
  has it.
- The ISO/IEC 27001 pages explain less: helper texts that repeated a label or a button are gone, and the rest are
  shorter.
- Frameworks, program scope, starter sets and applicability statements explain less: helper texts that repeated a label
  or a button are gone, and the rest are shorter.
- Controls and control reviews explain less: helper texts that repeated a label or a button are gone, and the rest are
  shorter.
- Privacy screens and forms explain less: helper texts that repeated a label or a button are gone, and the rest are
  shorter. The form of a data subject request said that the requester's details are left out of exports. That was wrong:
  the workspace export contains them. The text now says that only members with privacy access see them, never auditors.
- Evidence screens and forms explain less: helper texts that repeated a label or a button are gone, and the rest are
  shorter.
- Tests, exceptions, custom rules and tickets explain less: helper texts that repeated a label or a button are gone, and
  the rest are shorter.
- **People > Devices** says why a setting of a device is unknown: the device manager does not report it, the report is
  too old, the settings of its tests leave the device out or are not filled in yet, or the last read gave no usable
  answer.
- **People > Accounts** and access reviews now cover Google Cloud and Azure: everyone who holds a role in the connected
  projects or subscriptions, with their roles. It needs no new permission. A group whose members cannot be read is
  listed as one line, and MFA in Azure comes from Microsoft Entra ID when that is connected
  ([People](docs/people.md#see-every-account-in-one-list)).
- A workspace that works with SOC 2 alone is no longer asked for an ISO 27001 Statement of Applicability. The evidence item
  comes back as soon as a framework that may need one is active; an item that was changed, has evidence or
  has a statement started stays ([Evidence documents](docs/evidence-documents.md)).
- **Mark left** is also in the menu of a person's panel under **People**. The member list says who can sign in with a
  password or a passkey, the setup checklist on Home counts the same steps in both of its views, and **Start review**
  stays the main button of an access review when no system is connected.
- The other CSV downloads open as columns in Excel in Turkish and German too: leavers, new hires, processing activities,
  policy acknowledgement lists, activity, questionnaire answers, vendor questionnaires and HIPAA risk assessments. All
  CSV files now guard a formula inside a cell as well as at its start. A security questionnaire in a CSV file separated by
  semicolons or tabs is read also below a title row.
- With outgoing email, a visitor confirms a Trust Center document request from an email before it reaches the team. Program
  managers can decline all waiting requests at once, and block addresses and domains under **Blocked senders**. A public
  form sends at most three emails a day to an address that has not confirmed. A request whose email cannot be sent still
  reaches the team, marked **Address not confirmed**. In the API, the answer to a document request says so in
  `confirmByEmail`, and a request in `emailConfirmedAt`. Migration `0688_trust_center_request_confirmation`
  ([Trust Center](docs/trust-center.md#choose-what-visitors-can-download)).
- An approval of a GitHub or GitLab emergency change after its merge now reads "approval by X, recorded by member Y"
  in the evidence, and says so when the recorder's linked GitHub account opened the pull request. The form takes an optional
  link to the comment or ticket where the approval was given. No result changes
  ([GitHub](docs/connectors/github-app-setup.md), [GitLab](docs/connectors/gitlab-setup.md)).
- The same holds for Bitbucket Cloud and Azure DevOps, whose pages now name who recorded the approval
  ([Bitbucket Cloud](docs/connectors/bitbucket-cloud-setup.md),
  [Azure DevOps](docs/connectors/azure-devops-services-setup.md)).
- An approval of a GitLab emergency change no longer keeps the email of the member who recorded it, and erasing a member
  removes it from older approvals; a legal hold on one of these blocks the erasure. Azure DevOps evidence names an approver
  recorded by address by their Azure DevOps ID ([Privacy](docs/privacy.md)).
- **Import policies** keeps the pictures of a Word file. They show wherever the policy is read, edited, approved or signed,
  and are in its PDF and in the audit package. Pictures in tables, linked pictures and kinds other than PNG, JPEG and WebP
  are left out and named. Migration `0681_policy_pictures`
  ([Policies](docs/policies.md#import-policies-you-already-have)).
- **Undo import** and **Edit import details** in the answer library put a wrong import right. Undoing takes out the answers
  the import added and gives back the ones it replaced; questionnaires keep the answers they took. Migration
  `0682_questionnaire_import_undo`
  ([Trust Center](docs/trust-center.md#fill-the-answer-library-from-past-questionnaires)).
- An AI assistant that connects by signing in chooses its own name, and the page that asks you to allow it now says so.
  One address can register 50 assistants an hour and the whole server 500, where one could use up everybody's 100.
  Without the extended grant, an assistant no longer gets the names of Google Workspace accounts from the asset
  register, which are email addresses, and reads the assets a business process runs on as IDs. `oc` never sends a
  request to a server on the same machine through a proxy ([API](docs/api.md#connecting-an-assistant)).
- Evidence, a policy or a recorded fix that is sent back for changes says so in its notice and email, where evidence and
  policies only read "A decision was recorded" and a fix told nobody. The tester of a finding is told when its fix is
  verified and the retest can start. Evidence that comes back tells the member the request asks, also when an API token
  sent it in. When that member has left, those who manage the program are told to assign the evidence or the fix
  again, and a policy's owner is asked to change it. Webhooks send these as `returned_for_changes` and `retest_ready`.
- The email about an assignment says what the record asks for, such as uploading the evidence, and when it is due.
- Emails, webhooks and chat messages go out for up to four workspaces at the same time, one after another within each.
  Workspaces whose destinations take long to answer come after the others. AI notes on new evidence go out for several
  workspaces at the same time too.
- A test on Fleet hosts, JumpCloud disk encryption, Microsoft Defender machines or Azure DevOps projects no longer passes
  when a record was missed because the list got shorter while it was read. These lists state no total, so the ones with
  several pages are read a second time. A missed Fleet host or JumpCloud volume is judged too and can fail the test; a
  missed Defender machine or Azure DevOps project leaves the test at insufficient evidence.
- Characters nobody can see, such as zero-width and tag characters, are taken out of what AI drafting sends and gets
  back, as they already were from the notes on new evidence. One that shapes the letters or the emoji beside it stays, as
  in Persian and Sinhala names, also where members and signers type their own name. The forms of the public Trust Center
  take no email address that holds one, and keep a domain in letters of another script in its `xn--` form. Erasing a
  requester finds both spellings of the address ([AI drafting](docs/ai-drafting.md)).
- Small faults in forms and dialogs: email sending no longer sends a password whose field is hidden, nor asks to discard
  changes nobody made. A document whose file was deleted can no longer be chosen for a review, a control or a request, and
  the form says why. A withdrawn exception stays under the earlier exceptions when a new one is proposed. Accepting your
  own evidence says when that is possible. A check linked to a control names its AWS account, project or tenant instead of
  a repository.
- When the directory (SCIM) gives an administrator another email address, the old and the new address both get an email
  about it. Adding a password to an account that already signs in with a passkey, or removing a passkey, asks to sign
  in again first when the last sign-in is more than ten minutes old ([Sign-in and access](docs/sign-in-and-access.md)).
- While the renewal of an exception waits for a decision, or after it was refused, an audit and its package keep showing
  the approved exception that is still in force.
- An auditor sees the approved exception that covers a failed check also while a renewal proposed on a later run waits or
  after it was refused. The page of the check showed only the renewal.
- Signing in from the page of your SAML identity provider opens the app. It ended on an error, `origin_not_allowed`,
  before ([SAML single sign-on](docs/saml.md)).
- An approved change that nobody recorded as carried out stands in **My work** of its requester, or of the program
  managers when the requester cannot record it. Changes approved before this update appear there at once, several of them
  as one row that opens exactly those. A change that will not be carried out ends with **Record as not carried out** and a
  reason, and reads **Not carried out** from then on. The list of approved changes ends many at once with one reason.
  Migration `0703_change_not_carried_out` ([Changes](docs/changes.md)).
- A SAML sign-in that cannot finish, because too many came from one address, the server was busy or the answer was not
  complete, goes back to the sign-in screen, which says why. An administrator's connection test goes back to the
  settings. The page that asks to confirm a sign-in from your identity provider follows the language of your browser
  ([SAML single sign-on](docs/saml.md)).
- One AWS server, function or Kubernetes cluster can be left out of the tests with a reason, like a database, file system
  or storage bucket. Where nothing else is left to judge, the result is Not applicable, never passed. Migration
  `0684_left_out_parts` ([Tests](docs/tests.md#leave-one-resource-out)).
- With the keyboard, approving a change or sending in evidence no longer loses your place when the button disappears: the
  focus goes back to the row you came from or to the page's title, and the page doesn't scroll. The fix of an external
  finding, picked in the search or opened from My work in a new tab, opens that finding instead of the list, and the
  owner of a fix who cannot open findings gets it in My work. `oc … | head` ends quietly.
- HiBob is a new connector under **Connectors**. It reads the people of your company with a read-only service user
  that sees four fields: work email, lifecycle status, start date and termination date. Its test finds active people
  without a work email, and its people list feeds People sync and the tests that look for accounts of people who left.
  HiBob hides people who left unless you allow them, so the test says so instead of passing. Somebody whose details you
  erase here does not come back with a later run, unless HiBob shows them again. Controls you already added from the
  starter library count the new test at once. Upgrade applies migration `0691_hibob_connector`.
- An access review whose accounts are all finished names who can sign it off.
- Records say more plainly who did what. The approval of a change names an approver who also submitted it. Whoever owned
  a corrective action when it was reported done, or reported it, cannot record its effectiveness review, also after
  handing it over. The form says so at once and how two people get on: its owner reports the action done, and the other
  one reviews it. The timeline of an incident or exercise says who changed its owner. **Activity** says who copied somebody's personal link
  to acknowledge a policy, and who changed the deadline for removing leavers' access, from how many days to how many.
  Migration `0699_personal_link_and_access_deadline_activity` ([Changes](docs/changes.md#record-a-change),
  [People](docs/people.md)).
- A BambooHR, Deel, Personio or Rippling run that overlaps with the deletion of its people roster records nothing, and
  the next read is due within the hour.
- After **Disconnect**, Azure DevOps, Bitbucket Cloud, DigitalOcean, GitLab, JumpCloud, MongoDB Atlas and Render ask for
  the key again when you connect them. Settings saved in the app for one of them that is disconnected at the update are
  cleared too. Migration `0692_disconnected_connector_settings` ([Connector setup](docs/connector-setup.md)).
- The AWS test on overdue threat findings no longer passes on a misspelled name in `securityhub_threat_products`. A name
  that no finding to triage carries is looked up in Security Hub: one that Security Hub does not know, or that could not be
  looked up, leaves the test at insufficient evidence and is named. The lookup needs `securityhub:DescribeProducts`,
  which `SecurityAudit` includes. A name other than `GuardDuty` also leaves the test undecided while Security Hub is off
  in every Region ([AWS](docs/connectors/aws-account-setup.md)).
- **Vulnerabilities known to be exploited.** A vulnerability that names a CVE from CISA's public catalogue says so, with
  the date CISA listed it. Filter and sort by it on **Vulnerabilities**; the CSV download has it too. Severity and
  due date stay as recorded. The list ships with each release, and the server reads the whole of it once a day from
  CISA's repository on GitHub. Nothing about the installation is sent. `OPEN_COMPLIANCE_EXPLOITED_LIST_READS=off` turns
  the reading off. Migration `0693` adds a column to the vulnerabilities table, which takes a moment on a large register.
- **How likely a vulnerability is to be exploited.** A vulnerability that names a CVE shows its EPSS score, the estimated
  chance that it is exploited in the next 30 days, with the date. Sort by it on **Vulnerabilities**; the CSV download has
  it too. A CVE without a score says so. The scores ship with the server, take about 40 MB in the database, and are read
  once a day from their publisher's repository on GitHub, under the same setting as the CISA list. Upgrade applies
  migration `0706_exploit_likelihood`.
- **Connect GitHub** keeps **GitHub address** and **Certificate authority** under **GitHub Enterprise**, at the end of the
  form. A mistyped address can be corrected while no repository was decided and no result was recorded. After a change of
  address, results of the former GitHub end at once and those of a repository you chose always count. Adding or replacing
  a certificate authority asks for the private key again, and for the token again with Terraform and Kubernetes.
  Migration `0685_organization_results_wait_for_no_repository`.
- Clerk, Datadog monitors, Doppler, Netlify and PostHog no longer take a list that got shorter while it was read for a
  complete one. When GitHub's settings and alert lists get shorter, the test is left at insufficient evidence, also when
  a record already read would fail it. Lists that state no total are read a second time. A Doppler token that fails, and
  a PagerDuty incident whose own log could be read, count when another part could not be read. PagerDuty priorities named
  in a test's settings are compared with the priorities of the account: a name the account does not have, or that could
  not be looked up, leaves the test undecided, or its coverage partial when an incident fails it.
- **Setup check** shows the nightly backup: when the last one was made, and a failed try. An overdue backup also makes
  `check-deployment --live` exit 1, so a scheduled probe reports it. The notice about a missing backup comes sooner when
  the last try failed ([Back up every night](docs/workspace-recovery.md#back-up-every-night)).
- In the Inbox, a notice about a Trust Center document that ends says only that in its title. What it means for your page
  is beside it when you open the notice, and on small screens below the title in the list.
- **Fixed: a linked test result could count twice.** A failed result linked to a control stayed counted beside the
  newer result of the same test on the same resource, so one resource read as two failed checks. A linked result now
  counts with the latest one of its test on that resource. A later pass replaces a linked failure only when it proves
  it fixed. Counts of failed checks can go down after the update, and a control whose linked failure was fixed since
  no longer reads failed. A failure that was proven fixed does not come back: once the pass is too old to count, the
  control lacks evidence instead. A run that found the test not applicable no longer hides a later failure either: a
  linked pass that failed since reads failed until a run passes. Trends reads past days the same way, so earlier days
  can change after the update too. Closed audit periods, signed statements and results imported from Prowler keep what
  was linked.
- **Fixed: a pass no longer closes a failure it did not test again.** In AWS, a task was verified as fixed although the
  server that had failed was only stopped, although monitoring was still off in a Region where no server runs any more, or
  although the connector no longer reads the Region. Such a task now stays open until a run tests the resource again and
  passes, or a member closes it without proof, and says why. Results from before the update are judged as they were. Migration
  `0700_failures_not_tested_again` ([When a pass proves a fix](docs/tests.md#when-a-pass-proves-a-fix)).
- **Fixed: the same for Google Cloud, Azure, DigitalOcean, MongoDB Atlas, Render, Cloudflare, Netlify, PagerDuty and
  Snyk.** A task on a virtual machine, Droplet, cluster, service, database, zone, site or project no longer closes as
  fixed because the resource was stopped, paused, suspended or disabled when the test ran next. It stays open until a
  run tests the resource again and passes, or a member closes it without proof. Results from before the update are
  judged as they were.
- Connector pages explain less: they say what is missing in a few words and link to the test it concerns. The setup
  page of every connector starts with its steps, and the schedule form is one field.
- **Legal holds** name the document beside its number, for whoever may open that document.
- Six risk and privacy pages lead with the state and say less: a data subject request, a vendor's public signals, a
  governance record, a management review, a personal data breach assessment and a change without an implementation record.
- **External findings** and **Prowler** scans explain less. What cannot be undone, and what does not count as passing, is
  still said, in fewer words.
- **Export evidence** on a framework's page, and in the menu of a control you may change, downloads the evidence on
  those controls as a ZIP without an audit engagement, as it stands now or for a period. It holds only what you may
  open, says what it left out and why, and is not signed: a signed package still belongs to an audit
  ([Export the evidence](docs/framework-packs.md#export-the-evidence)). Migration `0690_evidence_archive_activity`.
- **GitLab, Bitbucket and Azure DevOps** no longer pass the test on merged changes when the production branch you set
  does not exist, for example because of a typing error or a renamed branch. The test now reads "Insufficient evidence"
  and says so. A branch that exists and had no merge still passes. Check the branch names on the connector's page.
- **Reuse your controls for another framework.** The framework's page suggests which of your controls answer
  requirements without one, and why. Accept or dismiss them one by one or together, and Activity lists each decision.
  Migration `0698_control_suggestion_activity`.
- Excluding, adding or moving a person on a policy's **Acknowledgements** tab updates the counts on the whole policy page at
  once. A requirement opened from the "not met" list closes back to that list. Declined Trust Center requests show the
  team's note, and one notification attempt no longer promises a retry.
- **Vendors > DORA register**, where DORA is one of your active frameworks: the facts about ICT contracts that Article 28(3)
  asks for, recorded on the vendors you already have. The tab names what each contract, provider and the financial entity
  still lack, and **Download register** gives one CSV file for each official table. It is not an authority's filing
  package. Record the functions your ICT services support, assess the services behind the critical ones, and name the
  subcontractors those depend on. A group keeps its companies and branches in one register, with who signs and who uses
  each contract. Migrations `0696_dora_register`, `0701_dora_register_functions`, `0713_dora_register_subcontractors` and
  `0724_dora_register_group`
  ([Vendor register](docs/vendor-register.md#dora-register-of-information)).
- **Fixed: AWS policies that allow all but a few actions or resources passed as harmless.** Such a policy (`NotAction`,
  `NotResource`) gives full administrator access as long as it leaves IAM open, because its holder can use IAM to get
  the rest. The tests on custom policies, on MFA for administrators and on approved Identity Center administrators now count
  it. **Such policies turn from passed to failed with the next run**, and their holders count as administrators. A policy
  that leaves out `iam:*`, like AWS's own `PowerUserAccess`, passes as before, unless another of its statements gives IAM
  back. Where a condition decides, or the policy only lets its holder take over the permissions of somebody else, for
  example with a new access key, the result is insufficient evidence. A resource such as `arn:aws:*` now counts as every
  resource. The three tests have a new version, and **approved exceptions do not carry over to it**: propose them again
  where they still hold
  ([AWS account setup](docs/connectors/aws-account-setup.md#runs-schedule-and-results)).
- **Fixed: a test could pass although its settings held a misspelled name.** Linear and Jira tests now look up a label,
  state, issue type or status that no ticket carries, and name the ones the provider does not list. **A test that passed
  before can now read insufficient evidence**, for example when an old name was left in the settings beside its new one:
  remove it on the test's Settings page. The states and statuses that mean "approved" are looked up too, so a ticket that
  fails because of a misspelled one says which. A ticket that fails still fails the test, without a complete list. Names
  now match in upper and lower case in every language, Turkish included, and the evidence shows them as the settings
  spell them. GitHub's test for security issues does the same for its label. The AWS test for security log groups names
  prefixes that match no log group in an account; its result stays the same.
- A new **password** is refused when it is easy to guess: one of the passwords most often used, also with other digits
  or signs at its end, one short piece typed over and over, or little more than the member's own email, the
  workspace's name or the product's. The list is part of the server, so nothing is asked of another service.
  Passwords members already have keep working.
- **Fixed: the AWS tests on open ports passed two kinds of open rule.** A rule whose source is a prefix list was not
  judged; the list's entries are now read, and a list that cannot be read is insufficient evidence that names it. Ranges
  that let everyone in only together, such as `0.0.0.0/1` and `128.0.0.0/1`, now fail too, for IPv4 and IPv6. So does a
  security group that leaves out only private or reserved addresses, or admits `2000::/3`, which holds every public IPv6
  address. This covers the tests on remote administration ports, high-risk ports and Redshift ports. **Such groups turn
  from passed to failed with the next run.** The three tests have a new version, and **approved exceptions do not carry
  over to it**: propose them again where they still hold. The AWS managed `SecurityAudit` policy already covers the new
  reads; a narrower role needs `ec2:GetManagedPrefixListEntries` and `ec2:DescribeManagedPrefixLists`
  ([AWS account setup](docs/connectors/aws-account-setup.md#open-to-the-whole-internet)).
- Five new AWS tests: KMS keys rotate automatically, every VPC in use has a working flow log, certificates in use are not
  about to expire (30 days unless you change it), and CloudFront distributions require HTTPS and have a web application
  firewall. They run with the next run of a connected AWS account and may fail there. The AWS managed `SecurityAudit`
  policy already covers what they read; a narrower role needs `kms:GetKeyRotationStatus`, `ec2:DescribeVpcs`,
  `ec2:DescribeFlowLogs`, `acm:ListCertificates` and `cloudfront:ListDistributions`. CloudFront distributions are listed in
  **Assets**, where one that needs no firewall can be left out of the tests with a reason
  ([AWS account setup](docs/connectors/aws-account-setup.md#key-rotation-flow-logs-certificates-and-cloudfront)).
- The summary of an audit package names a finding report by its finding's title instead of an ID, and `handoff.json` carries
  that title as `findingTitle`. A withdrawn report keeps the ID only. A person without a name reads "Name not set" with
  their ID. **Audits** says "No open engagements" when closed ones exist, and pickers show the ID of a person without a
  name, so two of them can be told apart.
- Two more AWS tests: EC2 instances require IMDSv2, and S3 buckets require HTTPS. They run with the next run of a connected
  AWS account and may fail there. They need no new permission. A bucket that serves a website from its S3 address works only
  over HTTP and can be left out of the tests with a reason
  ([AWS account setup](docs/connectors/aws-account-setup.md#imdsv2-on-ec2-and-https-on-s3)).
- `docker compose up -d --wait` now waits up to 10 minutes for the bundled database, where it gave up after 30 seconds.
  On a slow disk, or after a power cut, the app then did not start at all. A database that cannot start is still
  reported at once.
- When a tester reports on an external finding, the member who assigned it and its remediation owner, when they manage the
  program, are told the outcome, for example that it is still open. When neither does, everyone who manages it is told.
  Webhooks send this as `finding_reported`. Migration `0702_finding_report_notices`.
- A policy's pages say each fact once: the effective date, the title, the number of people asked and the
  acknowledgement no longer stand twice on one screen.
- The evidence ZIP of a framework or a control names the approved exceptions to each policy it holds: who or what is
  exempt, why, until when and who approved it. `evidence.csv` says how many there are
  ([Export the evidence](docs/framework-packs.md#export-the-evidence)).
- **A test for MFA on every Microsoft Entra ID account.** **Every Entra ID user has MFA set up** names each enabled member
  account that is not MFA capable. Guests and disabled accounts are left out and counted; emergency and service accounts
  can be excluded in the test's settings. What Microsoft does not state never passes. It uses two permissions the
  administrator MFA test already needs, and the tenant needs Microsoft Entra ID P1 or P2. The test counts for the starter
  control **Authentication standard**, so a control that passes today can change after the update: to insufficient evidence
  in a tenant without P1 or P2, where the test can be marked as not applicable, and to failed where people use MFA at
  another identity provider, such as Okta ([guide](docs/connectors/microsoft-entra-id-setup.md#mfa-for-every-user)).
- **Questions at the end of a training.** A training can ask up to ten questions, each with one right answer. The person
  completes it once every answer is right and may try as often as they need. The right answers never reach their browser.
  Changed questions become a new version, and each completion names the version that was passed, also in the checklist of
  a new hire that an audit samples. A training without questions works as before ([People](docs/people.md#assign-trainings)).
  Migration `0707_training_questions`.
- Forms: after a save that names missing fields, the focus stays on the control you moved to in the meantime. Pressing
  **Cancel** with the keyboard right after such a save closes the form; now and then nothing happened. In a
  dialog, a field the server refuses takes the focus once the answer is in, and a message about a failed save scrolls into view,
  as in a side panel.
- **Access reviews** put the accounts of people who have left first, with their last day, and those of people whose HR
  system names a last day. The reviewer still decides, one account at a time, and the signed-off review keeps
  what they saw. An account that more than one person may own gets no mark
  ([Access reviews](docs/access-reviews.md#review-and-remove-access)). Migration `0710_access_review_departures`.
- **People** says when the HR system lists somebody who left as active, and names the systems when two disagree. Their
  page offers **Record return**, which keeps the departure on record, and names a first day that is still ahead. A sync
  still never reopens a leaver ([People](docs/people.md)). Migration `0712_return_activity`.
- Findings of Amazon Inspector can enter **Vulnerabilities**, with an owner and a due date. Turn on **Add Amazon Inspector
  findings** on the AWS page; it is off until then and needs no new permission. A finding closes only when Inspector has
  scanned its resource, or says that it is gone, and no longer reports the finding, and never after a run that could not
  read everything. One that Inspector drops without either says so on its record. Migration `0716_vulnerability_feeds`
  ([AWS account setup](docs/connectors/aws-account-setup.md#inspector-findings-in-the-vulnerability-register)).
- **One requirement of a framework can be marked as not applicable**, with a reason. It leaves the framework's figure and
  everything that asks for work on it, never counts as met, and stays listed with the reason, who decided and when, also
  for auditors, in the audit package and in the evidence ZIP. An approver who manages the program decides, and can take it
  back. What the approved ISO/IEC 27001 Statement of Applicability excludes now leaves the figure too, so the figure of a
  workspace with exclusions can change, also for past days in Trends ([Framework packs](docs/framework-packs.md#requirements-that-do-not-apply)).
  Migration `0704_requirement_applicability`.
- **Risks and assets are linked.** A risk lists the assets it is about, and an asset has a **Risks** tab; a link can be
  added or removed on either page by members who manage the program, and both histories keep the change ([Risks](docs/risks.md#link-the-assets-at-risk)).
  Migration `0709_risk_assets`.
- **Checks passed before merge**, a new GitHub test. For every pull request merged into the default branch in the last 7
  days it reads how GitHub itself judged the required checks at that moment, and fails when one had not passed, for
  example because someone bypassed the rule. A merge GitHub keeps no record for never passes. It needs no new permission.
  A team that lets administrators bypass required checks will see it fail after the update. The test counts for the starter
  control **Change approval**, so one that passes today can also change to insufficient evidence, for example when checks
  became required less than 7 days ago. A run that cannot reach every repository keeps the last result of the others for up
  to 6 days, while it still counts and their rules stay the same, and a repository read after a longer wait is read back
  to its last full reading, up to 28 days. The GitHub page shows the oldest day among the repositories a test sums up.
  A later pass does not verify the task on a failed merge, which only left the period: close that task yourself
  ([GitHub](docs/connectors/github-app-setup.md#repository-and-organization-settings-tests)).
- **People** > **Devices** can ask people without a managed computer to state their own computer's settings: disk
  encryption, screen lock, automatic updates and malware protection. They answer in **My work**, with 14 days from the
  day they can first be asked, and are asked again every 90 days. The answers are shown as the person's own word, only to
  them and to those who manage the program, and change no test result. Earlier answers are kept. Nobody is asked until
  you choose **Ask people** ([People](docs/people.md#without-a-device-manager)). Migration `0711_device_statements`.
- When JumpCloud refuses to list its computers (HTTP `403`), the last whole list stays, marked incomplete, as with every
  other device manager. Before, its computers disappeared from **People** > **Devices**. If JumpCloud no longer manages
  computers, disconnect it and connect it again
  ([JumpCloud](docs/connectors/jumpcloud-setup.md)).
- **Custom tests** no longer pass on computers that JumpCloud stopped listing. After you connect JumpCloud to another
  organization, they give insufficient evidence until its first whole read. When JumpCloud has no computers any more, its
  devices read "Not seen" among the assets, as with the other device managers.
- **A framework's progress counts the level you work towards.** Choose a baseline of NIST SP 800-53, a CMMC level, a
  FedRAMP class, an Essential Eight maturity level, a level of the Turkish information security guide or a CIS
  implementation group on the framework's page. Only its requirements count then, on every screen and in every export,
  and the framework's list opens on them; **All requirements** above it also shows the others, as outside the level.
  Auditors see which level was chosen. Without a choice every requirement that applies counts, as before ([Framework
  packs](docs/framework-packs.md#the-level-you-work-towards)). Migration `0705_framework_levels`.
- An uploaded questionnaire may be a **PDF without form fields**. Its tables and written questions are read, the upload
  form names the pages to compare, lists the questions so that you can join or split them, and your answers are exported
  as CSV. A scan is still refused
  ([Trust Center](docs/trust-center.md#give-the-customers-own-excel-word-or-pdf-file-back)).
- **Custom tests across two sources.** A custom test can look each resource up in a second source, matched by email,
  name or serial number: for example, every active Google Workspace account belongs to somebody who works here. **People**
  is a source of its own, too. The test never passes while either source is missing, read in part, outdated or empty
  ([Tests](docs/tests.md#add-a-test-of-your-own)).
- The Trust Center sends its files in pieces, as each reader takes them. A download whose reader has stopped taking it
  ends, and an address with many files open is asked to wait until some have arrived. The page says so.
- Stored files that members download arrive the same way: evidence documents, redacted copies, audit attachments, training
  material, files to sign, scan reports, finding reports and files in comments.
- A **Websites** connector tests the encryption of your own public websites, wherever they are hosted: a trusted
  certificate, its renewal at least 14 days before it ends, no TLS 1.0 or 1.1, and a redirect from HTTP to HTTPS. An
  administrator lists the host names and saves a schedule; no credentials are needed. A name that leads to an address
  inside your network is never contacted ([Website setup](docs/connectors/website-setup.md)). Migration
  `0714_websites_connector`.
- **Large downloads take turns.** The CSV of a register, of the new hires and of the leavers, the PDF of the
  policies in force and the audit package are put together two at a time, one for each workspace and one for each
  person. One that waits longer than 30 seconds says that the server is busy. The lists of new hires and leavers hold
  at most 50,000 rows, as the registers do. The PDF of the policies in force holds at most 32 MiB of pictures; above
  that, download the policies one by one. Single documents (a policy, a SOC 2 document, an ISO 27001 register or
  statement, a risk snapshot, the trends report) are written four at a time.
- **Custom tests on your own data.** Add a list under **Tests**, **Custom rules**, and a script sends its records, such
  as the accounts of a system without a connector. A custom test can judge the list or compare another source with it.
  Each list takes one send every 5 minutes, of at most 5,000 records and 2 MB, through an API token that can send to the
  lists you choose and read nothing. A list decides nothing when it is older than 8 days, empty or sent as incomplete.
  A record whose column changed its type since the test was written stays undecided, and the test says which column to
  choose again or is no longer sent. A privacy request can find a record,
  show all it holds and erase it; it comes back with the next send unless your system leaves it out. Migration
  `0717_custom_lists`
  ([API](docs/api.md#records-from-your-own-systems)).
- **Fleet:** more placeholder serial numbers, such as `Not Available`, `INVALID` or `1234567890`, no longer count as one
  machine. Two hosts that share one are now both judged, so a test that passed may fail.
- An archive import or a new nonconformity that is sent again after midnight UTC is recognised as the same request, also
  when it named no date. It was refused as a request ID used twice.
- **The figure of a past audit can change with this update.** The framework figure of an audit whose period is over, or
  that was closed, left out what the controls' own tests said then, so it could read too low, or miss a failure. It now
  counts the test results of that day, as **Trends** does. An audit closed early is judged at the moment it was closed
  and no longer follows today. The framework page read as of such an audit changes the same way. Where a result or
  document that counted then has been deleted, or the framework was added later, no figure is shown and the page says
  so, in Trends too. A retention period takes away older days there. A test marked as not applicable, or a
  framework switched on or off, counts from that day on, in Trends too. Your choice of which tests count holds for past
  days as it is set today. No record changes. Migration `0722_tests_followed_then`
  ([Framework packs](docs/framework-packs.md#readiness)).
- The server raises its limit of open files at startup, up to 65,536 where the host allows it, and logs the limit in force
  ([self-hosting](docs/self-hosting.md#optional-container-resource-limits)).
- **The figure of an audit that is over is kept.** The framework figure is stored when the audit's period ends or the
  audit is closed, so a retention period no longer takes it away, and switching the framework off does not hide it. For
  audits that were over before this update the figure is stored right after it, where it can still be worked out;
  nothing is guessed. Older days in **Trends** still need their results. Migration `0725_audit_engagement_figures`
  ([Framework packs](docs/framework-packs.md#readiness)).
- **Past figures follow mappings and repository scope as they were.** Mapping a control or linking a policy again after
  it was taken off no longer fills the days in between, and a repository taken out of scope, or an AWS account added
  again, keeps what it said on the days before. This holds for changes made after the update, for the audit, the
  framework page and **Trends**. Migration `0723_past_links_and_scope` ([Framework
  packs](docs/framework-packs.md#readiness)).
- An activity's DPIA no longer loses what somebody wrote. Its **DPIA** tab shows an unfinished draft and continues it,
  updating a DPIA from the full form opens that form with everything it holds, and a DPIA sent for approval stays on the
  tab after the activity is screened again. The API refuses a DPIA record that would replace one with more fields
  (`dpia_already_exists`): save the new version through `POST /api/privacy-assessments`, with the ID of the version it
  follows as `previousId`.
- Recording a failed or undecided test result no longer slows down with every result a new workspace already has: the
  first runs after an install, or of a new workspace on a server that already has others, finish sooner.
- Dependabot alerts of the selected repositories can enter **Vulnerabilities**, with an owner and a due date. Turn on **Add
  Dependabot alerts** on the GitHub page; it is off until then and needs no new permission. An alert that GitHub calls fixed
  closes, and nothing closes in a repository that could not be read to the end. Migration `0721_vulnerability_feed_waiting`
  ([GitHub App setup](docs/connectors/github-app-setup.md#dependabot-alerts-in-the-vulnerability-register)).

## 0.4.0 (2026-12-25)

Open Compliance is still in **alpha**: keep backups, and read "In short" and "Before you update" first.

This release fixes security problems. Everyone should update soon. You can go straight to it from any earlier version;
coming from 0.2.0 or older, read "Before you update" of 0.3.0 too.

**New in this release**

- **Import policies from PDF files**, keep a policy in two languages, and publish policies on the **Trust Center**.
- **Import answers** from questionnaires you answered before.
- **Hetzner Cloud**, **HCP Terraform** and your own **GitHub Enterprise** can be connected.
- **Incidents** count the reports that NIS2 and DORA ask for, and **Governance** has a business impact analysis.
- **Every account in one list** under **People > Accounts**, with accounts of people who left first.
- **Start an audit from an earlier one**, and download risks, controls, vendors, incidents and vulnerabilities as CSV.
- **Easier to run:** HTTPS with an automatic certificate and a nightly backup, each with one command.

**In short: what may look different after the update**

- **More tests count** where a workspace uses HIPAA, NIST CSF, SP 800-53, SP 800-171, PCI DSS, CMMC, FedRAMP, NYDFS Part
  500 or the FTC Safeguards Rule, and for controls added from the starter library. Failures that already exist can appear
  on Home and in My work, and the readiness of a framework can go up or down.
- **ISO/IEC 27001 has 118 requirements instead of 100**, because clauses 4 to 10 now list their sub-clauses. A control
  mapped to a whole clause counts again once you press **Choose sub-clauses** on it. KVKK has four new requirements.
- **Fewer passed tests.** A test reads "Not applicable" when the account has none of what it checks, and no longer passes
  when a record was missed while a list was read.
- **Some items turn from Missing to Current**, because an approved policy or Statement of Applicability now counts as
  evidence by itself.
- **Devices** are judged by screen lock, firewall and antivirus too, and can read **Partly reported**.
- **Due soon** follows the days chosen under **Settings > Notifications** on every page.
- **New systems without an owner** in **Assets**, from the cloud connections you already have.
- **Notices and cookie consent records are kept** until you choose a period under **Settings > Evidence retention**.
- Audits whose period has ended keep their figures.

**Before you update**

- **Back up first**, as before every update ([Before an update](docs/updates.md#before-an-update)). 0.3.1 refuses a
  database that 0.4.0 has migrated.
- **Some access ends with the update, and that cannot be undone.**
  - API tokens and AI assistant connections of people whose membership ended, also of those who were added again since. An
    administrator who came back needs new tokens, the one for SCIM included.
  - Unused sign-in links of internal members that no administrator made. Make new ones for people who have not used
    theirs. Whoever has a password or another way to sign in keeps it. If the only administrator was still waiting to
    use such a link, `open-compliance-api sign-in-code` on the server makes a new one
    ([Sign-in and access](docs/sign-in-and-access.md)).
  - An auditor's tokens and assistant connections, once their access to an audit has ended.
- **User provisioning (SCIM).** A new email address from your identity provider now ends the member's sessions, unused
  sign-in links and provider link, as a change under **Settings > Members** does. For a member who signs in with a
  password, an address that another member on the server already has is refused (`uniqueness`).
- **Task sync** can ask for its signing secret again where somebody other than a holder of the Administrator role saved
  connection settings. The page says when.
- **With Docker Compose, take the files of 0.4.0 too**, not only the image
  ([steps](docs/updates.md#docker-compose-by-hand)). If you run `scripts/workspace-recovery.sh` yourself, use the one of
  0.4.0 from then on: it also restores backups that the earlier one could not.
- **Reload pages that were open** before the update. Until then some of them cannot save.
- A server that follows the image tag `0.3` stays on 0.3.x: move to `0.4` or `latest`.
- **Behind a CDN or a public load balancer**, set your proxy up so that it passes on each visitor's own address
  ([Throttling settings](docs/operations.md#throttling-settings-and-defaults)). Otherwise all visitors of the Trust
  Center share one limit, also for downloads of published policies.
- **On Kubernetes** give `helm upgrade` a `--timeout` of 35 minutes.
- **Scripts that use the API**, and AI assistants. Without the new field the answer is a `400` that names it, and a record
  that changed since it was read is not overwritten.

  | What the script does | Field to send |
  | --- | --- |
  | Saves a policy draft again with `inPlace`, or submits one | `expectedDraftEdits` |
  | Submits a change record | `expectedUpdatedAt` |
  | Reopens a closed incident | `expectedState` |

  - AI assistants need the values they read in `update_trust_center_document`, `update_audit`, `assign_audit_request`,
    `update_audit_phases`, `update_finding`, `assign_remediation`, `update_evidence_request`, `change_test_owner`,
    `set_person_manager` and the change of an incident's state. An assistant is shown about 30 everyday tools and finds
    the others itself; add `?tools=all` to the server address to list them all.
  - `maxOwnersAndAdmins` is gone from the Slack connection: set `max_owners_and_admins` in the settings of
    `slack.owner-admin-count`.
  - `source` of `GET /api/assets` takes the name of a connector or `manual`, no longer `other`.
  - A gap of ISO/IEC 27001 has `reason`, `requirements`, `dueOn` and `parentTitle` instead of `detail`.

**After the update**

- Look once through **Settings > API tokens**. Revoke tokens that belong to people who left, and those of an auditor that
  are older than the audit they work on now.
- Look through the open sessions of members who were promoted recently.
- **Setup check** says when the app still signs in to the bundled database as its superuser, and how to change that. It is
  optional and works later too.

**Migrations** the update applies (47):
`0633_program_risk_reviews`, `0634_trust_update_languages`, `0635_company_signup_language`,
`0636_policy_template_language`, `0637_control_review_schedule`, `0638_framework_pack_additions`,
`0639_digest_item_words`, `0640_duplicate_indexes`, `0641_iso_27001_sub_clauses`, `0642_erase_people_without_account`,
`0643_erase_trust_center_requester`, `0644_access_review_earlier_decisions`, `0645_incident_reporting_deadlines`,
`0646_vendor_suggestions`, `0647_control_evidence_removal`, `0648_workspace_periods`, `0649_business_impact_analysis`,
`0650_slack_owner_admin_limit_setting`, `0651_policy_second_language`, `0652_evidence_item_records`,
`0653_member_email_changed`, `0654_cookie_consent_retention`, `0655_trust_center_request_language`,
`0656_reasoned_ways_out`, `0657_asset_batches`, `0658_cloud_systems`, `0659_google_vendor_apps`,
`0660_control_document_confirmation`, `0661_hetzner_connector`, `0662_shipped_starter_control_tests`,
`0663_starter_control_tests_removed`, `0664_system_accounts`, `0665_google_cloud_exclusions`,
`0666_resources_left_out_of_tests`, `0668_terraform_connector`, `0669_left_out_resources_gone`,
`0670_github_emergency_changes`, `0671_end_api_tokens_of_removed_members`, `0672_github_installation_servers`,
`0673_offboarding_vendor_systems`, `0674_trust_center_policies`, `0675_backup_overdue_notice`,
`0676_asset_activity_names`, `0677_unused_sign_in_links`, `0678_task_sync_saved_by`,
`0679_questionnaire_answer_imports`, `0680_evidence_object_removals`.

**Everything that changed**

- **Import answers** in the answer library reads the answers out of a questionnaire you answered before: an Excel
  workbook, a Word document or a CSV file. You check them before anything is added, an answer that differs from the
  library's is shown beside it, and each one keeps whom it was given to and when. AI drafts now say how old the library
  answers behind them are. An uploaded questionnaire may also be a CSV file separated by semicolons. Migration
  `0679_questionnaire_answer_imports`
  ([Trust Center](docs/trust-center.md#fill-the-answer-library-from-past-questionnaires)).
- **Setup check**, `check-deployment` and the end of `sudo opencompliance update` say when the app signs in to the
  bundled database as its superuser, as installs from 0.3.1 and earlier do, and name the step that changes it. The
  update itself changes nothing. The guide also says how to go back
  ([Rights of the app](docs/self-hosting.md#rights-of-the-app-in-the-bundled-database)).
- The buttons that save a CSV or JSON file are called **Download CSV** and **Download JSON** on every page. Some said
  **Export CSV** before.
- The gaps of ISO/IEC 27001 say why something is a gap in the reader's language. The activity log names the asset that was
  added, changed, retired, left out of the tests or tested again, and a change to several assets at once has one entry
  for each. A document made from an evidence form is a readable text instead of the form's data. In the API, a gap has
  `reason`, `requirements`, `dueOn` and `parentTitle` instead of `detail`. Migration `0676_asset_activity_names`.
- When two people had the same email address one after the other, an erasure for the first one tells their accounts
  apart by the first and last day of each. An account that may belong to the other person stays, and the privacy
  request lists it under **Accounts kept** ([People](docs/people.md#see-every-account-in-one-list)). An administrator can
  remove it there once it has closed, or once only the history of accounts still names it. In the API, a privacy request has `erasureKeptAccounts` and `erasureKeptCount`.
- The evidence files of deleted records are removed also when the server stopped during the clean-up or the disk refused
  it: the server tries again every ten minutes until they are gone, and checks each file for other uses first. The update
  also finds such files of documents, scans and redacted copies deleted earlier; files left by comments, questionnaires,
  workspaces and GitHub captures deleted before the update cannot be found. Migration `0680_evidence_object_removals`
  ([Privacy](docs/privacy.md)).
- **Fixed: some backups could not be restored into Docker Compose.** The affected backups were taken with
  `scripts/workspace-recovery.sh backup --database-url-file … --evidence-dir …`, in every release up to 0.3.1. The restore
  stopped with "invalid evidence archive terminator" before it wrote anything. The backups are complete, and the new
  script restores them. The manifest of a backup now also names `OPEN_COMPLIANCE_PLATFORM_KEY_FILE` when the server uses it.
- **Trust Center** has a **Policies** tab: publish a policy in force and visitors read it there as a PDF. For each policy
  you choose whether a new revision goes public when it takes effect, or the policy leaves the page until someone
  publishes that revision. No policy is public until you publish it. Pages on other sites that already list your
  published documents list these policies too. Migration `0674_trust_center_policies`
  ([Trust Center](docs/trust-center.md#publish-policies)).
- "Last updated" on the Trust Center page, and the date search engines read, now move when a published document is edited
  or withdrawn and when the list of subprocessors or frameworks changes. Before, they could stay or go back.
- **People > Accounts** answers who had which role in a past month. Choose the month instead of **Now**; an account's side
  panel has its **History**. It starts with the last read before this update, names the times a system was not read, and is
  kept for three years. Migration `0697_system_account_history` ([People](docs/people.md#who-had-access-in-a-past-month)).
- **Risks**, **Controls**, **Vendors**, **Incidents** and **Vulnerabilities** can be downloaded as a CSV file, as **Assets**
  already could: the list as it is filtered, every page of it, and only what the person can see. The files open as columns
  in Excel in Turkish and German too, and all but the incidents can be imported into another workspace
  ([Download a list as a CSV file](docs/migrations.md#download-a-list-as-a-csv-file)).
- The readable summary of an audit package names the exception approved for a failed check and its last day, and the
  HIPAA risk assessment CSV says on every row which version it holds and whether that version was completed.
- A connector's test no longer passes when a record was missed while a list was being read. When a list gets shorter between
  pages, Bitbucket, Cloudflare, CrowdStrike Falcon, Datadog, DigitalOcean, GitLab, JumpCloud, MongoDB Atlas, PagerDuty and
  Supabase read on in an order that cannot skip a record, or report the list as incomplete. An empty list of the people of
  a Bitbucket workspace, an Azure DevOps organization or a MongoDB Atlas organization is an invalid answer, not a pass.
  A PagerDuty service or incident, or a CrowdStrike Falcon host or alert, that was read and fails still fails the test when
  the rest of the list could not be read.
- Notices say more clearly what happened: one about several failed checks names each test once in the email's plain text,
  Slack, Teams and the webhook's summary, so one test with many failures no longer hides the others. The dates in policy
  emails and the opening day in an audit invitation read as in the app. The inbox shows overdue new hire steps in the
  reader's language too.
- Search in **Incidents** finds words of the description for auditors too, who already read it. The text beside the switch
  that redacts a shared incident now says that they see the description.
- **Create redacted copy** on a test result says that the reasons and notes your team wrote about it, and the names of
  those who decided, stay visible to auditors.
- Sign-in limits count failed attempts more exactly: valid codes apart from wrong ones, wrong passwords for an email
  per address, and an IPv6 /64 as one address ([Sign-in throttling](docs/operations.md#sign-in-throttling)).
- A change of a member's role, permissions or custom role ends their unused sign-in link, unless whoever made it may
  still make one for the member. The unused links a member made for others end the same way when their role changes or
  they leave. The update ends unused links of internal members that no administrator made; make new ones for people who
  have not used theirs yet. Migration `0677_unused_sign_in_links`. See [Sign-in and access](docs/sign-in-and-access.md).
- An administrator by custom role connects **Task sync** only for people who have no more permissions than they have. A
  holder of the Administrator role still maps anyone. If only they have saved connection settings, nothing changes.
  Otherwise an administrator may need to save the set-up again with its signing secret; the page says when. Migration
  `0678_task_sync_saved_by`. See [Task sync](docs/task-sync.md).
- **Import policies** names each Word file whose pictures, footnotes, text boxes or other parts are not in the draft
  ([Policies](docs/policies.md#import-policies-you-already-have)).
- The summary in an audit package shows how much of its scope each scan covered and whether each population is complete, so
  a passing result of a partial scan is marked as such. The file kept as evidence of an access review says where its
  list of accounts came from, and names a signer who has no display name as "Name not set"
  ([Offline verification](docs/offline-verification.md), [Access reviews](docs/access-reviews.md)).
- Ending a membership also ends the API tokens and AI assistant connections the member made; service accounts stay.
  The update does the same for memberships that ended before it, also of members who were added again since. An
  administrator who came back needs new tokens, the one for SCIM included, and connects their assistants again. Look
  through the list of tokens once after the update: where the activity log no longer reaches back to a removal, older
  tokens stay as they are. Undoing a departure does not bring tokens or connections back either. Upgrade applies
  migration `0671_end_api_tokens_of_removed_members`.
- `scripts/setup.sh --https compliance.example.com` serves a Docker Compose install over HTTPS with a free certificate
  from Let's Encrypt, which the bundled proxy gets and renews itself. It asks for no email address, and using it
  accepts the [terms of Let's Encrypt](https://letsencrypt.org/repository/). The name must lead to the server, and ports 80 and 443 must be open to the internet; with `--certificate` and `--key` it uses a
  certificate of your own instead. Existing installs keep what they have
  ([Automatic certificate](docs/self-hosting.md#automatic-certificate)).
- `scripts/setup.sh --nightly-backup /mnt/backups/open-compliance` backs up a Docker Compose install every night: the
  database and every uploaded document, into a folder you choose. It keeps the newest 14, and administrators get a notice
  when no backup finishes in time. The encryption secret is left out on purpose, so keep your own copy of it
  ([Back up every night](docs/workspace-recovery.md#back-up-every-night)). Migration `0675_backup_overdue_notice`.
- When somebody leaves, their panel under **People > Leavers** offers the vendors you have recorded as systems to close.
  Choose those where the person had an account; each joins that person's list only. Migration
  `0673_offboarding_vendor_systems` ([People](docs/people.md#record-that-someone-left)).
- An email relay that is down no longer costs anyone their news. The updates in a daily digest that could not be sent
  come with the next one, for a little more than four days; before, they were never emailed. Policy links for people
  without an account and Trust Center messages to subscribers are tried for a little more than four days instead of 15
  minutes and one hour. An address that the mail server refuses for good ends at once, so the list of a policy shows it
  without delay ([Notifications](docs/notifications.md#server-settings)).
- **Import policies** reads PDF files too. Each becomes a draft with its headings, paragraphs, lists and tables. A scan, or
  a PDF with any page whose text cannot be read, is not imported, and the app names the page. Text in doubt is imported,
  and the app names its pages to compare with the PDF
  ([Policies](docs/policies.md#import-policies-you-already-have)).
- Connect HCP Terraform or Terraform Enterprise under **Connectors**. Three tests show whether production changes wait
  for approval, whether two-factor sign-in is required, and how many people own or administer the organization. The
  token must come from a team that can only read; one that can change something or read the variables or state of a
  workspace is refused. Controls you already added from the starter library count the new tests at once.
  Migration `0668_terraform_connector`. See [Terraform setup](docs/connectors/terraform-setup.md).
- **Add from starter list** on an audit's requests has a list for an ISO 27001 certification audit too, beside the one for
  SOC 2: 66 requests an auditor commonly makes, each tied to the evidence that answers it
  ([Your first audit](docs/first-audit.md)).
- Administrators can add or change a member's email under Members. Replacing an address signs the member out and ends the
  links sent to the old one. Both addresses are told by email, in the member's language, and neither email names the other.
- The owner of a vendor, a vulnerability or an incident who cannot open that record now carries a note that says so,
  on the record and in the lists. Anyone on the team can still be chosen as owner. New vulnerabilities from Snyk,
  Tenable and Qualys go to a member who can open them, and that member is told.
- Approving a Trust Center request emails the visitor their link, as approval by work domain already did, and so does a
  new link. The email is in the language the visitor read the page in, for approval by work domain too. When email is
  not set up or cannot be sent, the approval stands and the app says so and shows the link to copy
  ([Trust Center](docs/trust-center.md#choose-what-visitors-can-download)). In the API, `linkEmail` says what became of
  the email. Migration `0655_trust_center_request_language`.
- Start an audit from an earlier one: choose it under **Start from an earlier audit** when you create an engagement, or
  **Start next audit from this one** in its menu. Scope, controls, policies, vendors, audit team and requests are filled
  in for you to change. Evidence, answers, approvals and sign-offs stay with the earlier audit, and the form names the
  people and records it leaves out ([Your first audit](docs/first-audit.md#create-the-engagement)).
- The requests of an audit that is not released yet show under its **Requests** tab. They reach their owners' My work
  with the release.
- An incident counts the reports NIS2 and DORA ask for, next to the 72 hours for personal data breaches. A person says
  whether each law applies and when the team became aware; the incident then shows every deadline with its article, and
  the next report is in the owner's My work ([Incidents](docs/response.md#count-the-reports-nis2-and-dora-ask-for)).
- Every risk can have a date for its next review, not only an accepted one. A review that is due shows on the risk, in
  the register and, from 30 days before, in the My work of the risk's owner. **Mark reviewed** records who looked at
  the risk, when and what they noted, without a new revision, so an approved acceptance stays in force. While a risk
  is accepted, the review date of its acceptance counts. A new or reassessed risk is offered a review in a year; risks
  you already have keep no date until you set one. Upgrade applies migration `0633_program_risk_reviews`.
- **People > Devices** shows and judges the screen lock, firewall and antivirus too, as far as the device manager
  reports them (Intune, Jamf Pro, Kandji, JumpCloud), and not only disk encryption. The standing of a device can change
  at the first run after the update: a setting that is not met needs attention, and a device whose manager can report a
  setting but does not reads **Partly reported**, which is new. That also happens on Jamf Pro without a list of approved
  antivirus applications and on Intune without a policy that asks for the setting. Kandji needs one more read
  permission for the firewall, `Application firewall`; it is optional, and encrypted Macs read **Partly reported**
  without it ([Kandji setup](docs/kandji-setup.md)). No test result changes, and the new hire step still looks at disk
  encryption alone.
- The frozen risk register (**ISO 27001**, **Risks**) downloads as a report to read or print, as PDF or Word, beside
  the JSON file. It lists the risks by rating before and after treatment, those past their review date, unfinished
  treatment work, and each risk in detail, in English.
- Trust Center update emails and their confirmation come in the language the visitor read the page in, in all nine
  languages of the app. Migration `0634` widens the stored language; subscriptions made before keep theirs.
- Invitation, sign-in link, password reset and company registration emails come in the reader's language, in all nine
  languages of the app: the one they chose in Settings, or else the workspace's default. A company that registers
  gets its emails, and its new workspace, in the language it read the registration page in. Migration `0635`.
- A policy can hold its text in two languages, approved together, with one of them named as the text that prevails.
  People read and acknowledge it in their own language, and the acknowledgement, the roster and the audit package say
  which text was read. When only one text changes, the approver sees that the other may be out of date, and the audit
  package says so when the revision is approved anyway. A policy with one text, its fingerprint and its earlier
  acknowledgements do not change. Upgrade applies migration `0651_policy_second_language`.
- All 33 starter policy templates are also in Turkish. The template drawer has a **Policy language** field that opens on
  the language you read the app in when the templates have it.
- Eight English templates have a new version with legal corrections: the three KVKK templates and those for incident
  response, personal data breaches, acceptable use, data protection and privacy notices. A policy started from an
  earlier version shows the changes to compare; nothing changes in the policy itself.
- Controls slows a small server down less in a large workspace: a register of more than 300 controls is read one part
  after another instead of all at once, and filtering by next review is about five times as fast with 2,000 controls.
- At most two exports of the activity record are read at once, and further ones wait their turn. Several large ones
  together could leave no database connection for anyone else.
- The log shortens a slow database statement to its first 1,000 characters. One could take 125 KB and push everything
  else out of a log with a size limit.
- When you add checks while creating an audit engagement, the form says that unredacted checks can show names and email
  addresses of people, as the Add evidence panel does. It does not when you limit the engagement to redacted check copies.
- A server installed with a cloud template checks who built the image before it runs it and before every update.
  An update that fails the check leaves the running server as it is, also after a restart. A server you have
  already keeps its setting: add `OC_VERIFY_IMAGE='true'` to `/etc/opencompliance/deploy.env` to turn it on.
  The check now also requires the release tag or branch that belongs to the image's version.
- On Kubernetes an update of a large database has 30 minutes for its migrations, as with Docker Compose, instead of 10.
  Until now a single step that took longer was stopped and started over each time. Give `helm upgrade` a `--timeout`
  of 35 minutes.
- On a new install the app's role in the bundled PostgreSQL is no superuser any more. An install you have already
  works as before; `scripts/restrict-database-role.sh` makes the same change there when you want it
  ([Rights of the app in the bundled database](docs/self-hosting.md#rights-of-the-app-in-the-bundled-database)).
- `scripts/setup.sh` stops a new install on Docker Engine older than 28, the version the guides ask for. An install you
  have already keeps working and gets a warning.
- A server installed with a cloud template keeps `/var/lib/opencompliance/settings.env` readable by administrators only,
  also after an edit.
- KVKK lists the four principle decisions the Personal Data Protection Board published in 2026: loyalty cards
  (2026/266, to be met by 28 February 2027), biometric time tracking (2026/921), personal data that public bodies
  publish online (2026/1301) and monitoring work email and other work channels (2026/2035). In a workspace that already
  uses KVKK they appear as four new requirements without a control, so its readiness can drop after the update.
  Existing controls, evidence and answers do not change, and an audit whose period has ended keeps its figure, as do
  earlier days in Trends.
- FedRAMP requirements of the continuous monitoring, data sharing, package overview and security decision domains show
  when they start to apply for 20x and for Rev5 certifications separately.
- Backup coverage and restore tests of AWS, Azure, Google Cloud and Microsoft 365 now count for ISO/IEC 27001 A.8.13,
  and their restore tests for measure 3.1.13.4 of Türkiye's information security guide, as the other providers' tests
  already did. The starter control for personal data accuracy also covers Articles 5 and 16 of UK GDPR.
- On an audit engagement, the menu of an auditor who was never invited says "Create invitation", as Members does, and
  the page no longer says that they were invited.
- Guide links in the app open the documentation on secoa.ai. The connector setup steps, the notice about a missing
  encryption secret and the notice about a local address now also link the same guide on GitHub, as the others do.
- The box that confirms you saved a value shown once (recovery codes, API tokens, invitation and Trust Center links,
  signing secrets) stands beside **Done** and stays in view, also on a phone.
- The templates for importing change records and vulnerabilities open as columns in a spreadsheet set to a language
  that writes 7,5, such as German or Turkish. Both imports now read the file as such a spreadsheet saves it: with
  semicolons or tabs between the cells, dates as 24.12.2026 and scores as 7,5.
- `scripts/verify-image.sh` checks who built the published image, for Docker Compose and Helm, and prints or starts
  exactly the image it checked ([Check who built the image](docs/updates.md#check-who-built-the-image)).
- My work and Home's test totals stay fast as the history of test results grows. `GET /api/overview?sourceCounts=false`
  leaves out `repositoryCount` and `tenantCount`, which read every recorded result; without it the answer is as before.
  The API description lists the two counts as optional now.
- My work asks a tester for a retest once the fix of a finding is verified, no longer as soon as the finding is confirmed.
  Until then the finding is with whoever assigns or makes the fix, and stands once under **Everyone**. A finding whose
  owner left is there too.
- The setup steps ask for a statement of applicability only when an active framework uses one, such as ISO/IEC 27001.
- A notice that a connector needs attention opens that connector's own screen for every connector.
- A server that gets its encryption secret (`OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`) only after members set up an
  authenticator app, or after a sign-in provider was connected, now encrypts those sign-in secrets when it starts.
  Nobody has to sign in or connect again. A server without an encryption secret says so to administrators in
  **Settings > Workspace**. When the secret was changed or removed, the server's log says to put it back, and the
  sign-in page tells members whose authenticator codes cannot be checked to use a recovery code or a sign-in link. See
  [A server without an encryption secret](docs/sign-in-and-access.md#a-server-without-an-encryption-secret).
- The Kubernetes setup steps give the connector a role of its own that only lists namespaces, pods, network policies
  and cluster role bindings, in place of the built-in `view` role. A connected cluster keeps working as it is; to
  narrow it, apply the role from the [guide](docs/connectors/kubernetes-setup.md) and remove the `view` binding.
- PDF previews open in older browsers too: in Chrome and Edge before 147 and Firefox before 144 some or all PDFs did not
  open or were drawn in another font. The first preview also downloads about a third of what it did.
- The public example's passed tests keep counting. A pass counts for 8 days, so on a public demo that had run for longer
  no test showed as passed. A start now records a new run of each example test when the last ones are over three days old.
- Digests, notification emails and the test email come in the reader's language, in all nine languages of the app.
  Slack, Teams and webhook messages stay in English. Migration `0639` keeps the parts of an update that waits for a
  digest; one that was already waiting goes out as it was written. Invitation emails name the month of their
  expiry in every language.
- All CSV exports write their rows the same way, with every cell as text or a plain number. In some of them the
  quotation marks around a cell and the way a negative number is written differ slightly from before.
- The self-hosting guide says to keep a proxy in front of the app and not to publish the app's own port.
- When Confluence role assignments couldn't be read, the space permissions test now also names a site without space
  roles as a possible reason.
- Five database indexes that repeated another one are gone, and the job that hands out policies for acknowledgement no
  longer runs twice. A retention run that takes several steps shows its full count in Activity. Migration `0640`.
- A failed test that an approved exception covers says so, with the date the exception ends, in the Tests list and
  on the test's page, and no longer offers a second exception. Under Evidence > Exceptions a pending exception
  opens the check where it is decided. When the test passes again, its approved exception moves to Closed with the
  time of the passing run. "Choose verified retest" shows only when there is a verified retest to link.
- A company chooses its own periods under **Periods** on **Settings > Workspace**: how long a failed check, a review
  finding or a nonconformity may stay open by severity, how early the end of a published document is announced, and the
  longest auditor access and API token life. Nothing changes until someone changes one, and dates already set stay.
- Notices are no longer deleted by themselves. Inbox items were deleted after 180 days and updates mailed in summaries
  after 90. To keep doing so, choose a period for **Notices** on **Settings > Evidence retention**. Migration `0648`.
  Erasing a person's details now takes their name out of notices about their departure and first weeks too. Someone
  erased earlier whose name is still in one can be erased again from a privacy request.
- Erasing a person's details also replaces the lines about leavers and new hires in the stored copies of summary emails
  with a general one, such as "Offboarding is overdue". The emails already in members' mailboxes do not change.
- Cookie consent records are kept until you choose a period for **Cookie consent records** on **Settings > Evidence
  retention**. Until now only the latest 10,000 choices of a website stayed. A website takes up to 300 choices a
  minute; the banner sends the rest again while the visitor stays on the website or when they return. Migration `0654`.
- More forms in the registers, Settings and the connectors' setup name the field they still need. Two of them
  answered an empty form as if it had saved: adding a Trust Center domain said that the domain was removed, and
  connecting Azure DevOps closed the form.
- The search window (⌘K or Ctrl K) stands in the middle of the screen over a dimmed page and keeps its size while results
  change. Keys are drawn flat wherever one is shown.
- These results are no longer chosen in advance: the four checks of a restore drill, the grade of a new audit finding and the
  ratings of a DPIA risk start empty, and saving names the one still to choose.
- A vendor that was approved without a recorded review says so, instead of "has not been reviewed yet" above "Approved".
- Home no longer hides waiting work, such as a broken connection or an approval, behind more than 30 failed checks: each
  tab shows, with its full count. `GET /api/my-work` also returns `waitingKinds` and `waitingMore`.
- In dark mode the check beside a chosen option and the placeholder of a search field in a dialog are easier to see, and
  the header of a Settings section no longer stands on a darker band.
- The owner of an open remediation task for an external finding reads on the task what the finding is about: its scope,
  its severity, and the summary and assessment date of the latest report. They still cannot open the finding or a report
  file. This applies after the update to tasks that are already open, so check who owns them if a finding is
  confidential. The forms that choose an owner say so, and each reading is in the activity record.
- The **Due soon** days chosen on **Settings > Notifications** now apply on every page, such as My work, vendors, data
  subject requests, obligations, AI systems, audit requests and incident exercises, and not only in the daily digest.
  `OPEN_COMPLIANCE_DUE_SOON_DAYS` stays the starting value of a workspace that has not saved these settings. A workspace
  that already saved a number sees its due soon groups change with this update; one that saved it empty has none.
  Audit requests (7 days), incident exercises, obligations and AI systems (30 days) are the exception: without a number
  they stay due soon that many days ahead. Where the server sets a number and the workspace saved nothing, they move
  to the server's number.
- ISO/IEC 27001:2022 lists the 25 sub-clauses of clauses 4 to 10, such as 6.1.2 and 9.2, each with a summary written
  for this project, so the framework has 118 requirements instead of 100. In a workspace that already uses it, controls
  added from the starter library move to the sub-clauses they cover. A control your team mapped to a whole clause stays
  on that clause and counts toward none of its sub-clauses until someone opens the clause and presses **Choose
  sub-clauses**, so today's readiness can drop after the update. Evidence, tests and applicability choices stay on the
  controls, and an audit whose period has ended keeps its 100 requirements and its figure, as do earlier days in Trends.
  Upgrade applies migration `0641_iso_27001_sub_clauses`.
- A privacy request can now erase a person in **People** who left and never had an account, and the Okta and Microsoft
  Entra ID administrators a connector recorded. No retention period deletes them: they go only when you erase them.
- An entry in **People** that an erasure or migration `0630_erased_members_in_people` left as it was, because a source
  still listed the person or a legal hold covered them, can now be erased from a privacy request once neither applies:
  choose **Person without an account**.
- An erasure also clears the person's details from the technical copies of replies kept for repeated calls, a reference
  somebody typed for them, and their account in the source of people as soon as that source no longer lists it and no
  legal hold is open. People erased before whose details are still in such copies are listed under **Person without an
  account**, so that a manager can finish the erasure. Migration `0642_erase_people_without_account` deletes nothing.
- Vendors and Incidents, newest first, name the right rows from the third page on, also after a reload, and **Previous**
  goes back one page there, no longer to the first.
- The starter library offers a control for each of the nine ISO/IEC 27001 sub-clauses that had none: 4.4, 6.1.1, 6.2, 6.3,
  7.1, 7.2, 8.1, 9.1 and 10.1. None is added until someone adds it with **Add starter controls**. There, for every
  framework, a starter control whose requirements your own controls already cover no longer starts selected and says so.
- With the keyboard, Tab stays inside a side panel that lies over the page instead of moving to buttons hidden behind it,
  and clearing filters or a selection keeps your place in the list instead of losing the focus.
- The image carries the licence notices of the Rust libraries, the Rust standard library and the PDF fonts inside the
  server, in `/opt/open-compliance/licenses`. Those of the web libraries stay in `web/licenses`.
- Some connector tests read their source more strictly. The Jira approval tests record insufficient evidence and name
  the project when the account cannot browse one of the configured projects. For email domains, the DMARC
  policy of parked domains and of subdomains counts only without `t=y` or a `pct` below 100, and the subdomain test also
  fails when there is no `sp` tag and the domain's own policy is weaker than reject. A mistyped `sp` or `np` tag fails
  the policy, subdomain and parked domain tests, and an SPF term that is not valid fails the two tests that read the
  record's terms. The Defender vulnerability test records insufficient evidence when the export holds no record at all.
  Results can change with the next run.
- Three tests no longer fail for something that is in order: a PagerDuty incident merged into another judged one needs no
  acknowledgement or review of its own, DMARC reports may go to another subdomain of the same organisation without an
  authorisation record, and SPF terms after `all` no longer count toward the lookup limit.
- The Rippling and Qualys setup guides say when a saved token or password can be changed in place and when the connection
  has to be removed and set up again.
- Two connectors ask for less access. Snowflake no longer needs the database roles `GOVERNANCE_VIEWER` and
  `OBJECT_VIEWER`, and Jira no longer needs the scope `read:jira-user`. Existing connections keep working, and you can
  take the extra access away ([Snowflake](docs/snowflake-setup.md), [Jira](docs/connectors/jira-cloud-setup.md)).
- Azure DevOps keeps the rest of a run when the organization refuses only the optional question whether the account may
  read the audit log. The whole run used to end as a refused sign-in.
- Processing activities, privacy requests, the follow-ups of incidents, vulnerabilities and changes page by number, so
  **Previous** goes back one page after a reload too. `GET /api/processing-activities`, `/api/data-subject-requests` and
  `/api/incidents/follow-ups` also take `page`; the cursor keeps working.
- The starter controls dialog shows long control names in full on a phone.
- **Erase contact details** on a Trust Center access request removes the person's name, email, stated purpose, your
  team's note on a decline and the signed agreement from every request of their address. Open access ends first. The
  organisation, the documents, and which agreement was accepted and when stay. Migration `0643_erase_trust_center_requester` erases nothing.
- Trends and its PDF take about a third less time for a period of a month in a workspace with a million test results,
  and somewhat less for longer periods. The figures do not change.
- In a workspace with a million test results, Tests opens about five times as fast for an auditor. What an auditor sees
  there does not change.
- Evidence opens in about a second or less for an auditor or a task owner in a workspace with a million test
  results, where a task owner waited ten seconds or more. For members who read every result, its connector,
  repository and latest result filters are faster, and so is its search on a server with several processors.
- In a workspace with a long history of test results, the coverage of Connectors opens several times as fast, and so
  does Evidence without a search or connector filter for members who read every result. Frameworks, ISO 27001 and
  Controls find the later failure that replaces an attached pass with fewer reads.
- In the example workspace, GitHub, Jamf Pro and Kandji show their account, schedule and runs beside the results, as
  every other connector does, and so does Azure DevOps before it is connected. My work has its search beside the
  filters, and the suggested interested parties of ISO 27001 read in full.
- What you typed stays when a colleague saved the same record first. Vendors, risks, controls, governance records,
  audits, corrective actions, ISO 27001 records, treatment items, answers of the library, policy texts and program
  scope entries show what changed since you opened them and keep your text in the form, so you can save again.
- Text typed on a page, not only in a dialog, is asked about before Back or a reload drops it, and comes back when
  your session ended and you sign in again as the same person. A save without a connection says that it failed, a form
  is sent once when its button is pressed twice, and a connector, sign-in or signature read that failed no longer looks
  empty.
- **Change for API clients.** An API token or AI assistant that saves a policy draft in place can no longer replace
  newer text without a word. A save with `inPlace` must now name the draft it read in `expectedDraftEdits`
  (`expected_draft_edits` for an assistant). If the draft was saved since, the answer is `409 revision_changed`.
  Without the field only the first in-place save of a revision, by anyone, still works. Later ones answer
  `400 expected_draft_edits_required` and change nothing ([Create and update records](docs/api.md#create-and-update-records)).
- **Change for API clients.** Changing an incident's state can no longer reopen an incident that someone closed in the
  meantime. The app says so and asks to decide again. `POST /api/incidents/{id}/state` takes the state you read in
  `expectedState` and answers `409 revision_changed` if the incident moved on. Reopening a closed incident without the
  field answers `400 expected_state_required`. For an AI assistant `expected_state` is required.
- **Change for API clients.** A change can no longer be submitted in a version nobody read: someone may have edited it
  after you opened it, and a standard change is approved at once. `POST /api/changes/{id}/submit` now needs the
  `updatedAt` you read in `expectedUpdatedAt`, as updating, approving and rejecting a change already do. Without it the
  answer is `400 expected_updated_at_required`, and `409 revision_changed` if the change was edited since.
- **Change for API clients.** A policy draft can no longer be submitted for review in a text nobody read. If someone
  saved the draft after you opened it, the app asks to load the policy again. The submit routes take the `draftEdits`
  you read in `expectedDraftEdits` (`expected_draft_edits` for an assistant) and answer `409 revision_changed` if the
  draft was saved since. Without the field only a draft that was never saved in place can be submitted. Others answer
  `400 expected_draft_edits_required`.
- **Change for AI assistants.** An assistant can no longer replace a newer title or summary of a Trust Center document without a word.
  `update_trust_center_document` now needs the `updatedAt` it read, or `publishedAt` for a document that was never
  changed, in `expected_updated_at`. The app already sent it.
- Reload any page that was open before the update. Until then it cannot submit a change, submit a policy draft that was
  saved again after it was started, or reopen a closed incident; the attempt is refused and changes nothing.
- A risk form that was open while a colleague pressed **Mark reviewed** no longer replaces the new review date without
  a word: it shows the new date and keeps what you typed. API clients can send the date they read in
  `expectedNextReviewOn` and then get `409 revision_changed`.
- The **GitHub** page names each repository once, with its scope entry, its test counts and why it is not covered in
  full; press a repository for its tests. Repositories that wait for a decision come first. **Verify connection**,
  **Record pull request**, **Date-window collection** and the schedule's actions are in the page's menu. The sections
  **Not covered**, **Repository settings tests** and **Recorded GitHub coverage** are gone from this page.
- **Change for AI assistants.** Two people working on one audit no longer replace each other's changes without a word.
  This covers its type, framework, scope and auditor firm, the owner and internal due date of a request, and the dates
  of its plan. The app shows what changed and keeps what you typed, so you can save again. API clients can send the
  values they read in `expected` (`expectedPhases` for the plan) and then get `409 revision_changed` if one changed.
  For an AI assistant this argument is required in `update_audit`, `assign_audit_request` and `update_audit_phases`.
- Five more forms no longer replace a colleague's change without a word: the progress and the identity check of a
  privacy request, the decision on an account in an access review, the export restrictions of an audit, and the review
  cadences of internal audits. The form shows what changed and keeps what you entered. API clients can send what they
  read (`expectedUpdatedAt`, `expectedDecidedAt`, `expectedExportClasses`) and then get `409 revision_changed`.
- An access review keeps the decisions that a later one replaced, each with its reason, who made it and when. They show
  on the account and in the exported evidence, whose CSV has a new column `earlier_decisions`. Decisions replaced
  before this update were not kept.
- On phones the two buttons of a read-only panel, such as Return and Accept on an audit request, share one row, and the
  Google Workspace administrator roster keeps its text off its frame.
- The checks for people who left say to choose a source of people under **People**, **Source**, when the workspace has
  none, and link there. They used to ask for an HR system, though Google Workspace, Okta and Entra ID work as well.
- The AWS password policy check starts with the settings below the standard. The backup checks for AWS and Google Cloud
  say when backup is not in use there, instead of pointing at a missing setting or permission.
- A corrective action can be opened from a scheduled GitHub check.
- The page of a check says why its connection is broken and links to the connector.
- **Change for API clients.** The largest number of Slack owners and admins you accept is now a setting of its test, like
  every other limit, and not a field of the Slack connection. A limit you already set carries over (migration `0650`).
  `maxOwnersAndAdmins` is gone from the Slack connection and its schedule request; a request that sends it answers `400`.
  Set `max_owners_and_admins` of `slack.owner-admin-count` in the test's settings instead.
- Changing one item of a shared list keeps what a colleague added or removed meanwhile: the people and linked records of
  task sync, the sites that may embed the app, the areas in the menu, the repositories a connector reads, and a test's
  list settings. API clients can send what they read (`expectedUpdatedAt`, `expectedOrigins`, `expectedHidden`,
  `expectedResources`, `expectedNames`) and then get `409 revision_changed`.
- A document or check linked to a control by mistake can be unlinked: **Unlink document** and **Unlink check** in the
  menu of its row on the control. It stops counting as evidence from then on. **Activity** records who unlinked it and
  when, and who had linked it and when. An audit that already includes it keeps its copy, and past days of the readiness
  history stay as they were. The document or check itself is not deleted, and it can be linked again. Members who may
  change the control may unlink. API: `DELETE /api/controls/{id}/document-pins/{pin}` and
  `DELETE /api/controls/{id}/evidence-links/{link}`. Upgrade applies migration `0647_control_evidence_removal`.
- A document linked to a control says **Control changed, review the document** when the title, objective or scope of the
  control changed after it was linked. It keeps counting. **Confirm still valid** in the menu of its row clears the
  note until the next change, and **Activity** records who confirmed it and when. API:
  `POST /api/controls/{id}/document-pins/{pin}/confirm`. Upgrade applies migration `0660_control_document_confirmation`.
- A second pass over Home, My work, Controls, Policies, Frameworks and Audits: names of checks, evidence and people are
  no longer cut in panels, a list that failed to load says so and offers **Retry** instead of saying that it is
  loading, and a page no longer reloads again and again when it cannot read an answer from the server.
- Panels and forms of the program pages are tidier: a form's message comes into view together with its field, long menus
  scroll, and a record's name, dates and owner are no longer said twice in the same panel.
- A policy revision that is approved and not published yet has a **Put in force** button. It said "Schedule revision",
  though it puts the revision in force the same day.
- Small fixes across Program and Audits: a custom framework's draft can be saved with only a name and an ID; an audit
  request that is too long says so while you type; evidence without a stored file says "Recorded" instead of
  "Uploaded"; the dates in My work stay readable beside an open panel.
- A link to an audit engagement, finding, questionnaire or document that no longer exists says so the same way
  everywhere, with a way back, instead of an error whose **Retry** could not help. The side panels of an internal audit,
  management review and corrective action say it too, and so does a link to a control revision that does not exist.
- An auditor who opens a filtered link to Evidence sees the checks shared with them, not "No checks match".
- The next step is named where you stand. A draft started from a template has **Edit draft** in its notice, a policy
  nobody was asked to acknowledge has **Assign policy** on its Acknowledgements tab, **Send to audit team** says what
  it still needs, and an open task on a check says when it closes. An audit's requests open on the group that has some.
- The next step is easier to see. The main button of a control adds evidence to the first item that has none or whose
  evidence is out of date, and **Add evidence item**, which defines a new one, is in the "..." menu. Once the controls are
  in, Home's setup step asks for the first evidence. A policy in force that nobody is asked to acknowledge has **Assign
  policy** as its main button, and **New draft revision** is in the menu.
- SOC 2 documents: a save goes through when a colleague changed another section or detail meanwhile, and both are kept.
  When both changed the same one, the form shows the newer text and keeps yours. The approval dialog loads the newer
  revision behind it.
- **Governance** has a **Business impact** tab for a business impact analysis: the processes your business depends on,
  what happens when one stops, the downtime you can tolerate, the recovery time (RTO) and recovery point (RPO), and the
  assets, vendors and risks behind each. An exercise can name the process it rehearsed. That fills in its targets, and
  the process shows what the exercise measured. Reviews show in My work, and a process can be shared with an auditor.
  Upgrade applies migration `0649_business_impact_analysis`.
- A document's panel names its current file once, on its version row. On phones the filters of a Prowler scan fold
  behind one button, and a vendor assessment opens with how much is answered.
- The activity log and its export name the processing activity or governance record an event is about, and so do the
  answers of a connected AI assistant.
- The form that decides on a risk acceptance shows the proposal, and **Execute erasure** in Privacy is red, because it
  removes evidence for good.
- The main button of the sign-in pages can always be pressed: an empty field is named and takes the focus, and a field
  that a password manager filled counts as filled.
- The HIPAA Security Rule shows the automated tests that support it: 203 tests for 18 of its 74 requirements, instead of
  one test for one. They cover leavers, background checks, access requests, training, anti-malware, password rules,
  incidents, backups and restores, access control, idle sessions, encryption, activity logs, sign-in and TLS. The other
  56 requirements stay manual, among them the risk analysis, business associate contracts and physical safeguards. A
  test supports a requirement only for the systems you connected; it cannot tell which of them hold health information.
  In a workspace that uses HIPAA and counts only the tests its frameworks need, these tests now count, so failures that
  already exist can appear on Home, in My work and as tasks of the tests' owners, and the readiness of every framework
  that shares their controls can go up or down after the update. Trends draws earlier days with them too. An audit whose
  period has ended keeps its figure. Results, evidence and controls do not change. Workspaces without HIPAA see no
  change in their figures. To count every test or fewer, see **Settings > Workspace**, **Which tests count**. There is
  no migration.
- Members who sign in with their company's SAML service are no longer told to set a password before they sign out. When
  that service sends someone who is no member of the workspace, the sign-in page now says so, as it does for other
  providers.
- User provisioning (SCIM) accepts the profile fields that Microsoft Entra ID sends with an update, such as department
  or employee number, and a group renamed in Okta. Before, the whole update was refused when one of them was in it.
- [Verify evidence offline](docs/offline-verification.md) uses the published image, so nobody has to build the
  verifier. The [HTTPS guide](docs/self-hosting.md#run-shared-deployments-over-https) says how to move a server you
  already have.
- A Google Workspace connection survives a start with the wrong encryption secret, for example after a restore. The
  stored access is kept and works again once the right secret is back; before, the next scheduled run deleted it and
  Google had to be connected again.
- The saved keys of Slack and Google Workspace can be removed only after disconnecting, so the access given on their
  side is always withdrawn first. If the server can't open those keys, removing them also deletes the stored access.
- Fleet, Sentry, Jamf Pro, SentinelOne, Okta and Auth0 check the server address the way GitLab does. A server in your
  private network keeps working. A name that leads to a loopback or link-local address is refused, and the server log
  says so; for a server on the same machine, use a name that leads to that machine's own network address.
- An AI assistant now sees the release of the server it is connected to. The `oc` command says when a command or option
  is not valid, before it lists the commands.
- A connector's saved settings can be changed on its page without removing the connection. **Edit connection** has
  every field of the connect form: the account, site or address, the optional ones and the sign-in method. A new key
  for an account the app has read is tried before it is saved. After any other change the server checks only how the
  values are written, saves them in place of the former ones and reads at once; that run shows whether they work. A
  saved key stays unless you enter a new one; a new address, site or region asks for it again. Slack and Google
  Workspace have **Change credentials** too, an added AWS account can be edited, Google Cloud can be disconnected on
  its page, and a turned-off connector's settings can be removed there.
- Shared installations (`OPEN_COMPLIANCE_DEPLOYMENT_MODE=multi`): each workspace can also connect its own Netlify team,
  Supabase organization, Vercel team, Clerk instance, Doppler workplace, OpenAI organization and Anthropic organization
  from Connectors.
- A saved key, token or password shows as saved in every form that has one: dots stand in its field, and the line under
  its name says that typing a new one replaces it.
- A failed check says how to fix it, in its panel, on its page and first on its test's page. On the check, external
  auditors do not get the instruction. API clients read it as `howToFix` on `GET /api/checks/{id}`.
- **Confirm removals** in a leaver's panel confirms several systems with one day and one reference. Each system keeps
  its own confirmation, and one that is refused is named.
- A control's panel names its failed checks, a test's panel says its result once, and an AWS result in My work shows the
  resource's name, with the full address on hover. Two resources with the same name also show their account.
- Custom framework editor: when a colleague saves or publishes the same framework while you edit it, their entries and
  yours are put together, and the form names what changed and what you both changed. If they discarded the draft, your
  text stays and saving creates it again.
- **Vendors** has a **Suggested** list for whoever adds vendors: services you connected, services your email domains let
  send email, and, where you grant one optional read permission, the apps in Okta or Microsoft Entra ID. Each one is
  added through the vendor form or dismissed, and a dismissed one is not suggested again. No permission is added to a
  connection you have, and no list says who uses a service
  ([Vendor suggestions](docs/vendor-register.md#vendor-suggestions)).
- Vendors can also be suggested from the apps people sign in to with Google. An administrator turns it on under
  **Vendor suggestions** on the **Google Workspace** page and allows one more read-only permission. It is off until
  then, and nobody else is asked to approve anything again. Only app names are asked for, never who uses them
  ([Vendor suggestions](docs/connectors/google-workspace-setup.md#vendor-suggestions)). Migration
  `0659_google_vendor_apps`.
- The three NIST frameworks show the automated tests that support them, instead of one test each: 345 tests for 23 of the
  106 subcategories of NIST CSF 2.0, 341 tests for 50 of the 1,014 controls of SP 800-53 Rev. 5, and 290 tests for 31 of
  the 97 requirements of SP 800-171 Rev. 3. The rest stay manual, among them policies, plans, risk assessments and
  physical protection. A requirement often asks for more than a test reads, so a pass supports it and does not complete
  it. In a workspace that uses one of these frameworks and counts only the tests its frameworks need, these tests now
  count, so failures that already exist can appear on Home, in My work and as tasks of the tests' owners, and the
  readiness of every framework that shares their controls can go up or down after the update. Trends draws earlier days
  with them too. An audit whose period has ended keeps its figure. Results, evidence and controls do not change.
  Workspaces without these frameworks see no change in their figures. There is no migration.
- User provisioning (SCIM) accepts every user attribute a directory sends and keeps the ones the app has a field for.
- A company whose identity provider signs people in on an address inside its own network can connect it for
  [SAML](docs/saml.md#connect-a-workspace) by uploading the provider's XML.
- The Trust Center opens again on a phone when its tab names are long, as in Turkish. The screen could fail to load.
- Trust Center access requests: every open link stays on the list, however many requests came after it. A visitor whose
  access was turned off waits for a person, also when their work domain is approved on arrival. Evidence retention
  keeps a version while a private link still opens it.
- Trust Center visitors: an ended link says how to ask again, a link that was turned off says so on the open page,
  dialogs are in the visitor's language in all 14 languages, a link to a section scrolls there, and the page prints.
  A `HEAD` request no longer counts as a download.
- Trust Center settings: removing or changing a verified domain asks first, **Publish newer version** no longer
  suggests an older one, a damaged favicon is refused, and the embed code uses the Trust Center's own address. An
  email address needs a whole domain, such as `security@example.com`.
- Message templates and the AI drafting settings: when a colleague changed them while your form was open, both changes are
  kept, and the form names what you both changed. A deleted template can be saved again as a new one. A typed API key is
  never sent to an address that a colleague changed meanwhile.
- Access reviews can start from the accounts of Sentry, Notion, Zendesk, Anthropic and Doppler, with the list the
  connector already keeps. It must hold every member and be less than seven days old. A role or second factor the
  system does not report shows as unknown. A review names the accounts a list leaves out: Notion guests and Doppler
  service accounts. No connection needs a new permission
  ([Access reviews](docs/access-reviews.md#choose-the-account-source)).
- Vendor agreements, services, subprocessors and stakeholders: when a colleague changed the same section while your form
  was open, a change to another entry no longer stops you, and the form names what you both changed in yours. An entry
  they removed stays in your form and can be saved again as a new one.
- The answer to an audit request and **Mark vulnerability fixed** search all evidence documents and load older ones.
  Until now they offered only the newest 30.
- An AI assistant is shown about 30 everyday tools instead of all of them, so clients that limit the number of tools can
  connect. It finds and runs the others itself, with the same permissions and Activity records
  ([AI assistants](docs/api.md#ai-assistants-mcp-server)). If a saved assistant setup names a tool that is no longer
  listed, add `?tools=all` to the server address.
- PCI DSS shows the automated tests that support it: 143 tests for 37 of its 279 requirements, instead of none. They cover
  network access, encrypted connections, anti-malware, code review, patches, access rights, multi-factor authentication,
  audit logs and internal scans. The links rest on the summaries this project wrote, not on the standard's own text, so
  check them against your copy. A test cannot tell which systems hold card data. In a workspace that uses PCI DSS and
  counts only the tests its frameworks need, these tests now count, so failures that already exist can appear on Home,
  in My work and as tasks of the tests' owners, and the readiness of every framework that shares their controls can go
  up or down after the update. Workspaces without PCI DSS see no change in their figures. There is no migration.
- CMMC 2.0 shows the automated tests that support it: 273 tests for 44 of its 149 requirements, instead of one test for
  one. The links follow the text of NIST SP 800-171 Revision 2, which CMMC uses. Level 3 has no automated test, and no
  test shows that cryptography is FIPS-validated. In a workspace that uses CMMC and counts only the tests its frameworks
  need, these tests now count, so failures that already exist can appear on Home, in My work and as tasks of the tests'
  owners, and the readiness of every framework that shares their controls can go up or down after the update. Workspaces
  without CMMC see no change in their figures. There is no migration.
- An approved policy counts as evidence without uploading it again. An evidence item that asks for a policy or for the
  Statement of Applicability rests on the approved one, always in the version in force, and is missing again once it
  is retired. A policy made from the template an item asks for is linked when it is published; for any other, press
  **Use policy** on the item or choose **Link approved policy** in its menu. The link can be ended and stays in the
  history. Migration `0652_evidence_item_records` links the published policies and approved statement you already have,
  so some items turn from Missing to Current after the update. A control with recurring evidence still asks for the
  record of each period.
- A document already on a control can be linked to one of its evidence items without attaching it a second time.
- FedRAMP shows the automated tests that support it: 135 tests for 16 of its 289 requirements, instead of none. The
  pack holds FedRAMP's own Key Security Indicators and process rules, not NIST SP 800-53 controls, so most of it has
  no automated test. In a workspace that uses FedRAMP and counts only the tests its frameworks need, these tests now
  count, so failures that already exist can appear on Home, in My work and as tasks of the tests' owners, and the
  readiness of every framework that shares their controls can go up or down after the update. Workspaces without
  FedRAMP see no change in their figures. There is no migration.
- NYDFS Part 500 shows the automated tests that support it: 178 tests for 16 of its 75 requirements, instead of none.
  Written policies, annual reviews and notices to the superintendent have no automated test. In a workspace that uses
  NYDFS Part 500 and counts only the tests its frameworks need, these tests now count, so failures that already exist
  can appear on Home, in My work and as tasks of the tests' owners, and the readiness of every framework that shares
  their controls can go up or down after the update. Workspaces without NYDFS Part 500 see no change in their figures.
  There is no migration.
- The FTC Safeguards Rule shows the automated tests that support it: 157 tests for 9 of its 43 requirements, instead
  of none. Risk assessments, written plans and reports to the board have no automated test. In a workspace that uses
  the FTC Safeguards Rule and counts only the tests its frameworks need, these tests now count, so failures that
  already exist can appear on Home, in My work and as tasks of the tests' owners, and the readiness of every framework
  that shares their controls can go up or down after the update. Workspaces without the FTC Safeguards Rule see no
  change in their figures. There is no migration.
- Assigning a task from a failed test, a finding or a control review: when a colleague gave it to someone else while your
  form was open, their choice is no longer replaced without a word. The form names the owner they chose, keeps yours and
  asks you to save again.
- GitHub connects to GitHub Enterprise at its own address too: Enterprise Cloud with data residency (`example.ghe.com`)
  and your own Enterprise Server, on a private network as well. **Connect GitHub** has two new optional fields, the
  address and your company's certificate authority. **Edit connection** changes these, the App ID, the installation ID and
  the private key later. Connections to `github.com` work as before. Migration `0672`.
- Tests that could only say "insufficient evidence" now have two ways out, both with a reason and a history an auditor
  can read. A workspace without an HR system or directory can confirm the people list it keeps by hand (**People**,
  **Source**): tests about people judge by it for 90 days. A test that cannot give an answer, for example because the
  product is not in use, can be marked as not applicable; it never counts as passed, and it counts again when a run
  passes or fails. Both can be undone. Upgrade applies migration `0656_reasoned_ways_out`.
- The downloaded audit package names these decisions on each check they stand behind: who decided, when, the reason and
  the history.
- An approved Statement of Applicability downloads as PDF or Word as well as JSON, from **Export** on **ISO 27001**,
  **Statement of Applicability**. It is in the language you read the app in, headings included. A table for each part of
  Annex A lists every control with whether it applies, the reason, its status and the controls that cover it. Records
  you wrote and the Annex A titles stay as they are. Tables in the Word files of the risk report keep a row on one page.
- Sign-in, first setup, sign-up and turning off emails: the picture beside the form stands in the middle of its panel
  with its words and grows with it, and the form keeps one gap above its first field, between fields and above the
  button.
- Assets can be filtered by the connector that lists them, cloud account, region and type of resource, and the filtered
  list downloads as CSV. Select rows to give up to 200 assets one owner or one scope entry at once; each keeps the
  decision in its own history. For scripts: `source` of `GET /api/assets` now takes the name of any connector or
  `manual`, no longer `other`. Migration `0657`.
- Assets lists systems from Azure, Google Cloud, DigitalOcean, Cloudflare, Supabase, Vercel, Netlify, Render, Oracle
  Cloud and Kubernetes, and EFS, ElastiCache, OpenSearch and Redshift from AWS, from what these connections already read.
  No connection needs a new permission. Each new system starts without an owner, so **No owner** grows after the first
  run ([What each connection lists](docs/connector-setup.md#cloud-systems-in-assets)). Migration `0658`.
- Linking a vendor to the catalog: when someone linked it to another catalog vendor while your form was open, the form
  says so instead of dropping your choice without a word.
- An answer you just saved in a security questionnaire no longer turns back into the earlier one while the page
  refreshes, and the control list loads its rows after you sign in again with a form open.
- Tests of Google Cloud, DigitalOcean and Render no longer pass when the account has none of what they check, for
  example no database or no storage bucket: they read **Not applicable**, as with the other cloud providers. So do the
  MongoDB Atlas cluster tests of an organization without a cluster and the Oracle Cloud bucket test of a tenancy
  without a bucket, which stayed undecided until now. After the next run the number of passed tests, and the readiness
  of a requirement that only such a pass supported, can go down. Recorded results do not change; only the Oracle Cloud
  screen, which works out the latest run again, already shows such a run as Not applicable.
- The Azure SQL test also fails when firewall rules let every internet address in without being exactly
  0.0.0.0 to 255.255.255.255, alone or together, so a server can fail it that passed before.
- A new MongoDB Atlas cluster that has no first snapshot yet is undecided for 24 hours instead of failing the backup
  test. Oracle Cloud answers the same for a resource that is missing and one the connection may not read: the test now
  names the permission instead of saying that the source was unavailable. The OpenAI and Anthropic tests for people who
  left say when the workspace has no people list.
- Access reviews and the account list name a delegated administrator of Google Workspace **Delegated admin** instead of
  **User**. No permission is added. Accounts already recorded keep their role until the next read.
- A Prowler import no longer files the hardware MFA check of the AWS root user under the root MFA test, which accepts any
  MFA device. It is kept as a finding of its own; an exception approved for it under the root MFA test has to be
  approved again.
- A web address given as evidence is a link that opens in a new tab, with the whole address readable: on a control's
  evidence, in audits, on external findings and on privacy requests. Only http and https addresses without a user name
  or password become links, and Open Compliance fetches nothing from them.
- When you upload a document as Restricted, the form says what that does: the file is never sent to an AI model, and
  everyone who can open Documents can still open it.
- An audit handoff package holds `summary.pdf`, a readable list of what is in it: the checks with their results and the
  audit team's dispositions, documents, policies, controls, samples and requests
  ([Verify evidence offline](docs/offline-verification.md#verify-an-audit-handoff-package-offline)).
- A new starter policy template, **Use of Artificial Intelligence Policy**, in English and Turkish: which AI tools may be
  used, what may be entered into them, how output is checked, who decides about people, and rules for AI features in
  your own product. It is mapped to ISO/IEC 42001, the EU AI Act, NIST AI RMF and four other frameworks.
- AI assistants: `update_finding`, `assign_remediation`, `update_evidence_request`, `change_test_owner` and
  `set_person_manager` now need the values the assistant read, and change nothing when someone changed them since. The
  same check is optional in the web API.
- A check's page and side panel name the connection it was read through only when that connection is not
  working. One that needs attention says why. A working connection is no longer listed beside the result.
- The search window opens with the work that waits for you and the records you opened last, above the commands.
  Listing them records no view in Activity.
- Email sent from an address without a name now shows **Open Compliance** as its sender instead of the part before the @.
  The email settings offer only the ports the chosen provider documents, and say which access a Resend key needs.
- Several screens now say what is so. A control with a required document missing no longer shows a green bar of passed
  checks. ISO 27001 gaps call a check with insufficient evidence "Check not passing", not "Failed check". The notification
  checklists of a data breach mark each step as open or done again. The setup checklist names the company profile as the
  next step while it is open. The activity log shows "30+ events" while older ones follow.
- On a phone, the activity log names the record each entry is about, and an asset from AWS shows a missing owner and
  whether it is in scope, as on a wider screen.
- Hetzner Cloud is a new connector. With a read-only token for each of up to five projects it checks that SSH and RDP
  are closed to the internet, public servers have a firewall, servers have backups, public load balancers use HTTPS
  and certificates are valid. Hetzner does not show who can sign in or their two-factor authentication
  ([Hetzner setup](docs/connectors/hetzner-setup.md)). Migration `0661_hetzner_connector`.
- A control added from the starter library now counts the tests that later versions add to it, for example those of a new
  connector. Until now it kept the tests of the day it was added, so a failed test could show on a framework's requirement
  while the control read as in order. Controls and framework readiness can drop after the update when such a test fails or
  lacks evidence, and rise when it passes. A test that a later version drops from the library stops counting from that
  update. The page of a test lists the controls it counts for this way, instead of saying that no control names it.
  Texts, mappings and revisions of controls do not change, nor do earlier days in Trends and audits whose period has
  ended. Migrations `0662_shipped_starter_control_tests` and `0663_starter_control_tests_removed`.
- Every email has a new look, on a computer and on a phone, light and dark: a drawing and a heading that say what it is
  about, one button, and for failed checks and the digest a list with the connection or the due date. The end says why it
  came, from which workspace, and how to turn it off. An email about failed checks groups them by test. Pictures come with the
  email, so nothing is loaded from a server, and the plain text for other mail programs stays
  ([Notifications](docs/notifications.md#what-an-email-looks-like)).
- An offboarding that was finished stays finished when a leaver test runs for the first time later and finds the account
  closed. Until now the new system made it read as removed late. The system still appears when that run or a later one
  finds the account open or cannot judge it, or when the run does not name the person ([People](docs/people.md)). A
  person Snowflake could not judge, because an active user there has no email address, no longer reads as removed: such an
  offboarding can turn late or overdue until a run proves the removal or you confirm it.
- On GitHub, an emergency change can be approved after the merge. Set the label that marks one and how many days the
  approval may take on the change approval test's page under **Settings**; the GitHub page then lists the changes that
  wait, and an operator records who approved each. With neither setting, nothing changes. The App needs no new permission
  ([GitHub App](docs/connectors/github-app-setup.md#emergency-changes-approved-after-the-merge)). Migration
  `0670_github_emergency_changes`.
- Two new AWS tests, with the permissions the connector already has: every RDS database keeps automated backups for at
  least 7 days, and no active access key of an IAM user is older than 90 days. Both limits are on the test's page under
  **Settings**. Adopted controls count the two tests at once, so a workspace with AWS can lose readiness on those
  controls when a database or a key does not meet them
  ([AWS account](docs/connectors/aws-account-setup.md#database-backups-and-access-keys)).
- Two new tests check that people who left no longer have an open account in Okta or Microsoft Entra ID, with the
  permissions both connectors already ask for. Set **Leaver grace days** on each test's page: until then, a person whose
  account is still open is not judged. Adopted controls count the two tests at once, so a workspace with Okta or
  Entra ID can lose readiness on those controls when it has no people list, or when an account is open and the grace days
  are not set. Under **People**, **Offboarding**, every recorded departure gets the new system after its first run, also
  one that was finished, unless that run finds the account closed. It is late when the deadline has passed by then, and overdue while the account is open or not
  judged. An old departure that read **Nothing to check** changes the same way
  ([Okta](docs/connectors/okta-setup.md#checks-on-the-whole-org),
  [Microsoft Entra ID](docs/connectors/microsoft-entra-id-setup.md#people-who-left)).
- **People > Accounts** lists the accounts people hold in the connected systems, read once a day: whose each one is, its
  role, whether MFA is on, and when its access ended. Accounts still open for someone who left come first. What a system
  does not report shows as unknown ([People](docs/people.md#see-every-account-in-one-list)). Upgrade applies migration
  `0664_system_accounts`.
- A person's own page lists their accounts as the connected systems list them now, with role, MFA and whether the access
  ended, beside the decision of the newest access review ([People](docs/people.md)).
- Access reviews name a Google Workspace account by its email address instead of its numeric ID.
- **Find accounts** on the AWS page lists the accounts of your AWS organization, and an administrator picks which to
  add. Each account's read-only role is opened before the account is saved, and the limit stays at 20 added accounts.
  It works when the connected account is the organization's management account or a delegated administrator. The
  `SecurityAudit` policy already allows it. A policy of your own needs `organizations:ListAccounts` for the list only;
  without it everything else works as before. The guide shows how to create the role in all accounts at once
  ([Find the accounts of an organization](docs/connectors/aws-account-setup.md#find-the-accounts-of-an-organization)).
- **Find subscriptions** on the Azure page lists the subscriptions the app can already read in its tenant and adds the
  ones an administrator picks. It needs no new permission. Where the server's environment names the subscriptions, the
  list is shown and the setting is changed there ([Azure setup](docs/connectors/azure-setup.md#connect-azure-step-by-step)).
- When Google Cloud reads an organization, an administrator can leave out projects or whole folders, each with a
  reason. Their resources are not read, their last results stop counting, and every check of the other projects says
  what was left out and why. It needs no new permission. Migration `0665`
  ([Leave out projects or folders](docs/connectors/google-cloud-setup.md#leave-out-projects-or-folders)).
- One AWS database, file system or storage bucket, such as a trial server, can be left out of the tests with a reason.
  A member who manages the program and may approve does it on the asset's record. From the next run the AWS tests no
  longer judge it, and it never counts as passed: every test and check lists what it left out, with the reason, the
  person and the day, and an auditor reads the same ([Tests](docs/tests.md#leave-one-resource-out)). Upgrade applies
  migrations `0666_resources_left_out_of_tests` and `0669_left_out_resources_gone`.

## 0.3.1 (2026-12-24)

A small release with fixes only. If your workspace uses custom roles, or scripts that use the API, read the first part
before you update. Everyone whose workspace uses custom roles should update.

**What changes for custom roles**

Members with the built-in roles, the Administrator permissions included, see no difference.

- **Managing members.** An administrator by a custom role manages the members whose permissions they hold, and gives
  only permissions they hold. For other members, **Members** offers no actions.
- **Sign-in, email and SCIM.** Only members with the Administrator permissions change the sign-in providers, the SAML
  connection and the email settings, and create SCIM tokens. A custom role still reads these settings. Existing
  connections, tokens and group mappings keep working. If **SCIM provisioning** advises you to replace a token, create a
  new one, use it at your identity provider, then revoke the old one.
- **Linked documents.** A custom role without access to documents reads that a document is linked to a record, without
  its title. The link itself stays.
- **Deletion preview.** It lists due records only to members whose permissions cover them; everyone else sees
  the counts.

**Before you update**

- Make sure at least one person who sets up sign-in, email or SCIM has the Administrator permissions, not only a custom
  role.
- Take a backup, as before every update ([Before an update](docs/updates.md#before-an-update)).
- **Scripts that use the API.** `title` and `fileName` of a document linked to another record are now optional: they are
  absent when the reader has no access to documents. Managing a member can answer `409` with `member_has_more_rights` or
  `permissions_not_held`.

**Migrations** the update applies: none.

**Coming from 0.2.0 or older:** you can go straight to 0.3.1. Read the notes of 0.3.0 first, above all "Before you
update".

**Fixed**

- *Task sync:* the tabs Asana, Slack commands and Tickets under **Connectors**, **Task sync** open again. In 0.3.0 a
  click on them opened Home.

**Releases**

- Every file of a release is signed, and one lists the app's dependencies (`open-compliance-0.3.1-sbom.cdx.json`).
- The image tags `latest` and `0.3` move only to a newer release, never back to an older one.

## 0.3.0 (2026-12-24)

Open Compliance is still in **alpha**: keep backups, and read the first two parts before you update.

This release fixes a security-relevant limit on uploaded files; everyone running an earlier version should update.

**In short: what may look different after the update**

Nothing in your own systems changes. The app judges some things more carefully, so its figures can move.

- **Fewer passed tests.** A test says "Insufficient evidence" when its source did not show enough to decide, or when
  part of what you selected was not read yet. Many of these settle with the next run.
- **Fewer failed tests.** Results of accounts, repositories, projects and domains that are no longer read stop counting.
- **Some passed tests can fail at their next run**: firewall and network tests, and Confluence spaces open to anonymous
  visitors.
- **A later failure cancels a linked "passed"**, so the figures of a control or a framework can drop.
- **"Not accepted yet"** stands where an evidence request said "Never provided" although evidence was sent.
- **Controls, frameworks and Trends move with the tests**, also the figure of a finished audit.
- **Home's setup checklist can open again**, because it now counts training and accepted risks.
- **Framework texts were corrected**, so the readiness of a corrected framework can change.
- **Leavers can read "Nothing to check"** where they counted as removed on time.
- **Earlier erasures are completed.** People entries of members who were erased before lose their name, email and
  department. This cannot be undone. Records under a legal hold are left alone.
- **The retention job runs every 10 minutes** instead of every 30 seconds. What it deletes does not change.
- **More in My work and the inbox**, because work that waited for nobody now reaches somebody.

The details are under "Some results can change after the update".

**Before you update**

- **Back up first.** 0.2.0 refuses a database that 0.3.0 has migrated. `sudo opencompliance update` takes the backup
  itself. The app also copies its database before it migrates, which needs as much free disk as the database uses and
  every other connection to it closed. With more than one app server on one database, set
  `OPEN_COMPLIANCE_COPY_BEFORE_MIGRATIONS=off` and rely on your backup ([Undo an
  update](docs/workspace-recovery.md#undo-an-update)).
- **The update completes earlier erasures, and that cannot be undone.** Where a former member's details were erased
  before, it also clears the name, email and department in their **People** entry. Left alone are anyone who works here
  again, whom the last read of an HR system or directory still lists as working here, or whose entry is under an open
  legal hold on people records. An entry left alone keeps its details, and that member cannot be erased a second time.
  [Privacy](docs/privacy.md#erase-a-persons-details) lists what an erasure removes and what stays. The copy of the
  database made before the update and older backups still contain those people's names.
- **GitLab that was disconnected before the update**: if the first attempt to connect it again is refused, write a new
  token. A connected GitLab keeps running.
- **With Docker Compose, take the files of 0.3.0 too**, not only the image
  ([steps](docs/updates.md#docker-compose-by-hand)). The new settings below do not reach the app with the files of
  0.2.0. If you run `scripts/workspace-recovery.sh` yourself, use the one of 0.3.0 from then on: it also saves the
  questionnaire files customers send you.
- **The server now reads vendors' public signals by itself**, every day: it contacts your vendors' domains and the
  breach catalogue. Set `OPEN_COMPLIANCE_VENDOR_SIGNAL_READS=off` before the update to prevent that, or `weekly` to read
  less often. The first read announces nothing.
- **The server opens up to 20 database connections instead of 5**, fewer on a small server (10 with 2 cores and 2 GB). A
  database that admits fewer than 40 gets half of them used, and never fewer than 5. If other applications share your
  database, set `OPEN_COMPLIANCE_DATABASE_MAX_CONNECTIONS` ([Database
  connections](docs/self-hosting.md#database-connections)).
- **Microsoft Entra ID needs one more permission** where a group holds an administrator role: add
  `PrivilegedEligibilitySchedule.Read.AzureADGroup` to the app registration and grant admin consent. Until then the
  administrator tests read insufficient evidence
  ([permissions](docs/connectors/microsoft-entra-id-setup.md#microsoft-entra-id-permissions)).
- **Your team can get new notices**, by email too where email is set up: when somebody becomes the owner of a record,
  when a training, a finding, a follow-up, a treatment action or a corrective action is given to them, when somebody
  replies in their comment thread or finishes a task they asked for, when a visitor asks for Trust Center documents,
  when a vendor's signals change, when an audit is completed and before the proof of a framework ends. Members choose
  under **Settings**, **Notifications**.
- **One role sees more.** A member who is only an approver can now read and approve the ISO 27001 Statement of
  Applicability and the ISMS registers, on **Frameworks**. They cannot change or export them.
- A server that follows the image tag `0.2` stays on 0.2.x: move to `0.3` or `latest`.
- **Let a long update finish.** On a large database the migrations can take minutes: with a million test results they
  took 68 seconds in our trial. `docker compose up -d --wait` and a cloud install now wait up to 30 minutes for them. If
  a migration fails, the log names it and the copy of the database that undoes the update.
- **Scripts that use the API.** These updates now have to say which version of the record they were made on. Without the
  field the answer is a `400` that names it, and a record that changed since it was read is not overwritten.

  | What the script updates | Field to send |
  | --- | --- |
  | A change record, a vulnerability or a training | `expectedUpdatedAt` |
  | An asset | `expectedChangedAt` |
  | The exercise record of an incident | `expectedUpdatedAt`: the incident's `updatedAt` |
  | A HIPAA safeguard answer or threat rating | `expectedUpdatedAt`: its `answeredAt` or `ratedAt`, `null` when there was none |
  | The Trust Center settings | `expectedUpdatedAt`, `null` when they were never saved |
  | A data protection impact assessment | `expectedVersion`, 0 for the first one |

  The assistant tools `update_change`, `update_vulnerability`, `update_training` and `update_incident_exercise` take it
  as `expected_updated_at`, and `update_asset` as `expected_changed_at`. Also new for scripts:
  - Any route can answer `503 server_busy` with `Retry-After` when no database connection is free.
  - A change of several records answers `504` instead of `500` when the server loses its database connection while it
    saves. The change may have been saved, so read the records again.
  - An impact assessment sent as approved with somebody else as approver is refused with
    `independent_approver_required`. Send it in review.
  - Withdrawing a Trust Center document that proves a framework needs `frameworkStatus`, or is refused with
    `framework_status_undecided`.
  - Test results have four new coverage reasons: `credential_refused`, `not_in_use`, `too_early` and `contradictory`.
  - A leaver has a new state, `nothing_to_check`, and the Leavers counts a new field, `nothingToCheck`. A removal dated
    before the person's first day is refused with `offboarding_removal_before_start`.
  - Linking another risk to a HIPAA threat that already has one answers `409 threat_already_linked`.
  - Generated CSV files now start with a UTF-8 byte order mark. A script that reads them has to skip it.
  - `GET /api/workspace/evidence-requests` has a new state, `not_accepted`, and a new count, `notAccepted`.

**Migrations** the update applies (39):
`0594_test_tickets`, `0595_new_hires`, `0596_iso27001_soa_draft_editors`, `0597_answered_coverage_reasons`,
`0598_person_corrections`, `0599_program_activity`, `0600_faster_proof_lookup`,
`0601_credential_refused_coverage_reason`, `0602_policy_recipients_by_person`, `0603_audit_completed_notice`,
`0604_vulnerability_source_severity`, `0605_trust_center_starts_closed`, `0606_deleted_connector_results`,
`0607_named_person_approves_privacy_assessments`, `0608_evidence_prechecks`, `0609_vendor_signal_schedule`,
`0610_leaver_membership`, `0611_connector_results_left_behind`, `0612_trust_center_proof_expiry`,
`0613_vendor_signal_followups`, `0614_cloud_targets_left_behind`, `0615_trust_center_shared_status`,
`0616_questionnaire_files`, `0617_targets_never_read`, `0618_connector_accounts_left_behind`,
`0619_assistant_refresh_tokens_used`, `0620_second_person_sign_off`, `0621_kept_membership_activity`,
`0622_activity_details`, `0623_code_hosts_left_behind`, `0624_training_due_from_assignment`, `0625_member_notices`,
`0626_framework_pack_corrections`, `0627_connector_result_counts_gates`, `0628_cloud_targets_never_read`,
`0629_github_run_again`, `0630_erased_members_in_people`, `0631_trust_document_unstamped`,
`0632_gitlab_disconnected_tokens`.

**Coming from 0.1.5 or older:** you can go straight to 0.3.0. Read the notes of every release in between first, above
all "Before you update" of 0.2.0.

**Some results can change after the update**

Fewer tests may read "Passed", and the figures of controls and frameworks can drop with them. Nothing in your systems
changed: a test now says "Insufficient evidence" where the source did not show enough to decide. Results recorded before
the update stay as they are, and most of the changes appear with the next run.

- **Sources that were never read.** A test no longer passes while a selected repository or project of GitHub, GitLab,
  Bitbucket or Azure DevOps, an Azure subscription or a Google Cloud project has not been read yet. The next run that
  reads it settles it. Past days in Trends follow the same rule. A control no longer counts as passing on an attached
  check while the test itself reads insufficient evidence.
- **Sources that are no longer read.** Results of a repository out of scope, of an Azure subscription or Google Cloud
  project that is no longer read, of a removed email domain, or of an account, host, workspace or organization the
  connector was moved away from stop counting, failures included. So the number of failed tests can drop as well. The
  check stays readable and says why, and an open task on one offers "Close by decision". A custom test keeps its result.
- **Connector pages count like Tests.** Their totals can be lower. A pass older than eight days, or from before a
  disconnect, does not count there either. Tests that no active framework needs stand in a group of their own.
- **People and devices.** Tests that compare accounts or devices with a people or device list need one that is at most 7
  days old, and Google Workspace, Snowflake and Anthropic keep the age set on the test. Tests for leavers cannot be
  decided while the HR system reports a status Open Compliance does not know or, for JumpCloud and Render, while an
  account in use has no email address. Add the address, or close the account.
- **Linked checks.** A linked check that passed stops counting for its control once a later result of the same test on
  the same target failed. The failure counts in its place until a later run replaces it, and Trends shows it from the
  day of the failure. Signed statements, closed audit periods and evidence requests that such a pass had already closed
  stay as they were.
- **Firewalls and networks.** From their next run the Google Cloud and Azure firewall tests count every IPv6 address
  (`::/0`) as the internet by default. These tests, the Cloud SQL, DigitalOcean firewall, database and Kubernetes tests,
  and the Supabase network test also fail when the ranges of one rule or list only together hold every address. A list
  you set yourself in `OPEN_COMPLIANCE_GCP_PUBLIC_SOURCE_RANGES` or `OPEN_COMPLIANCE_AZURE_INTERNET_SOURCES` stays,
  unless it only repeats the former default.
- **Confluence and Azure DevOps.** Access that a space role gives to anonymous visitors counts too. A space whose
  permissions or roles cannot be read, or name nobody, reads insufficient evidence. So do the two auditing tests of
  Azure DevOps when the last 8 days hold no audit entry.
- **Last contact in the future.** Device and sensor tests of Fleet, Kandji, Jamf Pro, JumpCloud, SentinelOne, Rippling,
  CrowdStrike, Microsoft Defender for Endpoint and Sophos Central treat such a date as unknown.
- **AWS.** The Amazon Inspector tests name the scan types that are off, and need at least one that is on. The test for
  vulnerability deadlines also needs EC2 scanning while EC2 instances run. The three Identity Center tests can read "Not
  applicable" for a member account whose organization was read in full in the same run; this follows AWS's documentation
  and was not tried on a real organization yet.
- **Google Cloud.** A BigQuery dataset without its access list, Windows VMs in the test for Internet Explorer 11 and
  .NET Framework 3.5, and vulnerability deadlines without a scanner that is on read insufficient evidence.
- **DigitalOcean.** The port tests judge a Cloud Firewall whose status is failed, and do not pass when a public Droplet
  runs and the team has no Cloud Firewall. The HTTPS test lists load balancers that only forward TCP or UDP.
- **GitLab, Snyk, Qualys, Tenable, Netlify.** A GitLab approval rule counts only when enough people can approve it. Snyk
  tests need a target for every active project. Snyk and Qualys findings with an unknown severity, type or status are no
  longer ignored. A vulnerability marked fixed is reopened when a later Snyk, Qualys or Tenable scan still finds it. A
  Netlify site without an `ssl_url` cannot be decided.
- **Linear.** Change approvals no longer read insufficient evidence because of an issue that is not implemented yet, or
  was implemented before the audit period, and was approved and assigned in the same step.
- **Leavers.** A leaver to whom no system or checklist item applies reads "Nothing to check" instead of counting as
  removed on time, in Leavers, its counts and the CSV export. The count of removals on time can go down.
- **Facts left out.** Many other connector tests say "The source didn't state enough to decide" where the source
  answered without a needed detail, and the GitHub tests name what was missing. A refused key or token is now named as
  such, and so are three other cases: the feature is not in use, it is too early to decide, and the source contradicts
  itself.
- **Framework texts.** Nine frameworks were corrected against their official sources: CCPA, CMMC, the EU AI Act, the
  Cyber Resilience Act, DORA, HDS, KVKK, NYDFS and the Turkish information security guide. Your controls, evidence and
  answers stay. The MongoDB Atlas and Supabase MFA tests no longer count for measure 3.1.12.15 of the Turkish guide, so
  its readiness figure can go down, also the one shown on a finished audit.
- **Setup checklist.** Home now also counts finished training and approved risk acceptances, once a workspace assigns
  training or accepts a risk. A checklist that read complete can open again for them.
- **Trust Center.** Parts of a framework such as SOC 2 now share one status, so a part that names a document without a
  status of its own reads as the others do. Documents published before the update have no last valid day and stay as
  they are, and the update closes no page that is public.

**What you will notice first**

- Checks, tests, assets, internal audits and management reviews open with one sentence that says where they stand and
  what needs doing. Facts stand beside the content on every record. A connector's page opens the same way, with a bar of
  its test results.
- Lists with more than two filters keep them behind one **Filters** button; an applied filter stays visible under it. On
  Frameworks, **Import custom pack** moved into the "⋯" menu.
- The Checks list on Evidence names a result once, in the heading of its group, and no longer on every row.
- The sections of a vendor and an audit are tabs under the title instead of a second menu in the sidebar.
- A form's main button is always on. Pressed with something missing, it saves nothing and names the field.
- Connector tests name what failed by name, email or domain instead of an ID, and severity looks the same everywhere.
- The texts in the other eight languages use one word for each thing, and connector steps follow the current English
  ones.
- Test titles and the entries the server adds to an incident's timeline are shown in your language, and search finds a
  test by the title you see. CSV files open in Excel on Windows with names such as Şule or Çağrı intact.
- When your session ends while you type in a form that opens over the page, the page is hidden and the text waits in the
  open tab until you sign in again as the same person. Going back or reloading asks before such a form drops what you
  typed. A form that holds a password, token or key is not kept, and neither is text typed directly on a page, such as a
  comment. Save that before you leave it.
- The app, Home, the setup checklist, My work, Controls, Risks and Frameworks load much faster in a workspace with many
  records.
- My work lists more of what waits for somebody: evidence, changes and vulnerabilities to decide, risk treatment
  actions, policy reviews, signatures, reviews of AI systems, obligations and privacy assessments, and open actions of
  management reviews. Records whose owner left are with the program managers. The owner of an incident follow-up or a
  treatment action completes it there, and reads only that action. A vendor to offboard stays with its owner.

**New**

- **Questionnaires in the customer's own file.** Upload an Excel or Word file or a PDF with form fields, approve the
  answers, and **Download answered file** writes them into the customer's own cells and fields. Only approved answers
  are written, never as formulas. A file with macros, scripts, a signature, embedded objects, data connections or links
  to other files is answered as before and exported as CSV. A PDF without form fields can't be read. A file sent through
  the Trust Center is kept until it is declined or the contact details are erased.
- **New hires.** **People**, **New hires** gives everyone who starts one onboarding checklist. Policies, trainings,
  background screening and the device are read from your records, and your team can add steps with an owner and a due
  date. An auditor who samples a new hire sees the checklist and what was changed in it. People who already worked for
  you when a source of people was first read are not new hires.
- **When somebody leaves.** **Mark left** also closes the person's app membership, unless you untick it, and **Undo
  departure** puts back a person marked by mistake. Notification choices, places on audits and assigned reviews do not
  come back. A person's own page can do both too. Deactivating a member names what else they still own.
- **A page for each person and each evidence document.** A person's page says which policies and trainings they still
  owe and which accounts they have, with the roles or groups a connected system gives them. A document's
  page says which controls it is evidence for, until when, and which uses do not count today. Scripts read them with
  `GET /api/program/people/{id}` and `GET /api/documents/{id}/uses`.
- **Tickets from a failed test.** **Open ticket** shows the text and sends it to Linear or Jira only after you confirm
  it. An administrator connects one team or project under **Connectors**, **Task sync**, **Tickets**
  ([guide](docs/task-sync.md#open-a-ticket-from-a-failed-test)). It was not tried with a real Linear or Jira account
  yet.
- **Trends**, a new tab of Audits, shows how test results and met requirements changed over a period, with a PDF for a
  management review. A period without results is shown as a gap.
- **Access reviews** list the accounts to look at first, and each is decided on its row. Several can be decided together
  with one reason. A finished review flags an AWS account that was kept without a console sign-in for more than 90 days.
  CSV account lists may use semicolons or tabs and hold other columns, and a refused file names the row.
- **Access reviews in a team of two.** When no program manager is left who took no part, one who did can sign off, and
  the record says so. Nobody decides on their own access, the review's main reviewer never signs, and somebody else must
  have decided at least one account.
- **A first look by AI at new evidence.** Your workspace's own AI model can leave a note for the reviewer: whether the
  file seems to be what was asked, its period, and what seems to be missing. It is off until an administrator turns it
  on, decides nothing and never sends restricted documents. A model on your own network needs its address in
  `OPEN_COMPLIANCE_AI_PRIVATE_ENDPOINTS` ([guide](docs/ai-drafting.md#read-new-evidence)).
- **Vendor signals over time.** A new breach notice, an expired website certificate, lost email protection or a missing
  `security.txt` or security page stands under **What changed** on the vendor and in its owner's My work. A new breach
  notice is sent at once. What the last read left out is named.
- **Trust Center.** A new workspace's page starts closed until you choose **Publish Trust Center**. A document can have
  a last valid day: program managers are told 30 days before the proof of a "Compliant" framework ends, and after that
  day the page shows the framework by name only. Withdrawing such a document asks what visitors read from then on.
  An encrypted PDF, such as a report its auditor locked, can be shared on request after a confirmation. It cannot carry
  the line that names its requester.
- **Privacy approvals.** The person named as approver of an impact assessment, a transfer assessment or a decision that
  none is needed approves it from their own account. What was decided before stays in force meanwhile. An assessment
  that was already in review asks its approver once it is saved again. A workspace with one program manager can still
  decide alone, on the record.
- **Audit package.** The handoff package holds the vendors, incidents, changes and vulnerabilities selected for the
  audit. Packages exported earlier stay valid. A check shared with an auditor has a page of its own, laid out like
  yours. When you add checks to an existing engagement, the panel says that unredacted checks can show names and email
  addresses.
- **Two people, one record.** Forms for changes, vulnerabilities, assets, assessments, trainings, the risk method,
  processing activities, HIPAA answers, incident exercises and the Trust Center no longer save over a colleague's newer
  change. They keep what you typed and show both values.
- **PDFs in more scripts.** Japanese, Chinese, Korean, Arabic, Hebrew, Thai, Hindi, Armenian and Georgian print, in
  names too. The app names the characters a PDF still cannot show before the download, and refuses them in a document
  that is signed.
- People added by hand or by file can be corrected from the People list, and a policy link follows a changed email
  address. Several waiting policies come in one mail.
- While a workspace is being set up, Home leads with the next setup step. An administrator who came in with a link is
  asked to set a password, and Connectors lists the tools chosen in the setup first.
- Evidence requests say where the last submission stands, and a check linked to a control names a later, different
  result.
- The example workspace shows a questionnaire, a named Trust Center and failing Google Workspace tests.
- The command menu finds every section of Settings, the pages inside an area, access reviews and open tasks.
- Activity records changes to the program's scope, frameworks, people and access reviews. It also says whom and what
  each entry is about, and records control reviews, notification choices and each step of a task. Earlier entries keep
  their words.
- **Run again** on GitHub also reads the pull requests merged since the last collection, so change approvals move with
  it. It works with the schedule off too.
- When Snyk or Qualys rates a vulnerability differently from the recorded severity, the record shows both.
- An AI assistant can read an audit of any size, 50 records at a time, and the list of new hires.

**Fixed**

- *Approvals:* everyone who wrote part of a Statement of Applicability draft or an ISMS register is refused as its
  independent approver. A single-operator approval stays possible.
- *Restored copies:* until an administrator confirms a restored copy, it sends no AI drafts, contacts no vendor,
  approves no Trust Center request by itself and creates no workspace from a sign-up. Unsent invitations wait up to 24
  hours.
- *Connections:* removing a connection ends the passes read with it on every connector, and removing AWS also removes
  the accounts added beside it. A connection moved to another GitLab address needs that address's own token. An Okta key
  that cannot be used is refused when it is saved. When a result could not be saved, the source is read again within the
  hour. Closing a new GitHub App asks first until its private key is stored. A disconnected GitHub no longer shows an
  earlier pass when its results cannot be read.
- *Busy server:* the app says that the server is busy and to try again, instead of naming a source as unreadable. When
  an answer was lost it says "Not confirmed", because the change may have been saved. Trouble in one workspace no longer
  holds up the others. An access review keeps the reason you typed when a decision could not be saved.
- *Dates:* a policy's **Effective from** and the dates on Home and My work no longer move by a day around midnight. A
  monthly task due at the end of the month returns to its day after a shorter month. An audit request cannot ask for
  something by a date that has passed.
- *Notices:* a check that could not be decided is no longer announced as failed. A notice about a record the member can
  no longer open does not name it, and a late digest counts only what was due.
- *Audits:* an engagement opens for a custom role that manages the program without contributing. A revision shared with
  an auditor no longer reads "Overdue" by today's date. A message sent twice is stored once. A new plan no longer starts
  late. The person who prepared an answer may send it when nobody else can, and a reviewer can get a new sign-in link.
- *Asking first:* withdrawing an audit request and completing a management review ask before they happen.
- *Lists:* the offboarding list and its export hold every leaver, Vulnerabilities keeps its columns for people who can
  change an owner, and an overdue security objective says so. A requirement that waits only for a policy says "Policy
  not in force".
- *Members:* somebody a directory added and nobody invited reads "Not signed in yet" instead of "Invitation expired".
- *Leavers:* undoing a departure says when the app membership stays closed, and waiting policies keep their due date.
  Somebody added again with the same email address counts as the same person in an access review. A removal of access
  can no longer be dated before the person's known first day, and the form points out a leaving day before it.
- *File sizes:* the cells of a questionnaire or framework workbook may hold 64 MiB of text together, and the files of a
  staged migration archive at least 256 MiB. A larger file is refused.
- The CSV export of the record of processing activities writes every cell as text, as the other CSV exports do. Files
  that were kept before stay as they are.
- *Vendor questionnaire:* **None currently held** clears the other certifications. An older answer that held both reads
  as unanswered.
- *HIPAA:* when two people add the same threat to the risk register, the first linked risk stays linked and the second
  person is told.
- *Retention:* the scheduled job no longer keeps a server with a long history busy without end. It deletes in steps, so
  a first run keeps its progress when the server restarts.
- *Trainings:* a person whose earlier certificate had lapsed gets a new training's full time. A lapsed completion can be
  withdrawn.
- *Registers:* an exported ISMS register says when a later approval replaced it or its records changed since.
- *AI assistants:* one that did not get the answer to a refresh can ask again within a minute. A refresh token used
  longer ago ends the connection, and the member connects the assistant again.
- *Cloud installs:* an update removes the images that earlier updates replaced, except the last one. One that checks who
  built the image takes its backup before it downloads the new image.
- *Downloads:* files stay available while Safari asks whether to allow them.
- *Trust Center:* public mail services such as gmail.com can no longer be added to **Approve on arrival**. One saved
  before keeps working and is marked.
- *Activity:* a record the server cannot read is marked as unreadable instead of closing the whole page.
- *Phones, keyboard and screen readers:* lists and records stay readable with text at 200%, the focus is no longer lost
  after saving, and a screen reader hears column names. Chips, tabs, menus and switches keep their place, and fields say
  so while their choices are still loading.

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
