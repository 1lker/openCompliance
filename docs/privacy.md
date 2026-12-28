# Privacy

**Program → Privacy** has five tabs: **Data subject requests**, **Processing activities**, **DPIAs**, **Transfer assessments** and **Cookie consent**.

## Locate the records

Open **Processing activities** and identify which activities involve the requested data. Trace each activity to the relevant systems and recipients. Use this inventory to decide which teams need a task.

Each activity shows whether a data protection impact assessment is needed: **Not screened**, **No DPIA needed**, **DPIA required** or **DPIA completed**. Record the assessment on the activity, with its linked risks, mitigating measures, the data protection officer's advice and the approval decision. The **DPIAs** tab lists every assessment with its workflow status: **Draft**, **In review**, **Approved** or **Needs update**. Choose **New DPIA** to start one for an activity whose screening calls for it. Each save is a new version, and an activity has one DPIA. The activity shows an unfinished draft and continues it in the same form.

A transfer impact assessment for a recipient in another country is recorded on the vendor's record in **Vendors**, or with **New transfer assessment** on the **Transfer assessments** tab, which lists them all. It names the exporter, the importer, the destination country, the transfer mechanism and the supplementary measures. A reviewer sees only the assessments shared with them.

The person named as approver approves from their own account. Save a complete assessment as **In review** with an approver, or choose **Send for approval** on the activity, and it waits for them: they find it in the Inbox and in **My work**, read it and choose **Approve**. To disagree, they save a new version instead. Until they approve, the earlier decision stays in force. If the activity is screened again first, they can no longer approve it: the DPIA stays on the activity, to be updated and sent again. The same holds for a screening that finds no need for a DPIA and names an approver. In a workspace with one program manager, that person can approve their own assessment, and the record says so.

## Assign and track a request

A request arrives in one of two ways. Choose **Log request** for one that reached you by email or post. When a workspace administrator turns on **Privacy requests** in the [Trust Center](trust-center.md#accept-privacy-requests), visitors can submit one on the public page, and it lands here with its response deadline running.

1. In **Data subject requests**, open the request and check the rights requested, date received, owner and identity verification status.
2. Choose **Open full record**. Review the deadline and any verification pauses or extensions with the owner.
3. Assign each task to the person who can check the relevant system. Record what they checked and the result in the closure note.

## Review the outcome

Check open tasks, the recorded outcome and any recipient notices before closing the request. Keep personal data in the authorized systems and share only the evidence needed for review.

## Erase a person's details

On an erasure request, use **Execute evidence erasure** for each record that names the person. The server refuses a record under a legal hold, or one that open work still needs, until you write down the legal basis for keeping it. Each erased record leaves a tombstone: the record's ID, when it was deleted and a digest, without the content. **Accounts kept** lists accounts that stayed because somebody else has the same email address; look at each one and close it in its system if it was the erased person's. Each entry of an account's history stands on its own, with its login, email address and days, because the app does not guess whether two of them had the same holder. What is somebody else's alone, by a link to their member or by their address and dates, is not listed. Once the account has closed there, or once only its history names it, an administrator can choose **Remove account**, or **Remove entries** and tick the ones that were the erased person's. The name, login and roles of exactly those leave People and the history of accounts for good, unless a legal hold covers the account. If one shows as **No longer listed**, nobody knows whether the account has closed: check the system first. Activity records that it was removed in that state. Do this before the request is anonymised, because the list is empty afterwards. **Settings → Evidence retention** deletes the same kinds of records by age, once an administrator sets a period. No period is set at first. People without an account and the administrators of Okta and Microsoft Entra ID are never deleted by age, only when you erase them.

| Record | What goes | What stays, and why |
| --- | --- | --- |
| Former member | Name and email on the member profile, the name, email and department in their entry in **People**, what they stated about their own computer, their name in Activity's rename and correction events and in the request that added them, and in notices about their departure and first weeks. Passwords, passkeys, sessions, invitations and the inbox go earlier, when the membership ends. | The member ID on decisions, approvals and Activity events. An auditor needs to see that the same person approved, reviewed or acknowledged something. Avoid names in member IDs when you choose them. Results of the GitLab emergency change test collected before the update that stopped keeping it also hold the email of the member who recorded an approval, until you erase those results. A legal hold on an older GitLab approval that still holds their email blocks the erasure of the member. A people source that still lists them as working here can add them again as a new person, so remove them there first. For somebody HiBob listed, their HiBob ID, so that they do not come back once HiBob no longer shows them, and their HiBob ID, work email, status and dates in the recorded results of earlier runs, which exports contain ([HiBob](connectors/hibob-setup.md#a-record-that-was-deleted-in-hibob)). |
| Person in **People** who left and never had an account, or whose details an earlier erasure left there | Name, email, department and a reference somebody typed for them, the old and new details in Activity's correction events, the technical copies of replies kept for repeated calls, their name in notices about their departure and first weeks, and their account in the source of people as soon as that source no longer lists it and no legal hold is open | The entry under a number, because policy rounds, trainings and departures refer to it. A source of people that still lists them as working here can add them again as a new person, so remove them there first. For somebody HiBob listed, their HiBob ID, so that they do not come back once HiBob no longer shows them, and their HiBob ID, work email, status and dates in the recorded results of earlier runs, which exports contain ([HiBob](connectors/hibob-setup.md#a-record-that-was-deleted-in-hibob)). |
| Vendor contact, imported screening or training file, HR roster, Google Workspace, Okta or Microsoft Entra ID administrator, account in **Assets**, code host identity | The whole record | A roster or an account comes back with the next read while its source still lists the person. Remove the person there first. For HiBob, the ID of everybody on the roster who left or whom HiBob no longer shows, so that they do not come back, and everybody's ID, work email, status and dates in the recorded results of earlier runs, which exports contain ([HiBob](connectors/hibob-setup.md#a-record-that-was-deleted-in-hibob)). |
| Uploaded document version | The file, its name and its redacted copies, except a copy an open audit engagement uses | The document's title and the version's date, so that a control still shows that evidence existed |
| Check result | The observations and the recorded payload | The date, the test and the result |
| Activity event | The event | Nothing but the tombstone |
| The person who made the request | Name and contact details, with **Anonymize request** after the request is closed | The request, its dates and its outcome, which prove that you answered in time |
| Security questionnaire from the Trust Center | Name, email and the original file, with **Erase contact details** on a finished questionnaire. Declining an unfinished one deletes it. | The approved answers |
| Trust Center access request | Name, email, typed name, stated purpose, your team's note on a decline and the signed record, from every request of the same address, with **Erase contact details** under **Trust Center → Access requests**. Open access ends and waiting requests are declined first. | The organisation, the documents, the decisions and the downloads, and which version of the agreement was accepted and when. A new record of the acceptance, without the person, can be downloaded. |

Some records name people and have no erasure of their own, because changing them would change evidence:

- the name, email and typed name on a policy acknowledgement, and the accounts listed in an access review, with the mark that their person had left and the last day, as each decision kept them;
- signed documents and their signatures;
- what an audit engagement froze when its scope was released, and exported packages;
- text that people typed themselves, such as comments, notes, incident timelines and meeting attendees. Edit or delete these where the screen allows it.

Record why you keep them in the request's closure note.

An account that is gone from the source of people and belongs to nobody in **People** keeps its name, email, department and title until you change or remove that source.

A legal hold on every people record also stops the erasure of a Trust Center requester. Files they downloaded before keep their email at the foot of each page. An address you typed in the list that skips the agreement stays until you remove it there.

A subscriber to Trust Center updates leaves with the link in every email, which deletes the address. An address that was never confirmed is deleted 24 hours after its confirmation email was sent, or after the request when the email could not be sent. Inbox items and the updates mailed in summaries stay until you choose a period for **Notices** on **Settings > Evidence retention**. The delivery log stays either way, because it shows which reminders were sent. A notice that an offboarding or a new hire step is overdue stays after an erasure too, with the entry's number or member ID instead of the name. The stored copies of summary emails list overdue leavers and new hires by name only, so an erasure replaces all of those lines in the workspace with a general one, such as "Offboarding is overdue".

The files of an erased record are removed from the evidence folder right after the erasure, unless another record uses the same file. If the server stops before that, or the folder refuses the removal, the server tries again every ten minutes and names the file in its log until it is gone.

A [backup](workspace-recovery.md) still holds what was erased after it was taken. Keep backups only as long as you need them, and repeat the erasure if you restore one.

## Publish a cookie banner

On **Cookie consent**, enter your website's HTTPS origin, choose the optional cookie categories and write the banner text in one or more languages. Visitors see their browser's language when it is one of them, and the first language otherwise. Place the script the page gives you in your site's header, and keep optional services off until the visitor accepts their category.

The script also reports the names of the cookies it sees on each page, never their values, so you can check the list against your categories. Each visitor's choice is kept as a consent record with the banner version it answered. These records stay until you choose a period for **Cookie consent records** on **Settings > Evidence retention**; older ones are then deleted, and a legal hold does not cover them. A choice the server cannot take at once, for example because very many arrived in one minute, is kept in the visitor's browser and sent again while they stay on your website or when they return. If they do neither, that choice has no record.
