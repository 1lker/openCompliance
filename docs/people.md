# People, onboarding and offboarding

**People** holds everyone who works for you, with the policies and trainings each still owes, their devices and their manager. People who manage the program can open it.

## Choose where people come from

Open **People → Source** and choose **Choose a source**. People come from Google Workspace, Okta, Microsoft Entra ID or your connected HR systems, one source at a time. The connectors need no extra permission for it. An identity provider is read when you choose it, every 24 hours and with **Read now**.

No source? Tests about people, such as "accounts of people who left are suspended", then have no list to compare with. When you keep the list by hand, choose **Confirm this list** on the same page and write why it is complete. The tests judge by the list as it stands while the confirmation holds, at most 90 days, and each check shows who confirmed it, when and why. A new confirmation or **Withdraw** ends the one before; all of them stay listed, and an auditor sees them on the checks shared with them.

Suspended and deleted accounts wait under **To confirm** until someone answers whether the person left. Guests and shared addresses are left out, and you can correct that. [People from an identity provider](connectors/people-joins-setup.md#people-from-an-identity-provider) explains each answer.

You can also use **Add person**, or **Import from CSV** in the page's menu on a computer or tablet. An import matches people by work email and only adds: see [Add records from a CSV file](migrations.md#add-records-from-a-csv-file).

A person's side panel has **Open full record**: what they still owe, and their accounts, also after they left. An account shows as its connected system listed it at the last daily read, with its role and MFA, and with the decision of the newest access review of that system. Accounts that only a review lists, such as those of a pasted list, are there too. Only an account a system lists as open counts as open; one that only a review knows is counted apart. When a removal was recorded but the system still listed the account at its last read, the page gives both dates. When a system could not be read, the page names it.

## See every account in one list

**People > Accounts** lists the accounts people hold in your connected systems: whose each one is, its role, whether two-factor sign-in (MFA) is on, and when its access ended. It covers the systems an access review can read ([Access reviews](access-reviews.md)). Open Compliance reads them once a day; when a read fails, the page says which system it was and it is tried again within the hour.

- **Whose it is.** An account belongs to a person by the workspace member it is linked to or by its email. When it matches nobody, or more than one person, the page says so and does not guess.
- **What a system does not say.** A second factor or a role that a system does not report shows as unknown. **High access** appears only for roles whose reach the system itself documents, never because of a name such as "admin".
- **Person left** marks an account that is still open for someone who left.
- **Access ended** lists accounts the system reports as blocked, and accounts a complete read no longer finds, unless the list cannot show every role (**No longer listed**, below). The date is that of the first read that saw it, so access may have ended up to a day earlier. A failed read never closes an account.

**Google Cloud and Azure** list the people who hold a role there, with the access the connectors already have:

- **Google Cloud** reads the allow policies of the connected projects and, when an organization is connected, of the organization and the folders above them. It does not read roles granted on one resource, such as a bucket. When you connect single projects, roles granted on a folder or the organization above them are not read either. Neither are projects and folders you [left out](connectors/google-cloud-setup.md#leave-out-projects-or-folders). A group or domain is one line, such as `group:platform@example.com`, because the policy does not name its members. Somebody who signs in through a workforce pool is listed with the pool, such as `staff/jo`. A role with a condition is listed even when its condition has expired. Access that is open to everyone (`allUsers` or `allAuthenticatedUsers`) is no account and is not listed.
- **Azure** reads the role assignments of the connected subscriptions, also those on a resource group or one resource. Roles that are only eligible in Privileged Identity Management are not read. When Microsoft Entra ID is connected for the same tenant, a group's members are listed one by one. Otherwise the group is one line with its object ID, and so is a group of another directory, such as a reseller's administrators. Names come from Microsoft Graph with the `User.Read.All` permission of the Azure connector; without it the list cannot be read.
- **MFA** is unknown for both. For Azure it is taken from the same account in Microsoft Entra ID when that is connected and was read less than seven days ago.
- **No longer listed** marks an account that is missing from a list that cannot show every role: it names a group whose members are unknown, it reads single Google Cloud projects without the folders and organization above them, or projects or folders were left out of the organization. The person may still have access, so the account stays with the open ones and does not count under **Access ended**. Check it in the system itself. When no open account of a person is known but such a group exists, their full record says that the group may give access.

Service accounts and app registrations are not listed. When nobody else holds a role, the list of that system is empty, and an access review of that system alone does not start.

An erased person's closed accounts are deleted from the list. An account the system still lists stays until it is closed there or the system is disconnected, one that shows as **No longer listed** until a later read shows that its access ended, and longer while a legal hold covers the person. When somebody else has the same email address, only accounts known to have closed before that person's first day go. The others stay, and the privacy request lists them under **Accounts kept** so that you can decide. So does an earlier name of an account that was away for a while before it was theirs. Once one has closed, or only the history of accounts still names it, an administrator can remove it there.

### Who had access in a past month

To see who was an administrator in May, choose that month instead of **Now**, and **High access**. The list shows what each system said about its accounts then. An account whose roles, name or login changed in the month has one entry for each, under the name it had then. **History** in an account's side panel shows all its entries.

- **From when on.** The history starts with the last complete read before the update that added it. No earlier month can be chosen, and a system connected later is known from its own first read. So is an AWS account added to the connection later, and the page names it with that date.
- **Whose account.** An email address can pass to somebody else. An account is shown as the person's who worked here when it was seen, by their first and last day in **People**. When that fits several people, or a first day is not recorded, the page says that several people match.
- **What a date means.** The systems are read once a day, so a change lies between two reads, and the panel gives both. An entry says what the reads found, not what was true between them.
- **Missing reads.** When a system was not read for more than 36 hours, the page names the system and the dates. A month begins with what the last read before it found. Accounts that a system's reads no longer cover, such as those of an AWS account taken out of the connection, are named as not read any more, never as closed. An account that shows as **No longer listed** is named too, until a later read shows that its access ended.
- **After a new connection.** What an earlier connection read stays in the history, also when the system is no longer connected.
- **How long.** An entry is kept for three years after the last read that found it. An open legal hold on people's records keeps all of them.
- **Erased people.** Their name, login and roles go from every earlier entry of their accounts at once, also under an older or a newer name, up to an entry that is or may be somebody else's, and from the present one when the account changes or goes from the list. How far the access reached and when stays, as **Erased person**, so the count of people with high access in a month still holds.

Months are counted in UTC, and a person's name is the one in People today.

## Check people's devices

**People → Devices** lists the devices of your connected device managers, with the person each belongs to by work email. It shows disk encryption, screen lock, firewall and antivirus, as far as the device manager reports them:

| Device manager | Besides disk encryption |
| --- | --- |
| [Microsoft Intune](microsoft-intune-setup.md) | Screen lock, firewall and antivirus on Windows; screen lock and firewall on Macs; screen lock on phones and tablets |
| [Jamf Pro](jamf-pro-setup.md) | Firewall and antivirus |
| [Kandji](kandji-setup.md) | Firewall on Macs, with one more optional permission |
| [JumpCloud](connectors/jumpcloud-setup.md) | Firewall on Macs, firewall and antivirus on Windows, with System Insights |
| [Fleet](connectors/fleet-setup.md) | Nothing more |

Each device has a standing:

- **Needs attention**: a setting is not as required.
- **Meets checks**: everything the device manager can report for this kind of device is as required. A setting it cannot report is not judged and reads as unknown.
- **Partly reported**: what is reported is as required, but a setting the device manager could report is missing.
- **Nothing reported**: no setting is known, or the last read did not reach every device.

Open a device to see why a setting is unknown. The list itself is not a test: the results of the device managers' own checks are under **Evidence → Tests**.

### Without a device manager

Under **Stated by people themselves** on the same tab, **Ask people** asks everyone with an account here and no computer in a connected device manager about their own computer: disk encryption, screen lock, automatic updates and malware protection. Outside auditors and testers are not asked. Each person finds the request in **My work**, has 14 days to answer from the day they can first be asked, and is asked again every 90 days, from 14 days before the date. The 14 days start anew for somebody who comes back, whose exclusion ends, or whose device manager is disconnected.

- The answers are the person's own word. They change no test result, no device count and no onboarding step, and the list shows them apart from the devices.
- Only the person and those who manage the program see them, never an auditor. Earlier answers are kept and stand folded under the current ones; the latest 50 are shown.
- Someone whose computer appears in a device manager is no longer asked. A device manager whose connection no longer works still counts, with the computers it last reported, until you disconnect it. So does one whose latest read failed or stopped halfway. The one exception is JumpCloud: when it refuses to list its computers (HTTP `403`), it counts as managing none.
- Answers older than 90 days read **Expired**. **Stop asking** ends the requests and keeps the answers. **Activity** records who started and who stopped asking.
- Erasing a person's details deletes their answers. A workspace export holds them.

## Follow new hires

**New hires** gives everyone who starts one checklist. People who already worked for you when the source was first read are not listed. Use **Add new hire** for someone your source does not list.

Four steps are read from your records: policies acknowledged, trainings completed, background screening, and a device with an encrypted disk. Under **Onboarding steps** you choose which of them are tracked and add your own, each with an owner and a due date counted from the start date. The owner finds an open step in **My work**. Nobody marks their own step done.

**Not a new hire** takes someone off the list, with a reason. **Download CSV** saves the list.

## Record that someone left

A departure comes from your source of people, or from **Mark left** in the menu of the person's panel, of their own page or of their row under **Groups & exclusions**. When a first day is on record, a leaving day before it is pointed out, since somebody may withdraw before they start. When the person is also a member of the app, the form offers to close that membership, and the box is ticked. The last administrator, the SAML recovery account and your own membership stay open, and the form says so.

**Leavers** then lists what must end:

- each connected system with a leaver check. A complete run that finds no active account proves the removal;
- each system you track by hand, and each shared account whose password must change. A program manager other than the leaver confirms it, with the day and, where required, a reference;
- each recorded vendor you put on this person's list;
- the checklist items you added, such as a returned laptop;
- the service accounts the person answered for, until each is revoked, expires or is handed to someone else.

**Confirm removals** in the leaver's side panel confirms several systems at once, with one day and one reference. Choose the systems in the form; none is chosen for you. Each keeps its own confirmation, so a wrong one is withdrawn alone. To attach a file as proof, confirm that system from its own menu.

**Add vendors** in the same panel offers the vendors from your register that the list does not name yet, so you need not type them again. Choose those where this person had an account. Each joins this person's list only and is confirmed like a system you track by hand. A vendor whose connector already checks leavers is not offered, nor one that ended before the person's last day. **Take off this list** in a vendor's menu removes one added by mistake; withdraw its confirmation first. **Vendor history** in the panel keeps who added or took off which vendor, and when.

**Offboarding settings** (named **Systems & deadline** until you add a checklist item) holds the systems, the items and the deadline for removing access. A removal after the deadline is recorded as late. Another deadline counts for people who left before, too: a longer one can turn a late removal into one in time. Activity keeps who changed it, from how many days to how many. When a system's leaver test runs for the first time, after a new connection or an update that adds the test, the system appears on every departure recorded before, also one that read **Nothing tracked**. It counts as late when that first run comes after the deadline, and as overdue until a complete run finds no active account or you confirm the removal. The one exception: a departure that was already finished stays as it was while that first run and every later one that names the person find the account closed. A removal cannot be dated before a known first day. A leaver no system or item applies to reads **Nothing tracked**, never as removed on time. The side panel still names the accounts to check on the person's own page.

A sync never reopens a leaver. When the connected HR system lists somebody who left as active, **People** says so and can list them, and their page names the systems that say so. When another HR system lists them as left, it says that they disagree. If the HR system states a first day after the last day, the page offers **Record return**: the person works here again since that day and the departure stays on record with its access removals. If that day is still ahead, the page names it and offers **Record return** once it has come. If it states none, it may only lag behind: record the return with the day you know, or use **Undo departure** when the departure was a mistake. An undone departure no longer counts in audits. Neither changes accounts in connected systems, and a recorded return leaves a closed app membership closed. Access removals that were overdue stay in **My work** after a return, because they were due while the person was away. An HR list read more than a week ago is too old to compare, and the list of leavers says so.

If the departure was a mistake, use **Undo departure** on the person's page or in the leaver's side panel. It also opens the app membership that closed with the departure, unless something else ended it. [When somebody leaves](sign-in-and-access.md#when-somebody-leaves) lists what comes back and what does not.

## Assign trainings

**Trainings → New training** takes text, a video, a link or a file. **Built-in trainings** has ready lessons in English and Turkish that you can adapt. Set the days to complete it and whether it repeats, then assign it to everyone, a group or single people. They complete it in **My work**. You can also record a completion with its date and proof.

Under **Questions** you can add up to 10 questions, each with one right answer. The training is then complete only when the person answers all of them right. They may try as often as they need, and see which answers were wrong but not which answer is right. Changed questions become a new version. Each completion names the version that was answered, also in a new hire's checklist and an audit's sample of new hires, and the training keeps every version with its date. Completions recorded before stay valid until the training repeats.

**Groups & exclusions** keeps the groups you assign to, and the people left out of policies and trainings with the reason.

To check the accounts people hold in each system, start an [access review](access-reviews.md).
