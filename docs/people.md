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
- **Access ended** lists accounts the system reports as blocked, and accounts a complete read no longer finds. The date is that of the first read that saw it, so access may have ended up to a day earlier. A failed read never closes an account.

An erased person's closed accounts are deleted from the list. An account the system still lists stays until it is closed there or the system is disconnected, and longer while a legal hold covers the person.

### Who had access in a past month

To see who was an administrator in May, choose that month instead of **Now**, and **High access**. The list shows what each system said about its accounts then. An account whose roles, name or login changed in the month has one entry for each, under the name it had then. **History** in an account's side panel shows all its entries.

- **From when on.** The history starts with the last complete read before the update that added it. No earlier month can be chosen, and a system connected later is known from its own first read.
- **What a date means.** The systems are read once a day, so a change lies between two reads, and the panel gives both. An entry says what the reads found, not what was true between them.
- **Missing reads.** When a system was not read for more than 36 hours, the page names the system and the dates. A month begins with what the last read before it found. Accounts that a system's reads no longer cover, such as those of an AWS account taken out of the connection, are named as not read any more, never as closed.
- **After a new connection.** What an earlier connection read stays in the history, also when the system is no longer connected.
- **How long.** An entry is kept for three years after the last read that found it. An open legal hold on people's records keeps all of them.
- **Erased people.** Their name, login and roles go from every earlier entry of their accounts at once, also under an older name, and from the present one when the account changes or goes from the list. How far the access reached and when stays, as **Erased person**, so the count of people with high access in a month still holds.

Months are counted in UTC, and a person's name is the one in People today.

## Follow new hires

**New hires** gives everyone who starts one checklist. People who already worked for you when the source was first read are not listed. Use **Add new hire** for someone your source does not list.

Four steps are read from your records: policies acknowledged, trainings completed, background screening, and a device that meets your security settings. Under **Onboarding steps** you choose which of them are tracked and add your own, each with an owner and a due date counted from the start date. The owner finds an open step in **My work**. Nobody marks their own step done.

**Not a new hire** takes someone off the list, with a reason. **Export CSV** downloads the list.

## Record that someone left

A departure comes from your source of people, or from **Mark left** in the menu of the person's own page or of their row under **Groups & exclusions**. When a first day is on record, a leaving day before it is pointed out, since somebody may withdraw before they start. When the person is also a member of the app, the form offers to close that membership, and the box is ticked. The last administrator, the SAML recovery account and your own membership stay open, and the form says so.

**Leavers** then lists what must end:

- each connected system with a leaver check. A complete run that finds no active account proves the removal;
- each system you track by hand, and each shared account whose password must change. A program manager other than the leaver confirms it, with the day and, where required, a reference;
- each recorded vendor you put on this person's list;
- the checklist items you added, such as a returned laptop;
- the service accounts the person answered for, until each is revoked, expires or is handed to someone else.

**Confirm removals** in the leaver's side panel confirms several systems at once, with one day and one reference. Choose the systems in the form; none is chosen for you. Each keeps its own confirmation, so a wrong one is withdrawn alone. To attach a file as proof, confirm that system from its own menu.

**Add vendors** in the same panel offers the vendors from your register that the list does not name yet, so you need not type them again. Choose those where this person had an account. Each joins this person's list only and is confirmed like a system you track by hand. A vendor whose connector already checks leavers is not offered, nor one that ended before the person's last day. **Take off this list** in a vendor's menu removes one added by mistake; withdraw its confirmation first. **Vendor history** in the panel keeps who added or took off which vendor, and when.

**Offboarding settings** (named **Systems & deadline** until you add a checklist item) holds the systems, the items and the deadline for removing access. A removal after the deadline stays recorded as late. When a system's leaver test runs for the first time, after a new connection or an update that adds the test, the system appears on every departure recorded before, also one that read **Nothing to check**. It counts as late when that first run comes after the deadline, and as overdue until a complete run finds no active account or you confirm the removal. The one exception: a departure that was already finished stays as it was while that first run and every later one that names the person find the account closed. A removal cannot be dated before a known first day. A leaver no system or item applies to reads **Nothing to check**, never as removed on time.

If the departure was a mistake, use **Undo departure** on the person's page or in the leaver's side panel. It also opens the app membership that closed with the departure, unless something else ended it. [When somebody leaves](sign-in-and-access.md#when-somebody-leaves) lists what comes back and what does not.

## Assign trainings

**Trainings → New training** takes text, a video, a link or a file. **Built-in trainings** has ready lessons in English and Turkish that you can adapt. Set the days to complete it and whether it repeats, then assign it to everyone, a group or single people. They complete it in **My work**. You can also record a completion with its date and proof.

**Groups & exclusions** keeps the groups you assign to, and the people left out of policies and trainings with the reason.

To check the accounts people hold in each system, start an [access review](access-reviews.md).
