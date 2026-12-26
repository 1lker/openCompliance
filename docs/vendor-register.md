# Vendor register

Operators keep the organization's vendors under **Vendors**: what each vendor does, what data it receives, its processing role, owner, country, contacts, inherent and residual risk, contract and data processing agreement, tier, approval, reviews and offboarding. Every change adds a revision; earlier revisions stay readable in the record's **History** tab.

## Contacts and risk in the API

Create and edit requests accept an ordered `contacts` array of up to 50 entries. Each needs a name and at least one of email or phone. Name and optional role each allow 160 characters on one line. Email allows 254 characters. Phone allows 40 characters with at least three digits, an optional leading plus, spaces, parentheses, dots and hyphens. Blank role, email and phone values become null. At most one entry may have `primary: true`. It defaults to false.

Omit `contacts` or send null to keep the list on edit. An array replaces it, and `[]` clears the current list. Internal operators can read contacts in the app or through an MCP connection with **Manage additional registers**. That grant also enables the contacts field on vendor creation and edits. External reviewers, delegated REST calls and narrower MCP grants receive an empty array.

A revision stores only ordered references. Each distinct normalized contact for that vendor is a separate `people_records` record. Reusing an identical entry preserves its ID. Omit the response-only `recordId` when sending contacts back.

### Contact retention

A current contact on an open vendor has no retention deadline. The people records clock starts when the contact leaves the list or the vendor is offboarded. Later edits do not restart it. Re-adding the same contact or reopening a vendor with that contact cancels the deadline. Changing the rule recalculates deadlines from the original removal or offboarding time.

Removing an entry from the current list leaves earlier references in history. Changing the people records rule or executing erasure requires privacy and workspace administration permissions. To erase a person's details, include each applicable `recordId` from current and historical contacts in the erasure request, including entries with changed details or at other vendors. The ID has the form `vendor_contact:<id>`. A legal hold can protect that record. Erasure or expiry under the workspace retention rule removes the referenced contact from every revision, even after offboarding, without reopening the vendor. Other contacts and the revision history remain.

### Risk levels

The optional `risk` object records the operator's assessment before and after controls. For example, `{"risk":{"inherent":"high","residual":"medium"}}` uses the risk register's ordered levels `low`, `medium`, `high`. A residual level requires an inherent level and cannot exceed it. Neither level changes the computed vendor tier, public signals or review dates. Omitted levels preserve the saved values on edit. Send null for an individual level to clear it, or clear both together. New vendors start with no contacts and both levels null unless supplied. When present, the response risk object contains both keys.

## Lifecycle

| Status | Reached by | Meaning |
| --- | --- | --- |
| Proposed | Adding a vendor | Recorded, not yet approved. It has no review date and never needs attention. |
| Approved | **Approve** | An operator approved the vendor. The approval records the approver, the date and any conditions. |
| In use | **Mark in use** | The vendor is used. Only an approved vendor can be marked in use. |
| Ended | **Offboard** | The relationship ended. The record keeps the end date and whether the vendor returned or deleted the data. An ended vendor cannot change; its reviews and history stay. |

A vendor that receives personal data or special category data can only be approved, or stay approved or in use, with a data processing agreement reference or a recorded reason why there is none (GDPR Art. 28(3)). The server refuses the change with `dpa_reference_required` otherwise, and the database enforces the same rule.

Every write carries the revision it was based on. A write based on an older revision is refused with `409 revision_changed` and changes nothing. A write repeated with the same request ID and the same content returns the first result; the same request ID with different content is refused with `409 request_id_reused`.

## Tiering

The tier rule is the data file [`apps/api/vendor-tiering/tiering.json`](../apps/api/vendor-tiering/tiering.json). The server validates it at startup and refuses to start when it is invalid. A vendor's tier is the highest tier among the data it receives and the answers to the tier questions. Answering the questions sets the tier and the date it was assessed.

| Input | Answer | Tier | Source |
| --- | --- | --- | --- |
| Data shared | None | Low | GDPR Art. 28; ISO/IEC 27001:2022 A.5.19 |
| Data shared | Internal | Medium | |
| Data shared | Personal | High | |
| Data shared | Special category | High | |
| Does the vendor get access to your systems or networks? | No / Yes | Low / Medium | ISO/IEC 27001:2022 A.5.19, A.5.20; SOC 2 CC9.2 |
| Would an outage of the vendor stop a service in program scope? | No / Yes | Low / Medium | ISO/IEC 27001:2022 A.5.21, A.5.22; SOC 2 CC9.2 |

| Tier | Review interval | A review must examine one of | Source |
| --- | --- | --- | --- |
| High | Yearly | An assurance report or a certificate | Interval: the supplier-security starter control. Contents: GDPR Art. 28(1), 28(3)(h); ISO/IEC 27001:2022 A.5.22 |
| Medium | Yearly | An assurance report, a questionnaire or a certificate | Interval: the supplier-security starter control. Contents: ISO/IEC 27001:2022 A.5.22; SOC 2 CC9.2 |
| Low | Yearly | Nothing required | ISO/IEC 27001:2022 A.5.19 |

These questions, tiers, intervals and required contents are proposed defaults awaiting a product owner decision. Change them by editing the data file; each entry names its source.

## Starter catalog

The starter vendor catalog is the data file [`apps/api/vendor-catalog/vendor-catalog.json`](../apps/api/vendor-catalog/vendor-catalog.json), served at `GET /api/vendors/catalog` to the members who create and edit vendors (program management; see [permissions](permissions.md)). Each entry carries vendor-stated links, legal entities, hosting options, and certifications marked `stated_by_vendor` with their source link and read date, with no pre-filled data-shared, processing-role, or tiering answers. The server validates the file at startup against the register's length limits, categories, URLs, and unique IDs, and refuses to start when it is invalid. Self-hosters can add, remove, or update entries by editing that JSON file and rebuilding the API binary.

## Vendor suggestions

**Vendors** > **Suggested** lists vendors your organization seems to use that the register does not hold. It shows to the members who add vendors. Suggestions come from:

- the services connected under **Connectors**,
- the services your email domains let send email, read from the last SPF record the email domain checks could read,
- the apps in Okta or Microsoft Entra ID, only where you granted the optional read permission: `okta.apps.read` ([Okta](connectors/okta-setup.md#vendor-suggestions)) or `Application.Read.All` ([Microsoft Entra ID](connectors/microsoft-entra-id-setup.md#vendor-suggestions)). Neither is asked for by default and nothing else uses them.
- the apps people sign in to with Google, only once an administrator turned on [**Vendor suggestions**](connectors/google-workspace-setup.md#vendor-suggestions) on the **Google Workspace** page, which needs one more read permission.

An app is matched to the starter catalog by its name. One the catalog does not know is suggested under its own name, unless your organization set it up by hand or it was seen through Google, where anyone can name an app: such an app is not stored. One the catalog does know is stored under the catalog's name in these two cases, without what else its name says.

A suggestion never becomes a vendor by itself. **Add** opens the vendor form with what the catalog knows; nothing is recorded until you save it. **Dismiss** takes the suggestion off the list for the whole workspace, also when its source is read again, until someone chooses **Restore** under the dismissed vendors. A vendor that is in the register, also one that ended, is not suggested. No list says who uses a service. Disconnecting Okta, Microsoft Entra ID or Google Workspace deletes the app names read from it.

The routes are `GET /api/vendors/suggestions`, `POST /api/vendors/suggestions/dismiss` and `POST /api/vendors/suggestions/restore`. `POST /api/vendors` takes an optional `suggestionKey`, which settles the suggestion a vendor is added from.

## Reviews and findings

A review records the date, the decision (continue, continue with conditions, or end the relationship), notes, and the exact evidence document versions it examined: an assurance report, a questionnaire, and a certificate with its name, expiry date and document version. A review cannot be dated in the future (`review_date_in_future`), and it must examine what the vendor's tier requires (`review_evidence_required`). Only a document version counts: a certificate typed without its document is kept as a note and does not meet the tier. Findings from a review can link to a risk in the risk register; the risk lists the vendor findings that link to it.

An operator can open a remediation item from a finding (`POST /api/remediations` with `sourceKind` `vendor_finding`). It is the same remediation task as for a failed check, with an operator owner, a severity and a due date counted from the review date by the severity's default (`remediation_tasks::constants`); another date needs a reason. The finding shows its item, and the item names its vendor, review and finding. No check run can prove such a fix, so the item closes only when an operator records the decision with a note (`POST /api/remediations/{id}/close`); a closed item stays closed and the finding opens no second one (the database allows one item per finding, ever). An open item can take a new owner through the same route; its severity and due date stay as recorded, and it shows **Needs a new owner** when its owner left. Open items appear in the remediation list, **Needs attention**, the owner's **My work** and the digest through the same queries as every other remediation task; Needs attention and My work open the vendor at the item. A reviewer sees a finding's item only on a vendor they can read.

Review dates start at approval. Approval sets the next review to the tier's interval after the later of the approval date and the last review, and each later review moves it to the interval after that review. A tier change after approval, from new answers or from a change of the data shared, moves it to the interval after the day of the change. Other changes keep it. A proposed vendor has no next review, is never overdue and never appears in Needs attention or My work; an ended vendor has none either. A vendor is **overdue** from the day after its next review date, measured against the database clock in UTC.

The shipped review questionnaire lives in [`apps/api/vendor-review-questions/questions.json`](../apps/api/vendor-review-questions/questions.json) and is served per vendor at `GET /api/vendors/{id}/review-questions` for the vendor's stored tier. A condition on the data shared or a tier answer is settled by what the vendor stores. A condition on an earlier answer is settled only by `?answers=QUESTION_ID:VALUE,...`; without that answer the question stays in the list and its `conditionalOn` says what it waits for. A vendor with no tier yet is refused with `409 tier_required`. Required review evidence still comes only from `tiering.json`: a High-tier review still requires an assurance report or a certificate. The server validates the question file at startup against the shipped starter control library and `tiering.json` and refuses to start if a tier, starter control ID, or condition reference is invalid; a self-hoster can customize the questions by editing `apps/api/vendor-review-questions/questions.json` while keeping valid tier IDs, starter control IDs, and condition references (`dataShared`, `tierAnswers.<id>`, or an earlier question `answers.<id>`) and rebuilding the API.

## Due soon and expiring

The workspace's **Due soon** days (see [My work](self-hosting.md#my-work)) also set when a vendor review is **due soon** and when a certificate is **expiring**. A certificate is **expired** after its expiry date. Without them, nothing is due soon or expiring; overdue reviews and expired certificates are still shown.

Overdue and due-soon vendor reviews and expiring and expired certificates of approved and in-use vendors appear in **Needs attention** on **Home** and in the vendor owner's **My work**, which the daily digest reads. When the owner left or cannot open the vendor, they are in every program manager's **My work** instead. The rule is defined once on the server (`vendors::attention`).

## Subprocessors

The **Subprocessors** tab lists exactly the vendors in use whose processing role is subprocessor.

## Public signals

The **Public signals** tab, shown to those who manage vendors, lists up to five domains of a vendor and what anyone can read about each from outside, without asking the vendor. Adding a domain reads it at once; **Read again** reads every domain whose last read is older than a minute. Each domain shows:

- **Email protection**: the SPF and DMARC tests of Email domains (SPF record published, SPF fails unapproved senders, DMARC record published, DMARC policy set to reject), read and worded the same way. DKIM is left out, because its keys sit under selectors only the domain's owner knows.
- **TLS**: whether the website on port 443 serves TLS 1.2 or 1.3 with a certificate a public authority issued for the domain, and when that certificate expires.
- **security.txt**: whether `/.well-known/security.txt` is published with a contact and an expiry date that has not passed, and the contacts it lists. A contact with hidden or control characters is not shown, and a file with no other contact is not met.
- **Website references** include security, subprocessor and data processing agreement links and mentions of known certifications or reports. A read starts at the domain's HTTPS homepage and follows up to two linked sections for security and legal information. Each reference keeps its source page and the domain read time. Only static HTML is read. Missing references can reflect an unavailable page, a separate provider's domain or content that needs JavaScript.

- **Public breach notices**: the breaches that [Have I Been Pwned](https://haveibeenpwned.com/) lists for the domain, each with the breach date, the number of accounts and the kinds of data it names, and whether the catalogue verified it. The read is one request to its public breach catalogue, which needs no credentials and is licensed CC BY 4.0, so the tab names and links the source. Only the domain name is sent. A breach of the vendor that the catalogue does not list under this domain does not appear, so an empty list is not an assurance. Notices are not counted among the signals and never change the tier or the review decision. Set `OPEN_COMPLIANCE_VENDOR_BREACH_NOTICES=off` on the server to never ask the catalogue; later reads then say the catalogue was not read, or keep the notices read earlier with the date they were read. A read that cannot reach the catalogue does the same. An entry that cannot be read, such as one without a usable date, hides no other: the tab says how many there are, and such a breach is announced once it can be read. The server does not start with a value other than on or off.

### Reads on a schedule

The server reads every listed domain on its own, so nobody has to press **Read again**. `OPEN_COMPLIANCE_VENDOR_SIGNAL_READS` says how often: `daily` (the default), `weekly`, or `off` for a server on a closed network. The server does not start with another value. With `off`, the server reads only when a person adds a domain, presses **Read again** or **Check website**, or records a review: recording a review reads the listed domains again, whatever the setting says.

- **What is read.** The domains of every vendor that has not ended. A vendor without a listed domain gets the domain of its website listed once, when the host has a public name and only public addresses; the server's own address lookup decides that, and a host inside your network is never listed. When someone corrects the website, the domain the server listed gives way to the new one at the next scheduled look, unless a person listed domains as well; with `off`, the tab lists no domain then, and **Add domain** suggests the new one. A breach notice of the old domain that nobody has seen stays open. A website whose host is not public is looked up again after a day, and one without an address after an hour. A website address with a path can be a profile on someone else's site, so it counts only for a vendor from the catalog. The server does not list a removed domain again (removals from before the update that brought the schedule are known only for vendors with a recorded review that kept signals), and one that a person lists again starts without its old changes. The bundled example and demo workspaces and suspended workspaces are not read. A restored or drill copy that is still [paused](workspace-recovery.md) contacts nobody: the schedule stops, **Add domain**, **Read again** and **Check website** are refused, and a recorded review keeps the reads stored before.
- **Load.** New domains take a random moment within the day or week. The server looks for due domains every five minutes and reads at most 20, four at a time, so at most 5,760 a day; more than that are read in turn. Each workspace with due domains gets one read before any gets its next, so on a shared installation a large register does not hold up the others.
- **What leaves the server.** Requests to the vendor's own domain (HTTPS and public DNS), and the domain name to the breach catalogue unless that is off or the domain does not have a public address. Nothing about the workspace is sent.

**What changed** lists what a read found different, with the address it was read from and the date:

- a breach the catalogue did not list before;
- an expired website certificate, or a website that no longer serves TLS as it did;
- an SPF or DMARC test that passed and no longer does, also on a domain that already failed another;
- a `security.txt` that is gone, incomplete or expired;
- a security or trust page, from the vendor's details or linked on its website, that answers `404` or `410`. Only pages on the vendor's domain are looked at, and only by the schedule.

The first read of a signal sets what later reads are compared with and announces nothing. That includes the first read after the update that brought the schedule. A read that fails changes nothing: the signal says it could not be read, and is neither counted as fine nor as lost, and **What changed** adds that some signals were not read. That line also shows while breach notices are turned off. A security or trust page on the vendor's domain that did not say whether it is there, for example because it refused the server, is named with its address and tried again at the next scheduled read. An address with a query or a port is never requested, so it stays named. A `security.txt` whose only contact has hidden characters, and which never listed one that could be shown, is named as not compared. Except for a new breach and something past its expiry date, a loss counts only when a second read at least 12 hours later agrees; the schedule reads the domain again after a day for that.

The vendor's owner gets one message with everything that changed for their vendors, at most one a day, and an entry in **My work** at once. When the owner left or cannot manage vendors, program managers get both, also at most one message a day. A new breach notice does not wait for that day: it is sent at the server's next look, within minutes of the read that found it, together with whatever else was waiting for that owner, or for the program managers. That message counts as the day's message, so another change found after it waits up to a day. What is told at the same time reaches a program manager who also owns vendors as one message; changes found at different times can still be two messages in a day, one for their own vendors and one for those without an owner. **Mark as seen** clears the entry and keeps who saw it and when. A change also closes on its own once the signal is back. Certificates and reports recorded in a review have their own expiry reminders in **My work**.

On the review questionnaire, **Check website** adds or refreshes the vendor's website domain in Public signals. Suggestions appear only for applicable questions. Open the source and verify the service, dates and scope before confirming each answer. A confirmation goes into the normal draft and can be edited there. An existing URL or a selection of “None currently held” stays in place. Website references do not change the signal count or the review decision.

The vendor's trust or security page, from Details, is the fourth signal. The register row says how many of the four signals every listed domain meets ("2 of 4 signals"). These are facts with the time they were read, never a score or rating. A read uses public DNS and HTTPS. Website discovery stays on the vendor domain and its subdomains. For all requests, addresses that are not public are refused before any connection, redirects are followed only to other public HTTPS addresses, and no network is scanned. Only the latest read of each domain is kept. Reviewers, testers and participants never see the tab.

## DORA register of information

DORA (Regulation (EU) 2022/2554, Article 28(3)) asks financial entities to keep a register of their contracts with ICT service providers, in the tables of Implementing Regulation (EU) 2024/2956. When DORA is one of the workspace's active frameworks, members who manage vendors see:

- **Vendors > DORA register**: the financial entity and every vendor with an ICT contract, with the number of facts each still lacks, most first. Open a vendor to read which facts are missing, for the provider, each contract and each subcontractor. Approved vendors and vendors in use without such a contract are listed at the end, because some of them may provide ICT services too.
- **Companies and branches**, on the same tab, for a group. Add the other companies of the group and the branches in other countries; one workspace keeps them all. A company names its direct parent, which gives its place in the group. From then on each function names its company, and each contract who signed it and who uses it. A company or branch that another record names cannot be removed. A single company is asked for none of this.
- **Functions**, on the same tab: what the financial entity does and how critical each function is. A contract names the functions its services support, and they decide whether it supports a critical or important one. A function that a contract names cannot be removed, and its identifier (F1, F2) is never used again.
- **ICT contracts** and **ICT provider** on a vendor's Details tab. The provider's registered name is the vendor's legal entity.
- **ICT subcontractors**, there too once the vendor has an ICT contract: the companies behind a service that a critical or important function depends on. Each names the contracts and services it works under and whom it serves, the vendor, other subcontractors or several of them, which gives its rank in the supply chain. A subcontractor that another one serves cannot be removed. When a contract gets a new reference, its subcontractors follow.

Other workspaces see none of this. Turning DORA off hides the facts and keeps them.

A fact counts as missing when the official instructions make it mandatory for what is recorded. Notice periods, governing law, countries, data storage and processing, reliance, the assessment of the service and its subcontractors are asked for only when the contract supports a critical or important function. The register says what is missing, not whether an authority would accept it.

- An overarching contract and the contracts that belong to it state their cost once: on either level, or on both with the parts that differ.
- A company outside the EU needs an LEI. A EUID or another code is named as missing.
- A company has one row, found by its code, also when it is recorded for several vendors, as a subcontractor or as the ultimate parent of others. An ultimate parent needs its own name and country. Where the records of one company differ, or its contracts are in several currencies, the cell stays empty and the fact is named as missing.
- A vendor is a company of the group when its LEI is that of one. Its contracts can name the contracts with others that they rely on, and its first subcontractor outside the group is asked for whatever function the contract supports.
- The app keeps no passport or national identity number, because every saved version of a vendor's facts stays. Choose the type of number, and add the number to the downloaded files yourself.

**Download register** gives a ZIP with one CSV file for each official table, `missing-facts.csv` and a `README.txt`. The columns carry their official codes, as corrected on 19 September 2025. The files together hold at most 200,000 rows: a contract takes one for each combination of its functions, types of service and countries. A larger register is refused, never cut. Check then whether some contracts list more of them than they need.

| Tables | In the download |
|---|---|
| 01.01, 01.03, 02.01, 02.02, 03.01, 03.02, 04.01, 05.01, 06.01 | Filled from the register |
| 01.02 companies | The financial entity and the companies of its group. Total assets are asked for only in a group: a single company adds its own to the file |
| 02.03, 03.03 | Contracts with a vendor that is a company of the group: those recorded as linked, and those where it is a financial entity |
| 07.01 assessments | Contracts that support a critical or important function. A contract is assessed as a whole, so each of its services repeats the assessment |
| 05.02 supply chains | Direct providers (rank 1) and the subcontractors recorded for their contracts, one row for each company they serve. Rank 1 repeats the provider's own code as the recipient, because an authority refuses an empty key |
| 99.01 | Header only: the app does not hold these facts |

What it does not do:

- It does not build the file an authority takes, use its codes for the options or run its validation rules.
- It does not check that every company of the group is recorded. A removed company leaves the files without a deletion date, and nothing marks a provider that all operational activities are outsourced to.
- It does not check that every subcontractor is recorded, or a licensed activity against the official list.
- Whom a subcontractor serves holds for all of its contracts.
- A contract with several services has one set of facts for all of them, and each contract belongs to one vendor.

## Access

Operators of the workspace read and change vendors. A reviewer reads only the vendors selected in one of their audit engagements that is not revoked; any other vendor answers `404`, exactly like a missing one, and reviewers never change vendors. Each time a reviewer opens a vendor, a page of its history or a page of its comments, the read is recorded in Activity once for every open engagement of theirs that selects the vendor (`audit_vendor_read`, `audit_vendor_revisions_read`, `audit_vendor_comments_read`), naming the engagement and the vendor; reading the register list is not recorded. A reviewer reads the comments of a vendor their engagement selects, and only reads them: they take no part in a thread. Risk titles on findings are shown to operators only. A reviewer sees a document a review examined only while that document version is shared, and not withdrawn, in an open engagement they review; the others are left out and only counted (`documentsNotShared`). Testers and participants receive `403`. A vendor of another workspace answers exactly like a missing one (`404`). An audit engagement's selection can only name vendors of its own workspace.
