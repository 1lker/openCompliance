# Vulnerabilities

**Vulnerabilities** keeps every finding from scanners and penetration tests in one list, with an owner and a date to fix it by.

## Bring findings in

- **A connected scanner.** Each run of [Snyk](snyk-setup.md), [Qualys VMDR](qualys-vmdr-setup.md) and [Tenable VM](tenable-vm-setup.md) adds its open findings and updates the ones already listed.
- **Amazon Inspector**, through the AWS connection. Turn it on [on the AWS page](connectors/aws-account-setup.md#inspector-findings-in-the-vulnerability-register); until then no Inspector finding enters.
- **Dependabot**, through the GitHub connection. Turn it on [on the GitHub page](connectors/github-app-setup.md#dependabot-alerts-in-the-vulnerability-register); until then no alert enters.
- **Import from CSV**, in the page's menu, for another scanner or a penetration test report. Download the template there. Commas, semicolons and tabs between the cells are read, dates such as 24.12.2026 and scores such as 7,5, so a spreadsheet in German or Turkish can save the file as it is. The preview shows what is new, updated or invalid before anything is saved. Importing the same scan again creates no duplicates. An owner is found by member ID, email or name.
- **Add vulnerability** for a single finding.

## Set the deadlines

**Deadline policy** sets the days allowed for each severity. It starts at 30 days for critical and high, 90 for medium and 180 for low. A finding's due date is set when it is recorded, and a later policy change does not move it.

The policy also decides what a complete scan does. When **Close missing findings on complete scan** is on, a finding of the same scanner that is absent from a complete scan closes as fixed, for a file and for a connected scanner. An incomplete scan never closes anything, and neither does a scanner that stopped scanning where the finding was, as far as it says so. A finding of Amazon Inspector or Dependabot that stays open although its source no longer lists it says so on its record and in its history, until the source lists it again.

When the scanner later rates a finding differently, the record shows both ratings and keeps the recorded severity and due date.

## See what is being exploited

A finding is marked **Known exploited**, with the date, when a CVE it names is in the [CISA catalogue of known exploited vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Filter the list by it, or sort by **Known exploited first**. The CSV download says for each finding whether it is listed, not listed or could not be compared, and with the list of which day. The mark changes neither the severity nor the due date.

- The CVE is read from the title, the scanner's key and the references, not from the description. A finding without one reads **No CVE to compare**. Findings from Qualys VMDR carry no CVE unless you add it to the references.
- **Not listed** means that CISA's list of the date shown does not have it. It can still be exploited.
- The list comes with each release and is [read again every day](self-hosting.md#known-exploited-vulnerabilities) when the server may reach the internet. After two weeks without a newer list the record says that it may be out of date. A list read online with over a tenth of its entries missing is refused, and the server keeps the one it has until a release brings another.

## See how likely it is to be exploited

**Exploit likelihood** is the [EPSS](https://www.first.org/epss/) score of the CVE: the estimated chance that it is exploited in the next 30 days. EPSS is maintained by FIRST and published by Empirical Security. A finding with several CVEs shows the highest score, whose it is and, when some have none, how many have a score. Sort by **Most likely exploited first** to see the score on each row of the list. The CSV download has the score as published, its date and how many of the CVEs have one. The score changes neither the severity nor the due date.

- **No score** means that EPSS of the date shown has none for the CVE, which is common in its first days. It does not mean that the chance is zero.
- The scores come with the server and are [read again every day](self-hosting.md#known-exploited-vulnerabilities) when it may reach the internet. Without internet they can be several weeks older than the release; after two weeks the record says that they may be out of date.

## Close a finding

- **Mark fixed** needs a closure note, a reference or an evidence document. A fix after the due date stays recorded as late. A finding that a later scan of a connected scanner still sees is opened again.
- **Propose acceptance** accepts the risk until a date you choose. Another member who may approve decides. When the date passes, the finding is open again.
- **Propose false positive** needs a reason and the confirmation of a second person.

## Show it to an auditor

In the record, **Share with audit engagement** adds the finding to an open audit. Its reviewers then read that finding, and no other.

A workspace that does not use this page can [take it off the menu](self-hosting.md#optional-areas).
