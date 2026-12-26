# Changes

**Changes** records changes made outside a code host: cloud consoles, identity providers, security settings of SaaS tools, DNS, manual changes to a production database and device policies. Pull requests are covered by the [change approval check](connectors/github-app-setup.md) instead.

## Record a change

Choose **New change**. Describe it, pick the system and the category, and add the test, the impact and the rollback plan. The type decides how it is approved:

| Type | Approval |
| --- | --- |
| Standard | A low-risk change that is approved in advance. Submitting it marks it pre-approved. |
| Normal | Another member who may approve decides before it is carried out. |
| Emergency | Carried out first and approved afterwards. It stays marked as an emergency for good. |

An approved change stays in **My work** of the person who requested it until somebody records that it was carried out, by its planned day when it has one. When that person cannot record it, for example an API token or somebody who left, it goes to everyone who manages the program. Several such changes are one row there and one line in the email digest; the row opens the register with exactly the changes it counts.

The person who requested a change can never approve it. Someone who edited it or submitted it for them can, so that a small team is not stuck: the approval says when its approver submitted the change too, and the history keeps every step with its person. A normal change carried out before its approval is recorded as **Implemented without approval**.

**Emergency approval window**, in the page's menu, sets how many hours the follow-up approval may take. Until you set it, emergency changes wait without a due time. When nobody else in the workspace may approve, an emergency change can be closed without approval, and the record says so.

## Finish it

Use **Record implementation** for when it ran, the outcome (successful, rolled back or failed) and the evidence documents that show it. Then choose **Close change**.

An approved change that will not be carried out ends with **Record as not carried out**, in the menu of its page, and a reason. It then reads **Not carried out**, never as implemented, for you and for an auditor who sees it. This cannot be undone.

To end many at once, filter the register by the state **Approved** on a wide screen, tick the changes and choose **Record as not carried out**. With every change of the page ticked you can take all that match the filters. One reason goes on each of them, and each has its own entry in its history. If the matching changes are no longer the ones you saw, nothing is recorded. A change that was carried out does not belong here: open it and choose **Record implementation**.

The history keeps every step with its person and time.

## Bring changes in from another tool

**Import from CSV** reads up to 2 MiB from a ticketing tool. Download the template for the columns. Commas, semicolons and tabs between the cells are read, and dates such as 24.12.2026, so a spreadsheet in German or Turkish can save the file as it is. The preview names the rows it cannot read, and rows imported before are skipped. A change with an approval date in the file arrives approved. Its page says **Imported approval** in place of an approver, because the approval was given in the other tool, and the history names who imported it. A script can record changes with an [API token](api.md).
