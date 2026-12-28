# Risks and treatment

## Record a scenario

Choose **Add risk** in **Risks**. Describe what could happen, where and with what consequence. For example, a maintainer could merge an unreviewed change into the production branch and expose customer data. Identify the owner who can act on that scenario. A risk can hold up to ten threat scenarios when one description is not enough.

## Choose a treatment

Assess likelihood and impact before accounting for safeguards. To reduce the risk, link the relevant [control](controls.md), such as independent code review. Record the remaining exposure after the treatment. If you accept the risk instead, give the reason and the date to review that decision.

## Link the assets at risk

Under **Assets** on a risk, link the systems, repositories, accounts or devices the scenario is about. An asset's **Risks** tab shows the same links, and you can add them there too. Only members who manage the program see the links. On a risk, an asset shows its name, kind and state; its owner and details stay on its own page. A closed risk keeps its links, and a retired asset takes no new ones. The histories of both keep each change.

## Revisit the decision

When a check shows an unreviewed merge, examine the repository and branch involved. Check whether the control covered that path and whether its enforcement changed. Update the assessment if the original assumptions no longer hold.

Every risk can also have a date for its next review. Set **Next review** when you add or reassess it, or choose **Change review date** in its menu. From 30 days before that date the risk is in its owner's My work. **Mark reviewed** records who looked at the risk and what they noted, and sets the next date. It makes no new revision, so an approved acceptance stays in force. While an acceptance is approved, its own review date counts instead.

## Keep the register as it stood

On the **Risk assessment** tab of [ISO 27001](iso-27001.md#document-the-risk-assessment), freeze the register as it stands today, for example before an audit. Download a frozen register as PDF or Word to read or print it, or as JSON for other tools. The report is in English.
