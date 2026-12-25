# Scope and controls

## Define the boundary

In **Settings → Program scope**, list the systems, environments and organizational entities involved. For a production service, distinguish the live environment from staging. Map the repository that deploys the service to the corresponding system when you [connect GitHub](first-connector.md).

## Record a commitment

Use **Controls** → **New control** for a team-specific commitment, or [add starter controls](first-framework.md#give-a-control-an-owner) for an active framework. Name the action, who performs it and when. “A second maintainer approves the final commit before merge” gives a reviewer a concrete question to check.

## Review changes

External duties that are not framework requirements, such as a clause in a customer contract, go in **Program → Governance** under **Obligations**, each with its source, owner and linked controls. The **AI systems** tab there lists the AI systems you build or use.

The **Business impact** tab holds a short business impact analysis: the processes your business depends on, what happens when one stops, how long that is tolerable, and the recovery time (RTO) and recovery point (RPO) that follow. Link the assets, vendors and risks each one depends on. When you record an exercise under **Incidents**, name the process it rehearsed: its targets fill in, and the process shows what the exercise measured. A process has an owner and a review date, and can be added to an audit engagement like an obligation.

Open the control and compare its current revision, owner, scope and requirement mappings with the process in use. When the process changes, record a revision. For historical reviews, compare the evidence with the commitment in effect at the time.

A document or check linked by mistake can be taken off the control with **Unlink document** or **Unlink check** in the menu of its row. It stops counting from then on, and **Activity** keeps who linked it, who unlinked it and when. An audit that already includes it keeps its copy. The document or check itself is not deleted.

When the title, objective or scope of a control changes, the documents linked to it keep counting and their rows say **Control changed, review the document**. Read the document again, then choose **Confirm still valid** in the menu of its row, or link another document.

## Export a control's evidence

On a control you may change, choose **Export evidence** in its menu to download its evidence as a ZIP, now or for a period. See [Export the evidence](framework-packs.md#export-the-evidence).

## Download the Statement of Applicability

In **ISO 27001**, **Statement of Applicability**, choose **Export** on an approved version. PDF and Word are for reading, printing or handing to an auditor. They open with the version, its approval and the totals, then list the 93 Annex A controls in four tables: whether each applies, the reason, its status and the controls that cover it. JSON is for other tools.

Headings, dates and statuses are in the language you read the app in. The Annex A titles stay in English and the reasons and control names stay as they were written. A row without a reason or a linked control shows a dash. The document records the organization's own statement; it is not an audit opinion.
