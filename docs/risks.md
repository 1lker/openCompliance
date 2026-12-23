# Risks and treatment

## Record a scenario

Choose **Add risk** in **Risks**. Describe what could happen, where and with what consequence. For example, a maintainer could merge an unreviewed change into the production branch and expose customer data. Identify the owner who can act on that scenario. A risk can hold up to ten threat scenarios when one description is not enough.

## Choose a treatment

Assess likelihood and impact before accounting for safeguards. To reduce the risk, link the relevant [control](controls.md), such as independent code review. Record the remaining exposure after the treatment. If you accept the risk instead, give the reason and the date to review that decision; the other treatments have no such date.

## Revisit the decision

When a check shows an unreviewed merge, examine the repository and branch involved. Check whether the control covered that path and whether its enforcement changed. Update the assessment if the original assumptions no longer hold.
