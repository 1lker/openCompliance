---
title: Change management
author: Open Compliance
---

# Change management

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2027-11-15
- **Classification:** Internal
- **Status:** Synthetic example

## Purpose and scope

Changes to the repository, release image and public example need a recorded request, review and a recovery decision before they reach users. This includes configuration and dependency changes, not just application code.

The policy covers changes proposed by either maintainer, including emergency configuration changes that affect the public example.

## Working requirements

Caner describes the change, affected service, expected effect and reversal in a pull request. ilker confirms that a code owner other than the author approved the latest commit and that required checks finished before merging. A new commit after approval calls for another review.

## Urgent changes

For an urgent interruption the maintainer records why the normal sequence could not be followed, who made the decision, the exact change and its rollback. An independent review follows when the service is stable. Urgency does not make an undocumented direct change routine.

For an exceptional change, keep the reason, author, independent review, recovery decision and follow-up together with the change record.

## Incident reference

Keep the pull request, review history and check results together. INC-26-004 showed that a configuration change can delay the public example restart; a change affecting restart order needs a recovery step and a verification of the example after restart.

## Ownership and review

ilker reviews exceptions against the pull request and incident histories, including any changes that bypassed the usual sequence.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
