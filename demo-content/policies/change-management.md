---
title: Change management
author: Open Compliance
---

# Change management

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2026-12-15
- **Classification:** Internal

## Purpose and scope

Changes to the repository, release image and public example need a recorded request, review and a recovery decision before they reach users. This includes configuration and dependency changes, not just application code.

This policy applies to maintainers and to anyone given access to the in-scope work. The owner may narrow a grant for a particular task; a general policy does not itself give anyone access to a service or record.

## Working requirements

Caner describes the change, affected service, expected effect and reversal in a pull request. ilker confirms that a code owner other than the author approved the latest commit and that required checks finished before merging. A new commit after approval calls for another review.

## Exceptions and escalation

For an urgent interruption the maintainer records why the normal sequence could not be followed, who made the decision, the exact change and its rollback. An independent review follows when the service is stable. Urgency does not make an undocumented direct change routine.

The owner records the reason for an exception, its scope, the person responsible, any temporary measure and a date to revisit it. A missing record or a delayed review remains visible until the owner has assessed the supporting evidence.

## Example application

Keep the pull request, review history and check results together. INC-26-004 showed that a configuration change can delay the public example restart; a change affecting restart order needs a recovery step and a verification of the example after restart.

## Ownership and review

ilker owns this policy and decides whether a change or exception needs further review. Caner may prepare the relevant operational record. The owner checks that the policy still fits the systems and responsibilities in scope, records the outcome, and shares the current version with people whose work it affects. A review may result in an update, an unchanged version or an action to resolve a gap.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
