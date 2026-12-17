---
title: Secure development policy
author: Open Compliance
---

# Secure development policy

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2026-12-15
- **Classification:** Internal

## Purpose and scope

Changes to the API, web application, deployment files and release image are developed with security and maintainability in mind. The policy covers contributions and dependency updates as well as new features.

This policy applies to maintainers and to anyone given access to the in-scope work. The owner may narrow a grant for a particular task; a general policy does not itself give anyone access to a service or record.

## Working requirements

The author describes the behavior and boundary affected, keeps secrets out of the change, and chooses checks relevant to the risk. Repository changes reach main through a pull request; a code owner other than the author reviews the latest commit before merge.

## Exceptions and escalation

Security-sensitive changes should describe who can access the affected data, how untrusted input is handled and how failure is observed. Review dependency and workflow changes for source, scope and the permissions they need. An automated result assists review; it does not replace the reviewer’s decision.

The owner records the reason for an exception, its scope, the person responsible, any temporary measure and a date to revisit it. A missing record or a delayed review remains visible until the owner has assessed the supporting evidence.

## Example application

If a check is unavailable or a weakness is found, record the limitation and assign a follow-up before deciding whether to proceed. Keep vulnerability details private until coordinated disclosure, rather than publishing a reproducer that exposes users.

## Ownership and review

ilker owns this policy and decides whether a change or exception needs further review. Caner may prepare the relevant operational record. The owner checks that the policy still fits the systems and responsibilities in scope, records the outcome, and shares the current version with people whose work it affects. A review may result in an update, an unchanged version or an action to resolve a gap.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
