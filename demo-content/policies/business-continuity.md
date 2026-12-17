---
title: Business continuity
author: Open Compliance
---

# Business continuity

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2026-12-15
- **Classification:** Internal

## Purpose and scope

The project maintains a practical way to recover the public example and release work when a maintainer, service or configuration is unavailable. The small team records who can act and which work can wait.

This policy applies to maintainers and to anyone given access to the in-scope work. The owner may narrow a grant for a particular task; a general policy does not itself give anyone access to a service or record.

## Working requirements

ilker identifies the repository, package registry and public example as separate dependencies. When a service is unavailable, the maintainer assesses the effect on the public example and on releases, then chooses whether to restore, pause publication or use an agreed alternative.

## Exceptions and escalation

Recovery instructions must describe how to find the relevant configuration, who can make a change, how to verify service and how to roll back an unsuccessful attempt. Access to recovery material is limited to the maintainers who need it.

The owner records the reason for an exception, its scope, the person responsible, any temporary measure and a date to revisit it. A missing record or a delayed review remains visible until the owner has assessed the supporting evidence.

## Example application

The September exercise REST-26-03 restored the database and evidence volume; the volume copy was delayed. OPS-26-008 remains the follow-up for clearer instructions. A successful exercise does not erase an open action or guarantee a future recovery time.

## Ownership and review

ilker owns this policy and decides whether a change or exception needs further review. Caner may prepare the relevant operational record. The owner checks that the policy still fits the systems and responsibilities in scope, records the outcome, and shares the current version with people whose work it affects. A review may result in an update, an unchanged version or an action to resolve a gap.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
