---
title: Backup policy
author: Open Compliance
---

# Backup policy

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2026-12-15
- **Classification:** Internal

## Purpose and scope

Backups protect the example database and private evidence volume against loss or an unsuccessful change. They are separate from the live system and are handled as potentially sensitive even when an exercise uses synthetic data.

This policy applies to maintainers and to anyone given access to the in-scope work. The owner may narrow a grant for a particular task; a general policy does not itself give anyone access to a service or record.

## Working requirements

ilker assigns an owner for each backup set, records its scope and date, and checks that both the database and evidence volume are included. A backup without the corresponding evidence files is not treated as a complete recovery point.

## Exceptions and escalation

Access is limited to maintainers with a recovery need. Keep the retention and deletion decision with the backup inventory; do not put credentials or backup contents in the repository or the public example. Investigate a missing or unreadable set before relying on it.

The owner records the reason for an exception, its scope, the person responsible, any temporary measure and a date to revisit it. A missing record or a delayed review remains visible until the owner has assessed the supporting evidence.

## Example application

A restore exercise selects a dated set, restores to a separate test environment and compares record counts and file digests. REST-26-03 completed on 2026-09-22; OPS-26-008 remains open for the delayed evidence-volume copy.

## Ownership and review

ilker owns this policy and decides whether a change or exception needs further review. Caner may prepare the relevant operational record. The owner checks that the policy still fits the systems and responsibilities in scope, records the outcome, and shares the current version with people whose work it affects. A review may result in an update, an unchanged version or an action to resolve a gap.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
