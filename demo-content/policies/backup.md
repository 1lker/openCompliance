---
title: Backup policy
author: Open Compliance
---

# Backup policy

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2027-06-15
- **Classification:** Internal
- **Status:** Synthetic example

## Purpose and scope

Backups protect the example database and private evidence volume against loss or an unsuccessful change. They are separate from the live system and are handled as potentially sensitive even when an exercise uses synthetic data.

The scope includes both the database and evidence volume, the stored backup sets and temporary copies used during an exercise.

## Working requirements

ilker assigns an owner for each backup set, records its scope and date, and checks that both the database and evidence volume are included. A backup without the corresponding evidence files is not treated as a complete recovery point.

## Access and retention

Access is limited to maintainers with a recovery need. Keep the retention and deletion decision with the backup inventory; do not put credentials or backup contents in the repository or the public example. Investigate a missing or unreadable set before relying on it.

If either component is missing, the backup owner records which recovery point is affected and when another usable set will be checked.

## Exercise record

A restore exercise selects a dated set, restores to a separate test environment and compares record counts and file digests. REST-26-03 completed on 2026-09-22; OPS-26-008 remains open for the delayed evidence-volume copy.

## Ownership and review

ilker reviews the inventory and restore results together, including whether an outstanding copy issue affects the next exercise.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
