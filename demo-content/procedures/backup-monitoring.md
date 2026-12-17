---
title: Backup monitoring procedure
author: Open Compliance
---

# Backup monitoring procedure

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2027-06-15
- **Classification:** Internal
- **Status:** Synthetic example

## When to use this procedure

Use this procedure for a scheduled review of backup availability.

Use the backup inventory to identify the expected database and evidence-volume sets before checking operation results.

## Steps

1. Identify the intended recovery point and confirm that database and evidence-volume sets are both in scope.
2. Record the set date, owner and storage location by an access-controlled reference, not by copying credentials.
3. Check that the backup operation reported completion and investigate missing or failed components.
4. Select a dated set for an isolated restore when an exercise is due; follow the existing backup restore procedure.
5. Compare restored counts and file digests, record elapsed time and any incomplete verification.
6. Open an owned follow-up for a missing set, a delayed copy or a failed check, and retain it until the owner reviews the evidence.

## Record and handoff

Record the backup date and scope, the check outcome and any separate restore exercise reference. Keep backup contents and credentials out of the monitoring record.

## Example and exception

REST-26-03 restored the database and evidence volume on 2026-09-22. OPS-26-008 tracks the delayed copy instructions.

If either component cannot be checked, record which set is affected and assign a date to find a usable recovery point.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
