---
title: Business continuity
author: Open Compliance
---

# Business continuity

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2027-09-15
- **Classification:** Internal
- **Status:** Synthetic example

## Purpose and scope

The project maintains a practical way to recover the public example and release work when a maintainer, service or configuration is unavailable. The small team records who can act and which work can wait.

Planning covers the two maintainers and the external services needed to publish releases or operate the public example.

## Working requirements

ilker identifies the repository, package registry and public example as separate dependencies. When a service is unavailable, the maintainer assesses the effect on the public example and on releases, then chooses whether to restore, pause publication or use an agreed alternative.

## Recovery planning

Recovery instructions must describe how to find the relevant configuration, who can make a change, how to verify service and how to roll back an unsuccessful attempt. Access to recovery material is limited to the maintainers who need it.

The continuity owner records the activity that must pause, the person responsible for the next decision and the time of reassessment.

## Exercise record

The September exercise REST-26-03 restored the database and evidence volume; the volume copy was delayed. OPS-26-008 remains the follow-up for clearer instructions. A successful exercise does not erase an open action or guarantee a future recovery time.

## Ownership and review

ilker revisits the recovery sequence after an exercise or interruption, and tracks changes to access or dependencies that could make it unusable.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
