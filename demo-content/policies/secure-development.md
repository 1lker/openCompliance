---
title: Secure development policy
author: Open Compliance
---

# Secure development policy

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2027-09-15
- **Classification:** Internal
- **Status:** Synthetic example

## Purpose and scope

Changes to the API, web application, deployment files and release image are developed with security and maintainability in mind. The policy covers contributions and dependency updates as well as new features.

The requirements apply to contributions to the API, web application, release configuration and their dependencies.

## Working requirements

The author describes the behavior and boundary affected, keeps secrets out of the change, and chooses checks relevant to the risk. Repository changes reach main through a pull request; a code owner other than the author reviews the latest commit before merge.

## Handling findings

Security-sensitive changes should describe who can access the affected data, how untrusted input is handled and how failure is observed. Review dependency and workflow changes for source, scope and the permissions they need. An automated result assists review; it does not replace the reviewer’s decision.

An unavailable check is recorded with the affected change, the decision maker, temporary measures and the date for another assessment.

## Private vulnerability reports

If a check is unavailable or a weakness is found, record the limitation and assign a follow-up before deciding whether to proceed. Keep vulnerability details private until coordinated disclosure, rather than publishing a reproducer that exposes users.

## Ownership and review

ilker reviews whether recurring failures or bypasses need a change to the development process and assigns the resulting work.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
