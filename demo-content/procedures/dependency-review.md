---
title: Dependency review procedure
author: Open Compliance
---

# Dependency review procedure

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2027-06-15
- **Classification:** Internal
- **Status:** Synthetic example

## When to use this procedure

Use this procedure for a proposed package, base image or workflow update.

Start from the proposed version and the files that determine where the dependency runs and what permissions it receives.

## Steps

1. Identify the component, source, current and proposed versions and the behavior that needs it.
2. Inspect the proposed change, integrity or provenance information available, and any known security findings relevant to the use.
3. Check the requested permissions and whether the component executes during a build, release or runtime.
4. Record relevant validation and a rollback or pinning option in the pull request.
5. Obtain an independent code-owner review of the latest commit and check required results before merge.
6. After release, monitor the affected function and record an owned follow-up for any unresolved finding.

## Record and handoff

Link the proposed and current versions, source assessment, check results and reviewer decision to the pull request. Capture a rollback route if it changes release behavior.

## Example and exception

The project uses lockfiles and pinned workflow actions. A dependency update still follows the same independent review requirement as other changes.

If source or security information is unavailable, identify the missing information and get an owner decision before merging.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
