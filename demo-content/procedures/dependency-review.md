---
title: Dependency review procedure
author: Open Compliance
---

# Dependency review procedure

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2026-12-15
- **Classification:** Internal

## When to use this procedure

Use this procedure for a proposed package, base image or workflow update. It applies to the repository, release process and public example where the activity affects them. ilker owns the decision; Caner may collect the observations and prepare the record. An external reviewer or tester receives only the access and information needed for the agreed work.

Before starting, identify the affected system and the record in which the work will be tracked. Do not include credentials, private evidence or actual personal information in a public example or public issue. If the required access or source material is unavailable, stop the affected step and record the gap.

## Steps

1. Identify the component, source, current and proposed versions and the behavior that needs it.
2. Inspect the proposed change, integrity or provenance information available, and any known security findings relevant to the use.
3. Check the requested permissions and whether the component executes during a build, release or runtime.
4. Record relevant validation and a rollback or pinning option in the pull request.
5. Obtain an independent code-owner review of the latest commit and check required results before merge.
6. After release, monitor the affected function and record an owned follow-up for any unresolved finding.

## Record and handoff

The record identifies the scope, owner, relevant dates, decision and supporting references. Distinguish what was observed from what was expected. Give an unresolved item an owner and review date; do not treat an absent result as a successful one. The person taking over should be able to see the next action without needing a credential or private attachment in the record.

## Example and exception

The project uses lockfiles and pinned workflow actions. A dependency update still follows the same independent review requirement as other changes.

If the normal sequence is interrupted, record the step that could not be completed, why, and any temporary measure. ilker reviews the limitation and decides when to revisit it. Close an action only after inspecting the supporting result, and keep the history of the decision.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
