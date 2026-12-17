---
title: Change review procedure
author: Open Compliance
---

# Change review procedure

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2026-12-15
- **Classification:** Internal

## When to use this procedure

Use this procedure for a repository or release change. It applies to the repository, release process and public example where the activity affects them. ilker owns the decision; Caner may collect the observations and prepare the record. An external reviewer or tester receives only the access and information needed for the agreed work.

Before starting, identify the affected system and the record in which the work will be tracked. Do not include credentials, private evidence or actual personal information in a public example or public issue. If the required access or source material is unavailable, stop the affected step and record the gap.

## Steps

1. Record the scope, reason, affected service, validation and a reversal in the pull request.
2. Ask a code owner other than the author to review the latest commit; a subsequent push requires a fresh review.
3. Inspect required check results and resolve failures or document a decision before merging.
4. For a restart or configuration change, identify the prior configuration and the person who can restore it.
5. After release, verify the affected behavior and record the result against the change.
6. If recovery is needed, restore the previous configuration, record the result and open an incident or follow-up when appropriate.

## Record and handoff

The record identifies the scope, owner, relevant dates, decision and supporting references. Distinguish what was observed from what was expected. Give an unresolved item an owner and review date; do not treat an absent result as a successful one. The person taking over should be able to see the next action without needing a credential or private attachment in the record.

## Example and exception

INC-26-004 is the example of a delayed restart. Include restart order and a verification step when the change could repeat that failure.

If the normal sequence is interrupted, record the step that could not be completed, why, and any temporary measure. ilker reviews the limitation and decides when to revisit it. Close an action only after inspecting the supporting result, and keep the history of the decision.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
