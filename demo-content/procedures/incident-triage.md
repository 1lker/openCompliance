---
title: Incident triage procedure
author: Open Compliance
---

# Incident triage procedure

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2026-12-15
- **Classification:** Internal

## When to use this procedure

Use this procedure for a suspected service interruption or disclosure. It applies to the repository, release process and public example where the activity affects them. ilker owns the decision; Caner may collect the observations and prepare the record. An external reviewer or tester receives only the access and information needed for the agreed work.

Before starting, identify the affected system and the record in which the work will be tracked. Do not include credentials, private evidence or actual personal information in a public example or public issue. If the required access or source material is unavailable, stop the affected step and record the gap.

## Steps

1. Record when and how the issue was noticed, the affected service and the reporter without copying secrets.
2. Ask ilker to coordinate; identify a second maintainer if the first is unavailable.
3. Capture observations and a time range before containment where practical, and distinguish observed facts from assumptions.
4. Limit ongoing exposure or restore the prior configuration when the decision and likely effect are understood.
5. Record who took each action, when, and what was observed afterwards; retain relevant evidence with restricted access.
6. Assign each remaining action an owner and date, then review it separately from the decision to close the incident.

## Record and handoff

The record identifies the scope, owner, relevant dates, decision and supporting references. Distinguish what was observed from what was expected. Give an unresolved item an owner and review date; do not treat an absent result as a successful one. The person taking over should be able to see the next action without needing a credential or private attachment in the record.

## Example and exception

INC-26-004 affected the public example restart on 2026-08-19; OPS-26-008 remains the recovery follow-up.

If the normal sequence is interrupted, record the step that could not be completed, why, and any temporary measure. ilker reviews the limitation and decides when to revisit it. Close an action only after inspecting the supporting result, and keep the history of the decision.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
