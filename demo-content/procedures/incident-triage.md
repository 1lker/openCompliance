---
title: Incident triage procedure
author: Open Compliance
---

# Incident triage procedure

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2027-09-15
- **Classification:** Internal
- **Status:** Synthetic example

## When to use this procedure

Use this procedure for a suspected service interruption or disclosure.

Open a restricted incident record with the time and source of the first report; do not copy exposed material into a public ticket.

## Steps

1. Record when and how the issue was noticed, the affected service and the reporter without copying secrets.
2. Ask ilker to coordinate; identify a second maintainer if the first is unavailable.
3. Capture observations and a time range before containment where practical, and distinguish observed facts from assumptions.
4. Limit ongoing exposure or restore the prior configuration when the decision and likely effect are understood.
5. Record who took each action, when, and what was observed afterwards; retain relevant evidence with restricted access.
6. Assign each remaining action an owner and date, then review it separately from the decision to close the incident.

## Record and handoff

Keep the timeline, containment decisions, observations and assigned actions together. Mark uncertain impact as unknown until the relevant evidence is assessed.

## Example and exception

INC-26-004 affected the public example restart on 2026-08-19; OPS-26-008 remains the recovery follow-up.

If containment would destroy evidence or interrupt another service, record the tradeoff and ask the incident owner to decide.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
