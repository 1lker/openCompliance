---
title: Change review procedure
author: Open Compliance
---

# Change review procedure

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2027-09-15
- **Classification:** Internal
- **Status:** Synthetic example

## When to use this procedure

Use this procedure for a repository or release change.

Start with the proposed pull request and identify the exact commit and service affected by the change.

## Steps

1. Record the scope, reason, affected service, validation and a reversal in the pull request.
2. Ask a code owner other than the author to review the latest commit; a subsequent push requires a fresh review.
3. Inspect required check results and resolve failures or document a decision before merging.
4. For a restart or configuration change, identify the prior configuration and the person who can restore it.
5. After release, verify the affected behavior and record the result against the change.
6. If recovery is needed, restore the previous configuration, record the result and open an incident or follow-up when appropriate.

## Record and handoff

Link the decision to the reviewed commit, checks, recovery plan and observable post-release result. A later commit requires the reviewer to reassess the change.

## Example and exception

INC-26-004 is the example of a delayed restart. Include restart order and a verification step when the change could repeat that failure.

For a change made during an interruption, retain the reason and arrange an independent review once the service is stable.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
