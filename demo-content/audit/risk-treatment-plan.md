---
title: "Q4 risk treatment plan"
author: Open Compliance
---

# Q4 risk treatment plan

**Owner:** ilker  
**Reviewed:** 2026-12-10

| Scenario | Treatment and evidence | Owner / target | Position |
|---|---|---|---|
| Change reaches main without independent review | Require code owner approval of latest commit; inspect review history for sampled merges | ilker / ongoing | Ruleset in use; historical exception documented |
| Former maintainer retains access | Review repository, registry and hosting grants each quarter | ilker / 2026-12-18 | Registry export outstanding: SEC-26-014 |
| Compromised dependency reaches release | Review pinned Actions, lockfiles, scans and signed provenance | Caner / 2026-12-21 | Review next release evidence |
| Two maintainers are unavailable | Keep release and recovery steps usable by both maintainers | ilker / 2026-12-22 | Restore runbook follow-up OPS-26-008 open |
| Real data enters public example | Keep it separate and populated with synthetic records only | ilker / ongoing | Recheck on environment changes |

The risk register records likelihood and impact; this plan records actions. Closure requires the owner to attach evidence and review the result. Dates are targets, not proof of completion.

Synthetic example
