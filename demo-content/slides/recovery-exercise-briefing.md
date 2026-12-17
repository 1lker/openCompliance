---
title: "Recovery exercise briefing"
author: Open Compliance
---

# Recovery exercise briefing

**Status:** Synthetic example · **Snapshot:** 2026-12-17

Q4 2026 · Owner: ilker

# Scenario

- Restore the public example database and synthetic evidence volume in a separate test environment.
- INC-26-004 delayed restart after a configuration change.
- REST-26-03 restored both components; the volume copy took longer than expected.

# Before the exercise

- Identify the dated example backup and record it in the log.
- Agree roles, starting time and the point at which the test copy will be destroyed.
- Keep the test environment separate from the live example.

# Check the result

- Compare restored record counts and file digests with the recorded values.
- Record elapsed time, deviations and the outcome.
- OPS-26-008 remains open until the revised copy step is exercised.

# Follow-up

- ilker records the result and any new action.
- A successful run does not erase an earlier delay.

Synthetic example
