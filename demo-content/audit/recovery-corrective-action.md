---
title: "Corrective action: evidence-volume recovery step"
author: Open Compliance
---

# Corrective action: evidence-volume recovery step

**Status:** Synthetic example  
**Snapshot:** 2026-12-17

**Reference:** OPS-26-008  
**Owner:** ilker  
**Action status:** Open

## Context

INC-26-004 on 2026-08-19 delayed restart of the public example after a configuration change. The previous configuration was restored. The September exercise REST-26-03 restored the database and evidence volume, but the evidence-volume copy was delayed because its sequence needed clarification.

## Planned action

Update the restore procedure to specify when the evidence volume is copied, how the restored files are compared with the recorded digests and how the test copy is destroyed. ilker will ask Caner to follow the revised steps in a separate exercise by 2026-12-22.

## Closure evidence

Keep the revised procedure, exercise date, observed result and any deviations together. A documented edit is not evidence of a successful exercise. If the copy or digest comparison fails, retain the action and record the next attempt.

Synthetic example
