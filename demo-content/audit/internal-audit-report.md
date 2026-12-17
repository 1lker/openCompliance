---
title: "Annual change and access internal audit report"
author: Open Compliance
---

# Annual change and access internal audit report

**Fieldwork:** 2026-11-20  
**Issued:** 2026-11-27  
**Auditor:** External auditor  
**Reference:** Annual change and access internal audit plan

## Scope and method

The auditor inspected the selected pull request review histories and the Q4 access records. The review covered change approvals and access to the repository, package registry and demo hosting, not the entire project. The auditor does not operate these controls.

## Results

Contributor pull requests in the sample had a code owner review. One Dependabot change in the historical sample merged without a review before the main branch ruleset was enforced; the ruleset now requires a code owner approval of the latest commit. This is a sample result, not a conclusion about all changes.

The repository and hosting administrator decisions were recorded after the scheduled review date. Known registry publisher roles were retained, but the membership export was not available to support those decisions. The late review is a minor nonconformity; the missing export limits the evidence. SEC-26-014 remains open.

## Action and next review

ilker owns the corrective action to introduce a recurring evidence request with a reminder 14 days before the next review. Caner will provide the registry export so ilker can reconcile it with the recorded decisions. Verify the reminder and the supporting export before closing their respective actions. The auditor did not independently retest those actions at report issue.

Synthetic example
