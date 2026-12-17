---
title: Cryptography policy
author: Open Compliance
---

# Cryptography policy

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2026-12-15
- **Classification:** Internal

## Purpose and scope

The project uses cryptographic mechanisms to protect sensitive information and verify release material where those mechanisms are supported. Selection and operation are the responsibility of the maintainer for the affected service.

This policy applies to maintainers and to anyone given access to the in-scope work. The owner may narrow a grant for a particular task; a general policy does not itself give anyone access to a service or record.

## Working requirements

Keep private keys and credentials outside source files, example records and public logs. Limit access to named maintainers, record where a key is used without recording its value, and avoid copying private material into an issue or pull request.

## Exceptions and escalation

When a key may be exposed, revoke or replace it through the issuing service, assess the affected period and dependencies, and verify that the replacement works. A rotation plan identifies the owner, consumers and rollback or recovery approach before the old credential is retired.

The owner records the reason for an exception, its scope, the person responsible, any temporary measure and a date to revisit it. A missing record or a delayed review remains visible until the owner has assessed the supporting evidence.

## Example application

Record the decision and result without publishing the key itself. Release provenance helps a recipient check where an image came from, but it does not by itself show that every dependency or deployed configuration is safe.

## Ownership and review

ilker owns this policy and decides whether a change or exception needs further review. Caner may prepare the relevant operational record. The owner checks that the policy still fits the systems and responsibilities in scope, records the outcome, and shares the current version with people whose work it affects. A review may result in an update, an unchanged version or an action to resolve a gap.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
