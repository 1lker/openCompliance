---
title: Cryptography policy
author: Open Compliance
---

# Cryptography policy

- **Owner:** ilker
- **Version:** 1.0
- **Approved:** 2026-11-15
- **Review date:** 2027-03-15
- **Classification:** Internal
- **Status:** Synthetic example

## Purpose and scope

The project uses cryptographic mechanisms to protect sensitive information and verify release material where those mechanisms are supported. Selection and operation are the responsibility of the maintainer for the affected service.

The scope includes signing and service credentials used for project releases, as well as material used to verify published images.

## Working requirements

Keep private keys and credentials outside source files, example records and public logs. Limit access to named maintainers, record where a key is used without recording its value, and avoid copying private material into an issue or pull request.

## Key replacement

When a key may be exposed, revoke or replace it through the issuing service, assess the affected period and dependencies, and verify that the replacement works. A rotation plan identifies the owner, consumers and rollback or recovery approach before the old credential is retired.

When a key cannot be rotated immediately, record its affected uses, the temporary restriction and who will revisit the decision.

## Release provenance

Record the decision and result without publishing the key itself. Release provenance helps a recipient check where an image came from, but it does not by itself show that every dependency or deployed configuration is safe.

## Ownership and review

ilker checks that the key inventory names owners and consumers without recording key values, and reviews unresolved replacement work.

## Revision history

| Version | Date | Owner | Change |
|:---|:---|:---|:---|
| 1.0 | 2026-11-15 | ilker | Approved initial example |

Synthetic example
