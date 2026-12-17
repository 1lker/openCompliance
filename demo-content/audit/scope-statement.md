---
title: "Security programme scope statement"
author: Open Compliance
---

# Security programme scope statement

**Status:** Synthetic example · **Snapshot:** 2026-12-17

**Owner:** ilker  
**Privacy owner and contact:** Caner  
**Reviewed:** 2026-11-15  
**Next review:** 2027-01-15

## Included

The Open Compliance project and its maintainers operate the Rust API and React web app, the repository and reviewed change process, the package registry and the public example. The example runs with synthetic records in an environment separate from the maintainers' own workspace. The scope includes release preparation, access decisions and recovery of the example database and evidence volume.

## Interfaces and boundaries

GitHub provides the repository, Actions and image registry. Oracle Cloud Infrastructure hosts the public example; Vercel supplies DNS. These services are dependencies, not systems operated by the project. The project can review its configuration and access but cannot inspect every provider control. The public example is not a repository for customer evidence.

## Review triggers

ilker reviews this statement when a system, hosting arrangement, data type or ownership changes. The scope supports decisions about evidence and risk; inclusion here does not establish that a control operated effectively.

Synthetic example
