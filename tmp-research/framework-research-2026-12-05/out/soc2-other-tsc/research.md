# Framework research — SOC 2 Availability, Confidentiality, Processing Integrity and Privacy

**Issue:** IAN-184  
**Framework ID:** `soc2-other-tsc`  
**Date researched:** 2026-12-05  

## Who needs it

Service organizations undergoing a SOC 2 examination whose customers, enterprise procurement teams, or contractual service-level commitments require assurance beyond the mandatory **Security** (Common Criteria) category already shipped in Open Compliance (`aicpa-soc2-security-2017.json`).

- **Availability (`A1`):** SaaS, cloud infrastructure, and managed service providers with contractual uptime, capacity, backup, or disaster-recovery SLAs.
- **Confidentiality (`C1`):** Organizations storing or processing proprietary customer data, intellectual property, or NDA-protected business records.
- **Processing Integrity (`PI1`):** Fintechs, payment/billing processors, data-pipeline providers, and transaction platforms whose customers rely on complete, valid, accurate, timely, and authorized processing.
- **Privacy (`P1`–`P8`):** Organizations collecting, using, retaining, disclosing, and disposing of personal information that want SOC 2 attestation aligned with their privacy notice and commitments (often paired with GDPR or US privacy programmes).

## Issuer and edition

- **Issuer:** American Institute of Certified Public Accountants (AICPA), Assurance Services Executive Committee (ASEC), published through the Association of International Certified Professional Accountants (AICPA & CIMA).
- **Edition in force (as of 5 December 2026):** *2017 Trust Services Criteria for Security, Availability, Processing Integrity, Confidentiality, and Privacy (With Revised Points of Focus — 2022)* (codified as TSP Section 100). The 2022 update revised illustrative Points of Focus (e.g., cloud environments, privacy controller/processor roles, emerging threats) without changing the underlying 2017 criteria identifiers or count.
- **Official source:** [2017 Trust Services Criteria (With Revised Points of Focus – 2022)](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022) (`Trust-services-criteria.pdf`, 554.3 KB, posted Sep 30, 2023) — access is **gated** behind a free AICPA & CIMA account login. The legacy `us.aicpa.org` direct PDF URL redirects (`301`) to this gated download page.

## Dates to come (Proposed 2027 Trust Services Criteria)

On **28 October 2026**, the AICPA announced an exposure draft for the **Proposed 2027 SOC 2® Trust Services Criteria**, followed by an exposure draft for the **Proposed 2027 SOC 2® Description Criteria** (download bundle posted **16 November 2026**; Description Criteria news release **17 November 2026**). Both exposure drafts are **open for public comment** as of 5 December 2026:

- **Public comment deadline:** **15 January 2027** (both the Trust Services Criteria and Description Criteria exposure drafts).
- **Proposed effective date:** If approved by ASEC in 2027, effective for examination engagements beginning on or after **31 December 2027**, with **early adoption permitted**.
- **Major proposed changes (per AICPA news releases):**
  - Targeted restructuring of the criteria: consolidating duplicative concepts, removing criteria where appropriate, adding new criteria where needed, and revising wording for consistency and clarity. (Secondary commentary reports a reduction from 61 to 50 total criteria and decoupling from COSO; this exact draft criterion count could not be independently verified from the PDF because the exposure draft PDFs on `aicpa-cima.com` sit behind a free-account login gate — logged in `gaps.md`.)
  - Expanded Points of Focus for artificial intelligence and emerging technologies, including AI governance, model monitoring, prompt manipulation, data poisoning, transparency of AI-generated outputs, training data management, and automated decision-making risks.
  - Updated Description Criteria implementation guidance covering cloud computing, AI/ML, APIs, modern software architectures, and materiality.
- **Implication for Open Compliance:** The 2017 TSC (with 2022 Points of Focus) remains the authoritative edition throughout 2026 and 2027. Any pack shipped for the four additional categories should be strictly versioned as edition `2017` so a separate `2027` edition can be introduced once ASEC finalizes the standard.

## Licence verdict

- **Verdict:** `copyrighted_no_text_reuse` — **do not ship official AICPA requirement text or Points of Focus**; **no `requirements.json`** is written in this research run.
- **Primary licence sources:**
  - [AICPA & CIMA Terms & Conditions (Version 4)](https://www.aicpa-cima.com/help/terms-and-conditions) (read 2026-12-05): Clauses 2.1–2.3 restrict site materials to *"personal, non-commercial use only"*, prohibit commercial use, reproduction, distribution, derivative works, or systematic extraction without prior written permission, and state an objection to AI/LLM training/knowledge-base inclusion. Clause 2.6 reserves all trademark rights.
  - [AICPA & CIMA IP Licensing for Teams](https://www.aicpa-cima.com/resources/landing/licensing-for-teams) (read 2026-12-05): States *"All rights are reserved by the copyright holder"* and explicitly markets commercial IP licenses to software companies building products *"marketed to help service organizations prepare for a SOC 2® examination"*, specifically listing the *AICPA® Trust Services Criteria for Security, Availability, Processing Integrity, Confidentiality, and Privacy* alongside the `SOC 1®`, `SOC 2®`, and `SOC 3®` trademarks. Non-academic permission requests go to `copyright-permissions@aicpa-cima.com`.
- **Practical legal boundary for Open Compliance:**
  - Official requirement text and Points of Focus **cannot** be copied or distributed without an AICPA license.
  - Open Compliance's existing `aicpa-soc2-security-2017.json` pack already establishes the project's pattern for copyrighted standards: shipping only factual requirement identifiers (`CC1.1`–`CC9.2`) paired with short project-written paraphrases and explicit `sourceNote`/`licenceNote` disclaimers directing users to the official AICPA publication.
  - **Trademark caution:** Because AICPA specifically asserts trademark licensing for software marketed for SOC 2 preparation, Open Compliance should confirm with legal counsel that factual nominative reference to "SOC 2" and bare identifiers (`A1.1`, `C1.1`, `PI1.1`, `P1.1`, etc.) remains within nominative fair use and does not trigger AICPA trademark licensing demands.

## Requirement structure and count

The full 2017 Trust Services Criteria contain **61 criteria** across five categories: **33** mandatory Security (Common Criteria, `CC1.1`–`CC9.2`, already in `aicpa-soc2-security-2017.json`) plus **28 additional leaf criteria** across the four optional categories:

| Category | Series / Parent Headings | Leaf Criteria Identifiers | Leaf Count |
|---|---|---|---:|
| **Availability** | `A1` | `A1.1`, `A1.2`, `A1.3` | **3** |
| **Confidentiality** | `C1` | `C1.1`, `C1.2` | **2** |
| **Processing Integrity** | `PI1` | `PI1.1`, `PI1.2`, `PI1.3`, `PI1.4`, `PI1.5` | **5** |
| **Privacy** | `P1.0`–`P8.0` (8 topic series) | `P1.1`; `P2.1`; `P3.1`–`P3.2`; `P4.1`–`P4.3`; `P5.1`–`P5.2`; `P6.1`–`P6.7`; `P7.1`; `P8.1` | **18** |
| **Total (Additional Categories)** | **11 headings** | `A1.1`–`P8.1` | **28** |

*Verification note:* Because the official AICPA PDF (`Trust-services-criteria.pdf`) is gated behind a free account login, the complete identifier list and counts were cross-verified from the NIST Privacy Framework Resource Repository's AICPA 2017 TSC (with 2022 Revised Points of Focus) crosswalk workbook (which lists all 33 CC + 28 additional leaf criteria = 61 total, plus the 8 `P1.0`–`P8.0` Privacy series headings).

## Machine-readable source

- **Status:** `not_found` (no official, openly licensed machine-readable catalog exists).
- AICPA distributes the 2017 TSC as a gated PDF (`Trust-services-criteria.pdf`, 554.3 KB) and distributes its own framework mappings as gated Excel spreadsheets (`.xlsx`) under AICPA copyright.
- No official AICPA Trust Services Criteria OSCAL, JSON, or OLIR catalog was found on NIST CSRC (`csrc.nist.gov`) as of 5 December 2026.

## Crosswalks

Official AICPA-published crosswalks exist on `aicpa-cima.com`, but all are **gated** (member login or free account login) and **copyrighted by AICPA** (cannot be redistributed as `crosswalk-*.json`):

1. **AICPA 2017 TSC to ISO 27001** (`trust-services-map-to-iso-27001.xlsx`, May 4, 2018, March 2020 TSC updates) — **AICPA Member Access only** (`gated`), copyrighted. Note: predates ISO/IEC 27001:2022; no public AICPA 27001:2022 mapping page was found.
2. **AICPA 2017 TSC to NIST CSF** (`trust-services-map-to-nist-csf.xlsx`, May 4, 2018, March 2020 TSC updates) — **Free Account Access** (`gated`), copyrighted. Note: predates NIST CSF 2.0.
3. **AICPA 2017 TSC to NIST SP 800-53** (`tsc_to_nist_800-53.xlsx`, Jan 22, 2020; description references 2022 Revised Points of Focus) — **Free Account Access** (`gated`), copyrighted.
4. **AICPA 2017 TSC to GDPR** (`2017-tsc-mapping-to-gdpr.xlsx`, Oct 7, 2020, March 2020 TSC updates) — **Free Account Access** (`gated`), copyrighted.
5. **NIST Privacy Framework Resource Repository — AICPA 2017 TSC Crosswalk** (posted Nov 21, 2023, updated Jan 12, 2024): Publicly downloadable `.xlsx` hosted on NIST's GitHub (`usnistgov/PrivacyFrmwkResources`), contributed by an individual in a personal capacity (not US federal work and not AICPA-authored). The repository lacks an open-reuse LICENSE file and the workbook includes AICPA criterion wording, so it **cannot** be reused as an openly licensed `crosswalk-*.json`.

## Starter-control fit (judgement)

*Judgement evaluated against the 66 starter controls in `context/product/library.json` (version 8):*

Overall, **19–21 of the 28 additional criteria (~68%–75%)** are substantially covered by Open Compliance's existing 66 starter controls, with stark differences by category:

- **Availability (`A1.1`–`A1.3`): 3 / 3 (high fit).** Existing controls `capacity-and-redundancy`, `backups`, `backup-policy`, `equipment-protection`, `business-continuity`, `business-continuity-policy`, and `logging-and-monitoring` already map closely to capacity monitoring, environmental/backup/recovery infrastructure, and recovery testing.
- **Confidentiality (`C1.1`–`C1.2`): 2 / 2 (high fit).** Existing controls `information-classification`, `confidentiality-terms`, `access-control-rules`, `encryption`, `data-leakage-prevention`, `deletion-and-disposal`, and `records-protection` cover identifying, protecting, and disposing of confidential data.
- **Privacy (`P1.1`–`P8.1`): ~14 / 18 (good fit).** Open Compliance's 13 GDPR starter controls (`privacy-notices`, `lawful-basis`, `privacy-by-design`, `processing-records`, `data-subject-requests`, `processing-arrangements`, `breach-notification`, `international-transfers`, `privacy-accountability`, `data-protection-policy`, `impact-assessments`, `data-protection-officer`, `automated-decisions`) plus `deletion-and-disposal`, `records-protection`, `information-classification`, and `supplier-security` cover notice (`P1.1`), choice/consent (`P2.1`), collection minimization (`P3.1`), use/retention/disposal (`P4.1`–`P4.3`), individual access/correction (`P5.1`–`P5.2`), third-party agreements and breach notification (`P6.1`, `P6.3`–`P6.6`). Gaps remain in individualized disclosure logging/accounting (`P6.2`, `P6.7`), explicit personal-data accuracy verification (`P7.1`), privacy complaint/dispute handling (`P8.1`), and verifying third-party collection sources (`P3.2`).
- **Processing Integrity (`PI1.1`–`PI1.5`): ~1–2 / 5 (low fit).** While `secure-development`, `security-testing`, `change-approval`, `backups`, and `records-protection` support software and storage reliability, the starter library has no controls for operational processing specifications, input validation/error handling, transaction reconciliation, or output completeness checks.

## New controls it would need (judgement)

To deliver strong starter-library coverage across all four additional categories, Open Compliance would need roughly **8 new starter controls**:

1. **Processing integrity specifications and SLAs** (`PI1.1`) — defining data-quality, timeliness, and accuracy objectives for covered pipelines/services.
2. **System input validation and error handling** (`PI1.2`) — enforcing schema, completeness, authorization, and rejection/retry checks on ingested data.
3. **Processing completeness and reconciliation** (`PI1.3`) — verifying batch/transaction processing accuracy, exception queues, and automated/manual reconciliations.
4. **System output verification and authorized delivery** (`PI1.4`) — confirming outputs are complete, accurate, and routed only to intended recipients.
5. **Data storage integrity and archival verification** (`PI1.5`) — checking database/record integrity constraints and verifying stored/archived data against corruption.
6. **Third-party personal data disclosure log and accounting** (`P6.2`, `P6.7`) — logging disclosures of personal data to third parties beyond activity-level RoPA entries and answering individual accounting requests.
7. **Personal data quality and accuracy review** (`P7.1`) — periodic checks and procedures to keep stored personal information accurate, complete, and up to date.
8. **Privacy inquiry, complaint, and dispute resolution** (`P8.1`) — tracking, investigating, and resolving privacy complaints and disputes with root-cause follow-up.

*(Optional refinements: add explicit RTO/RPO SLA tracking evidence to `capacity-and-redundancy`/`business-continuity` for `A1`, and NDA/customer confidentiality commitment tracking to `information-classification`/`deletion-and-disposal` for `C1`.)*

## Recommendation

**Recommendation: `codes_only`** (identifiers + independently written short project titles, matching `aicpa-soc2-security-2017.json`, with no copied AICPA text).

**Reason:**
1. **Copyright prevents `full_pack`:** AICPA reserves all copyrights in the Trust Services Criteria and sells commercial licenses for the criteria text; Open Compliance cannot ship official wording or Points of Focus.
2. **Strong product fit for `codes_only`:** Customers already using Open Compliance's SOC 2 Security pack very frequently add Availability and Confidentiality (and selectively Privacy or Processing Integrity). Shipping the 28 identifiers (`A1.1`–`A1.3`, `C1.1`–`C1.2`, `PI1.1`–`PI1.5`, `P1.1`–`P8.1`) as modular optional packs (or selectable categories extending `aicpa-soc2-security-2017`) with project-written short titles and clear `sourceNote`/`licenceNote` disclaimers matches the exact legal posture of the shipped Security and ISO 27001 packs, while Availability and Confidentiality require almost zero new starter controls.
3. **Two prerequisites before release:** (a) obtain legal confirmation on nominative fair use of the `SOC 2` mark given AICPA's software-tool trademark licensing statement on `licensing-for-teams`, and (b) version the pack explicitly as `2017` so a clean `2027` successor pack can be prepared after ASEC finalizes the Proposed 2027 Trust Services Criteria (comment deadline Jan 15, 2027; proposed effective date Dec 31, 2027).
