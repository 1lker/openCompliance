# Framework research — PCI DSS v4.0.1

**Issue:** IAN-190  
**Framework ID:** `pci-dss-4`  
**Date researched:** 2026-12-05  

## Who needs it

Any organization globally that stores, processes, or transmits payment **cardholder data (CHD)** and/or **sensitive authentication data (SAD)**, or whose systems could impact the security of the **cardholder data environment (CDE)**. Per PCI SSC, this includes merchants, payment processors, acquirers, issuers, and third-party service providers (TPSPs). Compliance validation (via Report on Compliance [ROC] by a Qualified Security Assessor [QSA] or Self-Assessment Questionnaire [SAQ] + Attestation of Compliance [AOC]) is enforced contractually by payment brands and acquirers rather than by PCI SSC itself.

## Issuer and edition

- **Issuer:** PCI Security Standards Council, LLC (PCI SSC).
- **Edition in force (as of 5 December 2026):** **PCI DSS v4.0.1**, published **11 June 2024** as a limited revision to PCI DSS v4.0 (published March 2022). PCI DSS v4.0.1 made formatting, typographical, and applicability/guidance clarifications with **no additional or deleted requirements**.
- **Version verification (Dec 2026):** Confirmed from PCI SSC's Document Library featured standards, PCI Perspectives blog (through November 2026), and PCI SSC's 2025 Annual Report (published January 2026) that **no v4.0.2, v4.1, or v5.0** has been released; **PCI DSS v4.0.1** remains the sole active version following the retirement of PCI DSS v4.0 on **31 December 2024**.
- **Official source:** [PCI SSC Document Library (PCI DSS)](https://www.pcisecuritystandards.org/document_library/?category=pcidss) (`gated` behind a mandatory clickwrap Standards License Agreement) and [PCI DSS Standard Overview](https://www.pcisecuritystandards.org/standards/pci-dss/).

## Dates to come (and milestones passed)

- **31 December 2024 (passed):** PCI DSS v4.0 retired; PCI DSS v4.0.1 became the only active supported version.
- **31 March 2025 (passed — now mandatory):** All **51 future-dated requirements** introduced in v4.0/v4.0.1 (previously best practices, including e-skimming script/tamper controls `6.4.3`/`11.6.1`, CDE-wide MFA `8.4.2`, automated log review `10.4.1.1`, authenticated internal scans `11.3.1.2`, and Targeted Risk Analyses `12.3.1`) became **fully effective and mandatory** for all assessments.
- **3 June – 20 July 2026 (passed early RFC):** PCI SSC conducted a six-week stakeholder Request for Comments (RFC) on PCI DSS v4.0.1 to kick off the **next iteration of PCI DSS**, soliciting input on future technology and **AI innovation**.
- **Upcoming (TBD):** No draft version number, publication date, or transition deadline for the post-v4.0.1 iteration had been announced publicly as of 5 December 2026. PCI SSC's 2025 Annual Report (January 2026) also notes on its Target State Standards Roadmap that **PCI 3DS Core** may be consolidated into PCI DSS in a future revision.

## Licence verdict

- **Verdict:** `copyrighted_no_text_reuse` — **do not ship official PCI DSS requirement text, testing procedures, guidance, or SAQ/ROC templates**; **no `requirements.json`** is written in this research run.
- **Primary licence sources:**
  - [PCI SSC Terms and Conditions](https://www.pcisecuritystandards.org/terms_and_conditions/) (Last Updated 12 August 2020; read 2026-12-05): Permits viewing, downloading, and printing PCI SSC Content *"solely for your own personal, non-commercial, review, study and informational purposes"*, and states that except under a separate written agreement users *"may not publish, distribute, copy, assign, license, sublicense, transfer, sell, prepare of derivative works of, or use for any non-personal purpose, any Content"*.
  - [PCI SSC Materials License Agreement Request](https://programs.pcissc.org/mla_registration.aspx) (read 2026-12-05): Explicitly states that all documents and materials accessible from PCI SSC (including the Document Library) *"may not be copied or otherwise used without the separate permission of PCI SSC in each instance"*, and requires submitting a formal Materials License Agreement (MLA) request for any use outside the Standards License Agreement.
  - [PCI SSC Document Library](https://www.pcisecuritystandards.org/document_library/) (read 2026-12-05): Enforces a mandatory clickwrap Standards License Agreement (`awaiting_agreement`) before downloading PCI DSS v4.0.1 and related files (not accepted/bypassed per research safety rules).
  - Public PCI SSC Summary of Changes (`PCI-DSS-v3-2-1-to-v4-0-Summary-of-Changes-r1.pdf`, May 2022) carries the explicit notice *"© 2006 - 2022 PCI Security Standards Council, LLC. All rights reserved."*
- **Practical legal boundary for Open Compliance:**
  - Official PCI DSS requirement text, testing procedures, Customized Approach Objectives, guidance, and SAQ questions **cannot** be copied or distributed without a written PCI SSC Materials License Agreement.
  - Shipping only factual requirement identifiers (`1`–`12`, sub-requirement numbers, `A1`–`A3`) with independently written short project paraphrases and prominent `sourceNote`/`licenceNote` disclaimers mirrors Open Compliance's existing copyrighted-standard pattern (`iso-iec-27001-2022.json`, `aicpa-soc2-security-2017.json`), though legal review of nominative use of PCI SSC trademarks and whether PCI SSC asserts MLA requirements for software tools mapping requirement codes is advisable.

## Requirement structure and count

PCI DSS v4.0.1 is organized hierarchically into **6 control objectives** and **12 Principal Requirements**, subdivided into multi-level numbered requirements (e.g., `1.2.1`, `6.4.3`, `8.3.6`, `11.6.1`, `12.5.2.1`), plus **3 additional requirement appendices**:

- **12 Principal Requirements:**
  - **Req 1:** Network security controls
  - **Req 2:** Secure configurations for system components
  - **Req 3:** Protection of stored account data
  - **Req 4:** Strong cryptography for cardholder data in transit over open, public networks
  - **Req 5:** Protection against malicious software
  - **Req 6:** Secure systems and software development and maintenance
  - **Req 7:** Restriction of access by business need to know
  - **Req 8:** User identification and authentication
  - **Req 9:** Physical access restriction to cardholder data
  - **Req 10:** Logging and monitoring of access to system components and cardholder data
  - **Req 11:** Regular security testing of systems and networks
  - **Req 12:** Organizational information security policies and programmes
- **3 Additional Requirement Appendices:**
  - **Appendix A1:** Additional requirements for Multi-Tenant Service Providers (logical tenant separation, semi-annual isolation penetration testing, incident/vulnerability reporting).
  - **Appendix A2:** Additional requirements for entities using SSL/Early TLS for existing card-present POS/POI terminal connections (`A2.1.1`–`A2.1.3`).
  - **Appendix A3:** Designated Entities Supplemental Validation (DESV), for entities designated by a payment brand or acquirer.
  - *(Appendices B–G cover Compensating Controls, Compensating Controls Worksheet, Customized Approach, Sample Template references, Software Security Framework alignment, and Glossary.)*
- **Verified counts from PCI SSC primary sources:**
  - **12** Principal Requirements + **3** additional requirement appendices (`A1`–`A3`).
  - **64 new requirements** introduced in v4.0 (unchanged in v4.0.1): **53** applicable to all entities, **11** to service providers only; **13** effective immediately in v4.0 and **51** effective **31 March 2025** (all now mandatory).
  - **Exact leaf sub-requirement count:** `gated` (the full v4.0.1 PDF sits behind the Document Library clickwrap gate; secondary industry guides typically cite roughly **280–300+** granular sub-requirements across Requirements 1–12 and Appendices A1–A3 depending on counting rules — logged in `gaps.md`).
  - **Compliance approaches & SAQ scoping:** Entities may satisfy requirements via the **Defined Approach** (or Compensating Controls) or the **Customized Approach** (requiring a Targeted Risk Analysis under `12.3.2`). Smaller merchants often assess against a subset via **Self-Assessment Questionnaires** (SAQ A, A-EP, B, B-IP, C, C-VT, P2PE, D-Merchant, D-Service Provider).

## Machine-readable source

- **Status:** `not_found` (no official, openly licensed machine-readable requirement catalog).
- PCI SSC distributes PCI DSS v4.0.1, ROC, SAQs, and the Prioritized Approach Tool via its gated Document Library (PDF/DOCX/XLSX under PCI SSC copyright).
- NIST's OLIR catalog hosts Informative Reference #183 mapping NIST CSF 2.0 to PCI DSS v4.0.1 Defined Approach Requirements, but it is a CSF mapping rather than an open standalone PCI DSS catalog, and its licence metadata could not be verified statically from the Angular SPA.

## Crosswalks

1. **PCI SSC Mapping: PCI DSS v4.0.1 to NIST Cybersecurity Framework 2.0** (published **23 July 2026** by the PCI SSC Board of Advisors, updating PCI SSC's 2019 CSF v1.1 mapping): Announced on [PCI Perspectives blog](https://blog.pcisecuritystandards.org/mapping-pci-dss-v4.0.1-to-the-nist-cybersecurity-framework-2.0); includes a one-page Executive Brief, an At-A-Glance Summary, and the full mapping document. The full mapping sits behind the **gated** PCI SSC Document Library clickwrap and is **copyrighted by PCI SSC** (`canReuse: false`).
2. **NIST OLIR Informative Reference #183 (PCI DSS v4.0.1 Defined Approach Requirements to NIST CSF 2.0):** Listed on [NIST CSRC OLIR Catalog](https://csrc.nist.gov/projects/olir/informative-reference-catalog/details?referenceId=183) and highlighted in NIST's February 2026 CSF 2.0 blog. Because the Angular SPA details/licence metadata were not statically fetchable and PCI DSS text remains subject to PCI SSC copyright, no `crosswalk-*.json` is written (`canReuse: false`).
3. **ISO/IEC 27001:2022 / SOC 2:** No official PCI SSC-published crosswalk from PCI DSS v4.0.1 to ISO/IEC 27001:2022 or AICPA SOC 2 was found on `pcisecuritystandards.org`.

## Starter-control fit (judgement)

*Judgement evaluated against the 66 starter controls in `context/product/library.json` (version 8):*

Overall, Open Compliance's 66 starter controls cover roughly **50%–60%** of general security themes across PCI DSS Principal Requirements 1–12, leaving **~40%–50%** requiring PCI-prescriptive or payment-domain controls (and only ~20% coverage of Appendices A1–A3):

- **Strongest fit (65%–80%):** Req 7 (access control/reviews), Req 5 (malware protection — needs explicit anti-phishing tech `5.4.1` & removable-media rules), Req 12 (policies, risk, awareness, TPSP governance — needs PCI scoping, TRAs, and responsibility matrices), and Req 8 (authentication & MFA — needs CDE-wide MFA, interactive system accounts, and no hardcoded credentials).
- **Partial fit (50%–60%):** Req 1 (network security — needs CDE diagrams & semi-annual NSC ruleset reviews), Req 2 (configurations — needs vendor-default removal & primary-function separation), Req 4 (transit crypto — needs trusted cert/key inventory & messaging bans), Req 6 (secure SDLC/patching — needs e-skimming script controls `6.4.3`, WAF `6.4.1`/`6.4.2`, 30-day critical-patch SLA), Req 9 (physical — needs POI/POS tamper inspections & 90-day video retention), and Req 10 (logging — needs automated daily review `10.4.1.1`, 12-month retention, and control-failure alerting `10.7.2`/`10.7.3`).
- **Weakest fit (20%–35%):** Req 3 (PAN/SAD rules, masking/tokenization, split-knowledge cryptographic key management), Req 11 (quarterly ASV scans, authenticated internal scans, annual pen-testing & segmentation testing, rogue-AP detection, FIM, payment-page tamper alerting `11.6.1`), and Appendices A1–A3 (multi-tenant isolation testing, POS SSL/early TLS migration, DESV).

## New controls it would need (judgement)

To make a PCI DSS v4.0.1 pack genuinely useful for payment-handling teams, Open Compliance would need roughly **11 new starter-control groups**:

1. **CDE scope confirmation and cardholder data-flow diagrams** (Req 1.2.4, 12.5.2, 12.5.2.1 — annual or 6-month for TPSPs).
2. **Targeted Risk Analyses (TRAs)** (Req 12.3.1, 12.3.2 — for flexible-frequency requirements and Customized Approach controls).
3. **Stored account data (PAN/SAD) governance & key management** (Req 3.2–3.7 — SAD non-retention, PAN discovery/purge, masking/tokenization, split-knowledge/dual-control key lifecycle).
4. **Payment-page script authorization and tamper detection (e-skimming)** (Req 6.4.3, 11.6.1).
5. **Web application attack detection (WAF) and 30-day critical vulnerability patching SLA** (Req 6.3.3, 6.4.1–6.4.2).
6. **CDE-wide MFA, interactive system/application account governance, and no-hardcoded-credentials checks** (Req 8.4.2, 8.6.1–8.6.3).
7. **POI/POS terminal inventory and periodic physical tamper inspections** (Req 9.5.1).
8. **Automated daily log review, 12-month log retention, and critical security-control failure detection/response** (Req 10.4.1.1, 10.5.1, 10.7.2–10.7.3).
9. **Quarterly ASV external scans, authenticated internal scans, annual pen-testing & CDE segmentation tests, wireless rogue-AP checks, and FIM** (Req 11.2–11.5).
10. **TPSP PCI DSS responsibility matrix and annual cryptographic-cipher & EOL hardware/software reviews** (Req 12.3.3, 12.3.4, 12.8–12.9).
11. **Multi-tenant logical separation and semi-annual isolation testing** (Appendix A1, for cloud/SaaS service providers).

## Recommendation

**Recommendation: `codes_only`** (factual requirement identifiers + independently written short project paraphrases, with no copied PCI SSC text).

**Reason:**
1. **Strict copyright precludes `full_pack`:** PCI SSC reserves all copyrights, limits downloads to personal non-commercial review, and requires a separate Materials License Agreement (`programs.pcissc.org/mla_registration.aspx`) to copy or reuse any PCI SSC document content.
2. **High commercial demand makes `codes_only` worthwhile:** PCI DSS v4.0.1 is a top customer-requested framework for fintech, e-commerce, and SaaS teams, and all 51 future-dated v4.x requirements are now active (since 31 March 2025). Shipping identifiers (Requirements 1–12, sub-requirement codes, optional Appendices A1–A3, ideally with SAQ-profile filters such as SAQ A / SAQ A-EP / SAQ D) paired with project-written short titles and clear `sourceNote`/`licenceNote` disclaimers aligns with Open Compliance's ISO 27001 and SOC 2 packs.
3. **Caveats before shipping:** (a) confirm with legal counsel that nominative reference to `PCI DSS` and bare identifiers does not require a PCI SSC Materials License Agreement or infringe PCI SSC trademarks, (b) budget for ~11 payment-specific starter-control additions (since existing generic controls only cover ~50%–60%), and (c) version the pack as `4.0.1` in anticipation of PCI SSC's next iteration (early RFC ran June–July 2026).
