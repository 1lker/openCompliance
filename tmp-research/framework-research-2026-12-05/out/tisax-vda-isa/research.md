# Framework research — TISAX (ENX) and VDA ISA Catalogue

## Who needs it

**TISAX** (Trusted Information Security Assessment Exchange) is the European and global automotive industry's mutual-recognition assessment and exchange mechanism for information security, prototype protection, and processor data protection, built on the **VDA ISA** (Information Security Assessment) catalogue ([ENX TISAX](https://www.enx.com/en-US/TISAX/), [ENX ISA](https://www.enx.com/en-US/TISAX/ISA/), read 2026-12-05).

It is required by European (especially German) automotive OEMs and Tier-1 suppliers for suppliers, engineering partners, IT/cloud service providers, software developers, and testing/event agencies handling sensitive OEM data, availability-critical production links, physical prototypes, or personal data processed on behalf of OEMs. As of July 2026, ENX reports more than 21,000 locations assessed under TISAX ([ENX ISA2027 announcement](https://www.enx.com/en-US/news/isa2027/), read 2026-12-05).

## Issuer and edition

- **Governance & catalogue authorship:** **ENX Association** (French Law of 1901 association, No. W923004198, Boulogne-Billancourt / Frankfurt) governs TISAX and maintains the ISA catalogue through its **ENX Working Group ISA**.
- **Publication & Data Protection ownership:** **Verband der Automobilindustrie e.V. (VDA)** publishes the catalogue as **VDA ISA** and owns and copyrights the *Data Protection* module ([`isa2027-en.xlsx`](https://enx.com/isa2027-en.xlsx), `License` tab, read 2026-12-05).
- **Editions in force / transitioning:**
  - **VDA ISA 6.0.3 (English, 25 April 2024):** Active for assessments ordered during 2026.
  - **VDA ISA 2027 / 2027.1 (English authoritative; German translation added 1 October 2026):** Published **1 July 2026** (editorial update `2027.1` on **1 October 2026**), marking ENX/VDA's move from sequential version numbers (`6.0.x`) to an annual year-based naming scheme ([ENX ISA2027](https://www.enx.com/en-US/news/isa2027/), [ENX ISA2027.1](https://www.enx.com/en-US/news/isa-2027.1/), read 2026-12-05). Key changes in ISA 2027 include updated NIST CSF 2.0 and ISO/IEC 27001:2022 mappings (removing ISO 27001:2013), strengthened supplier security verification for high/very-high protection needs, executive awareness training clarification, and a complete restructuring of Prototype Protection from 5 subgroups down to 2.
  - **TISAX Participant Handbook v2.8** (13 March 2025) and **TISAX Participation General Terms and Conditions v3.0.2** (12 July 2023).

## Dates

- **1 July 2026:** VDA ISA 2027 (English) published.
- **1 October 2026:** VDA ISA 2027.1 published (German version released alongside editorial English refresh).
- **1 January 2027:** **VDA ISA 2027.1 becomes mandatory** for all TISAX assessments ordered in 2027 ([ENX ISA2027](https://www.enx.com/en-US/news/isa2027/), read 2026-12-05).
- **March 2027:** ENX's ISA page states March is the final month to open an initial assessment under the former ISA version (ISA 6.0.3) ([ENX ISA](https://www.enx.com/en-US/TISAX/ISA/), read 2026-12-05).
- **Summer 2027 -> 1 January 2028:** VDA ISA 2028 scheduled for summer 2027 publication and 1 January 2028 effectiveness, establishing a recurring annual cycle.
- **Label validity:** TISAX assessment results and labels remain valid for a maximum of **36 months (3 years)** regardless of annual ISA catalogue releases ([TISAX Participation GTC v3.0.2](https://www.enx.com/tisaxgtcen.pdf) Section XII.1, read 2026-12-05).

## Licence verdict

**Verdict: `conditional_restricted_derivatives` — VDA ISA workbook is licensed under CC BY-ND 4.0 + custom Section 9 ('Distribution of Derivatives'); ENX TISAX Handbook, GTC, and NIS2 mapping are All Rights Reserved.**

Earlier research had not located the VDA ISA licence. Direct inspection of the public, ungated official Excel workbooks (`https://enx.com/isa2027-en.xlsx` and `https://www.enx.com/isa6-en.xlsx`, `License` tab, read 2026-12-05) establishes the exact terms:

1. **VDA ISA 2027.1 (and ISA 6.0.3) workbook:**
   - **Copyright:** `© 2026 ENX Association` for the ISA catalogue; *"The Tab 'Data Protection' is provided, owned and copyrighted by VERBAND DER AUTOMOBILINDUSTRIE e. V. (VDA)"*.
   - **Licence:** *"Creative Commons Attribution - No Derivative Works 4.0 International Public License"* (**CC BY-ND 4.0**) **plus a custom Section 9 ("Distribution of Derivatives")** not part of the Creative Commons licence:
     - **Commercial verbatim sharing permitted:** You may copy and redistribute the material in any medium or format *"for any purpose, even commercially"*, including technical format conversions under CC BY-ND 4.0 Section 2(a)(4), with attribution, copyright notice, licence link, and warranty disclaimer, and without imposing downstream restrictions (Section 2(a)(5)(B)).
     - **Derivatives restricted by custom Section 9:** Modified material may be distributed ONLY if: (1) *"marked as a modified version not approved by the Licensor"*, (2) *"the license terms have not been modified"*, and (3) *"any logos and/or trademarks of the Licensor have been removed"*. Furthermore, Section 4(b) classifies databases claiming sui generis database rights over substantial portions of the catalogue as Adapted Material.
   - **Implication for Open Compliance (Apache 2.0):** Because Section 9 prohibits modifying the licence terms (preventing Apache 2.0 relicensing of adapted text) and requires removing all Licensor logos and trademarks (`ENX`, `TISAX`, `VDA`) from any modified derivative, Open Compliance **must not** copy VDA ISA requirement text into an Apache-2.0-licensed pack. No `requirements.json` or `crosswalk-*.json` is written from the workbook text in this research pass.
2. **ENX TISAX trademarks & supporting publications (strictly proprietary):**
   - *TISAX Participant Handbook v2.8* (`https://www.enx.com/handbook/TISAX%20Participant%20Handbook.pdf`, p. 2): *"All rights reserved by ENX Association. ENX, TISAX, and their respective logos are registered trademarks of ENX Association."*
   - *TISAX Participation GTC v3.0.2* (`https://www.enx.com/tisaxgtcen.pdf`, Sections XII.2, XIII.1, XVII.4): TISAX trademark use is limited to registered participants with valid Assessment Results.
   - *NIS2 fulfilment through TISAX* (`https://www.enx.com/TISAX-NIS2-en.pdf`, p. 2): *"Any use, reproduction, or distribution of the material without prior written permission is strictly prohibited."*
   - *ENX website* (`https://www.enx.com/en-US/imprint/`): copyrighted; reproduction requires prior written consent.

## Requirement structure and count

VDA ISA 2027.1 contains **77 active controls** across three modules (down from **79 active controls** in ISA 6.0.3), plus 1 superseded placeholder row (`3.1.2`):

| Module | Subgroups | Active Controls (ISA 2027.1) | Active Controls (ISA 6.0.3) | Scoring |
|---|---|---|---|---|
| Information Security (Groups 1–7) | 1–7 (with subgroups 1.1–1.6, 4.1–4.2, 5.1–5.3) | 45 (+1 superseded placeholder `3.1.2`) | 45 (+1 superseded `3.1.2`) | 0–5 maturity scale (target 3 'Established'); must / should / high / very high / SGA columns |
| Prototype Protection (Group 8) | 8.1 Organizational requirements (13), 8.2 Physical & Environmental Security (7) | 20 | 22 (was 8.1–8.5) | 0–5 maturity scale (target 3) |
| Data Protection (Group 9, VDA-owned) | 9.1–9.8 (GDPR Art. 28 processor duties) | 12 | 12 | Fulfilled / not fulfilled (cannot be assessed without Information Security) |
| **Total** | | **77 active** (78 rows) | **79 active** (80 rows) | |

**TISAX Assessment Levels (AL1–AL3) and Assessment Objectives** (*TISAX Participant Handbook v2.8*, Section 4.3.3.5, Tables 4–5, pp. 36–41):
- **AL1:** Existence check of self-assessment only; low trust; not used in TISAX exchange.
- **AL2:** Plausibility check of self-assessment and evidence plus remote interview by an ENX-accredited audit provider. An optional full-remote variant (**AL 2.5**) allows later upgrading to AL3 by adding on-site inspection only. Applies to: *Info high*, *Confidential*, *High availability*, *Test vehicles*, *Proto events*, and *Data* (GDPR Art. 28).
- **AL3:** Comprehensive verification including document/evidence review, planned interviews, on-site observation of local conditions and process execution, and unplanned staff interviews. Applies to: *Info very high*, *Strictly confidential*, *Very high availability*, *Proto parts*, *Proto vehicles*, and *Special data* (GDPR Art. 28 special categories). Higher assessment levels automatically subsume lower levels.

## Machine-readable source

- **Available and ungated:** ENX hosts the official Excel workbooks directly without login or forms at `https://enx.com/isa2027-en.xlsx` (ISA 2027.1 EN) and `https://www.enx.com/isa6-en.xlsx` (ISA 6.0.3 EN), plus redline workbooks (`https://www.enx.com/en-US/TISAX/downloads/`).
- **Licence:** CC BY-ND 4.0 + Section 9 restricted derivatives (see Licence verdict above).

## Crosswalks

1. **Embedded standard references in VDA ISA 2027.1 (`Information Security` tab, Columns O & P):**
   - **ISO/IEC 27001:2022:** Mapped on **44 of 45 active Information Security controls** (all except `5.3.4`, which maps to ISO/IEC 27017 and NIST CSF 2.0). ISO/IEC 27001:2013 references were removed in ISA 2027.
   - **NIST CSF 2.0:** Mapped on **34 of 45** active IS controls (newly updated to CSF 2.0 in ISA 2027).
   - **ISA/IEC 62443-2-1:** Mapped on **30 of 45** active IS controls (OT security).
   - **ISO/IEC 27017:** Mapped on **3** IS controls (`1.3.3`, `5.3.3`, `5.3.4`).
   - **Implementation guidance references (Column P):** BSI-Standard 200-2, BSI IT-Grundschutz-Compendium, and NIST SP 800-53 Rev. 5.
   - *Licence:* Covered by the workbook's CC BY-ND 4.0 + Section 9 licence; not extracted into an Apache-2.0 `crosswalk-*.json` due to Section 9 derivative/licence-preservation and database-right conditions.
2. **NIS2 fulfilment through TISAX (`https://www.enx.com/TISAX-NIS2-en.pdf`, v1, 24 April 2025, based on ISA 6):**
   - Official ENX WG ISA analysis mapping TISAX/ISA 6 to NIS2 Directive Articles 20–29.
   - *Licence:* **All rights reserved by ENX Association** (reproduction or distribution prohibited without prior written permission). Cannot be shipped as a crosswalk file.
3. **SOC 2:** No official ENX/VDA mapping to SOC 2 was found.

## Starter-control fit (judgement)

*Judgement comparing the 66 starter controls in `context/product/library.json` against VDA ISA 2027.1's 77 active controls:*

- **Information Security (45 active controls):** Very strong overlap — roughly **40 of 45 (~89%)** are substantially or partially covered, reflecting that 44 of 45 IS controls map directly to ISO/IEC 27001:2022 (which Open Compliance already ships and maps across its 66 starter controls).
- **Data Protection (12 active controls):** Strong overlap — roughly **10 of 12 (~83%)** align closely with Open Compliance's GDPR starter controls (`data-protection-policy`, `data-protection-officer`, `processing-records`, `impact-assessments`, `processing-arrangements`, `international-transfers`, `data-subject-requests`, `breach-notification`, `confidentiality-terms`, `awareness-training`).
- **Prototype Protection (20 active controls):** Very low overlap — only roughly **2 of 20 (~10%)** touch generic physical access (`physical-access`) and asset disposal (`deletion-and-disposal`).
- **Overall:** Approximately **52 of 77 active controls (~68%)** across the full catalogue, rising to **~88%** for typical IT/SaaS suppliers that only require Information Security and Data Protection labels without physical prototype handling.

## New controls it would need (judgement)

1. **Prototype Protection control family (`8.1.1`–`8.1.13`, `8.2.1`–`8.2.7`):** Prototype protection management, customer classification handling, secure workshops/garages, access logging/traceability, camouflage and public/track test-drive controls, prototype presentation/photo/film controls, prototype lifecycle tracking, and customer-directed disposal/return.
2. **OT / production-availability controls:** Operational technology security and rapid-recovery / high-availability continuity controls for *High availability* and *Very high availability* labels (aligned with ISA/IEC 62443).
3. **Protection-need tiering & 0–5 maturity scoring:** Support for differentiating *normal*, *high*, and *very high* additional requirements per control and recording 0–5 maturity levels (target 3) rather than binary pass/fail.
4. **Executive/leadership security awareness training** (explicitly emphasised in ISA 2027 control `2.1.3`) and **high/very-high supplier compliance verification** (strengthened in ISA 2027 controls `6.1.1` and `6.1.3`).
5. **GDPR Art. 28 controller-instruction tracking** (`9.8.1`) and **TISAX scope/label lifecycle tracking** (ENX Scope ID, Assessment Objective selection, AL2/AL2.5/AL3 audit prep, and 36-month label renewal).

## Recommendation

**Recommendation: `codes_only` (control identifiers + original project-written short titles, targeting VDA ISA 2027.1).**

**Reason:** Although VDA ISA 2027.1 is freely downloadable under **CC BY-ND 4.0 + custom Section 9**, shipping adapted or summarised VDA ISA wording under Section 9 forbids Apache 2.0 relicensing (licence terms must stay unmodified), triggers CC BY-ND database-right provisions, and requires removing all ENX/TISAX/VDA logos and trademarks from modified material. Following Open Compliance's established pattern for ISO/IEC 27001:2022 and SOC 2 (`codes_only`: control identifiers `1.1.1`–`9.8.1` with original project-written short titles and clear nominative attribution) cleanly avoids derivative-licence and trademark conflicts while enabling automotive suppliers to map Open Compliance's existing ISO 27001/GDPR starter controls to VDA ISA 2027.1. If the product owner specifically wants verbatim ISA text or embedded ISO/NIST mappings inside the app, legal review should evaluate shipping an isolated verbatim dataset under ENX/VDA's unmodified CC BY-ND 4.0 + Section 9 notice (or letting operators import the official `isa2027-en.xlsx` locally).
