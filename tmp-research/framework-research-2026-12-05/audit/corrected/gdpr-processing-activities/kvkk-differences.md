# KVKK vs. GDPR Differences — Processing Activity Presets (Pass 2 Audit)

This guide documents primary-sourced operational differences between **EU/UK GDPR** and Turkey's **Personal Data Protection Law No. 6698 (KVKK)** (as amended by Law No. 7499, effective 1 June 2024) across all **19** audited processing-activity presets in [processing-activities.json](processing-activities.json).

All citations below were verified directly against `mevzuat.gov.tr`, `resmigazete.gov.tr`, and `kvkk.gov.tr` on **2026-12-05** (see [sources.md](sources.md) for every URL and note). Pass-1 errors — including the misattribution of Law No. 6563 e-commerce retention and İYS to Art. 12 instead of **Art. 11** and the Pass-1 `kvkk.gov.tr` TLS failure — have been resolved.

---

## 1. Processing Record vs. VERBİS & Processing Inventory

| Dimension | GDPR (Art. 30) | KVKK (Art. 16 & Registry Regulation) |
|---|---|---|
| **Record format** | Internal Record of Processing Activities (RoPA), produced to supervisory authorities on request. | Two-tier structure for VERBİS-obliged controllers: (1) an internal **Personal Data Processing Inventory** (*Kişisel Veri İşleme Envanteri*) mapped to business processes, purposes, legal reasons, data categories, recipients, maximum retention periods, foreign transfers and security measures (Registry Reg Art. 5(ç), as amended RG 28/04/2019); and (2) public summary registration in the **Data Controllers' Registry (VERBİS)**. |
| **Exemption threshold** | Fewer than 250 employees, unless processing is likely to result in a risk, is not occasional, or involves Art. 9/10 data (Art. 30(5) — in practice most employers still keep a RoPA for HR/payroll). | **Board Decision No. 2025/1572** (04/09/2025, RG 01/10/2025 No. 33034, OCR-verified): exempts resident controllers whose main activity is *not* special-category processing if they have **<50 annual employees AND <100 million TRY annual financial balance-sheet total**; exempts controllers whose main activity *is* special-category processing if they have **<10 annual employees AND <10 million TRY annual balance-sheet total**. Non-resident controllers processing Turkish residents' data are not covered by the domestic size exemption and must register via a **Data Controller Representative** in Turkey (Registry Reg Art. 11). |
| **Contact role** | Data Protection Officer (DPO, Arts. 37–39) where mandatory; independent statutory role. | **Contact Person** (*irtibat kişisi*, Registry Reg Art. 4(1)(ç)): a Turkish-resident natural person entered in VERBİS to handle Authority communications and data subject queries. **Not a DPO** — carries no GDPR-style statutory independence or dismissal protection. |

> **Primary-source verification of Decision 2025/2393 (`tr-kvkk-2025-2393`, verified `2026-12-05` on `kvkk.gov.tr/Icerik/8577/...`):** By **Board Decision No. 2025/2393** of 25 December 2025 (announced 12 January 2026), the Board clarified that when assessing VERBİS exemption thresholds under Decision `2018/87` as amended by `2025/1572`, controllers keeping balance-sheet books are evaluated cumulatively on both annual employee count and annual financial balance-sheet total, whereas controllers **not** keeping balance-sheet books (which have no financial balance-sheet total under VUK Art. 192) are evaluated solely on the **annual employee count** criterion (`<50` general / `<10` main-activity special category). (Reconciled during the self-check pass with `out/kvkk/`.)

---

## 2. Retention, Periodic Destruction & Turkish Statutory Retention Periods

Under **KVKK Art. 7** and the **Regulation on Erasure, Destruction or Anonymisation of Personal Data** (RG 28/10/2017 No. 30224, amended RG 28/04/2019 No. 30758):

- **Retention & Destruction Policy:** Controllers obliged to register in VERBİS must adopt a written **Personal Data Retention and Destruction Policy** (*Kişisel Veri Saklama ve İmha Politikası*, Arts. 5–6) aligned with their processing inventory and declared VERBİS maximum periods (Registry Reg Art. 5(ğ)).
- **Periodic Destruction Cadence:** Unlike GDPR (which sets no fixed sweep interval), Turkish controllers with a policy must execute **periodic destruction** at intervals **not exceeding 6 months** (Art. 11(2)); controllers without a policy must destroy data within **3 months** of the obligation arising (Art. 11(3)).
- **Destruction Logs:** Every erasure, destruction or anonymisation operation must be recorded, and those destruction logs must be retained for **at least 3 years** (excluding other statutory obligations, Art. 7(3)).

### Verified Turkish Statutory Retention Periods (Primary Statutes)

Consistent with Binding Decision 4, these statutory periods bind in Turkey; the operator sets its own operational schedule per purpose above or alongside them.

| Statute (Primary Source) | Provision | Statutory Period / Duty | Relevant Presets |
|---|---|---|---|
| **Turkish Commercial Code (TTK) No. 6102** (`tr-ttk-82`) | Arts. 64(4), 82(5)–(6) | **10 years** from end of calendar year of last entry/document for commercial books (explicitly including share ledger, board resolution book and general assembly minutes book under Art. 64(4)), inventories, financial statements, commercial letters and supporting vouchers. | `billing-and-payments`, `payroll-and-benefits`, `corporate-registers`, `customer-accounts` |
| **Tax Procedure Law (VUK) No. 213** (`tr-vuk-253`) | Art. 253 | **5 years** starting from the calendar year following the year to which statutory tax books and supporting documents relate. | `billing-and-payments`, `payroll-and-benefits` |
| **Social Insurance and General Health Insurance Law No. 5510** (`tr-5510-86`) | Art. 86(2) | **10 years** starting from the beginning of the calendar year following the year to which workplace books, records and documents relate (30 years for public administrations); must be produced within 15 days upon SSI request. | `employee-administration`, `payroll-and-benefits` |
| **Turkish Labour Law No. 4857** (`tr-4857-75`) | Art. 75 | Mandatory duty to maintain an **employee personnel file** (*işçi özlük dosyası*) containing identity data and statutory documents and to protect confidentiality; Art. 75 fixes the duty to keep the file rather than a specific retention duration (employers coordinate with Law 5510's 10-year workplace record rule and limitation periods). | `employee-administration` |
| **Law No. 6563 on Regulation of Electronic Commerce** (`tr-6563`) | **Art. 11(3)** (last sentence, added by Law 7416/5) | **10 years** for electronic commerce service providers and intermediary service providers to retain transaction records (information, documents, books and electronic records). *(Corrects Pass-1 error citing Art. 12, which covers administrative fines.)* | `billing-and-payments` (and `customer-accounts` where acting as an e-commerce service/intermediary provider; JSON driver currently lives on `billing-and-payments`) |
| **Regulation on Commercial Communication & Commercial Electronic Messages** (`tr-iys-reg-2020`) | Art. 13(2) | **3 years** from the date consent validity ends for consent records, and **3 years** from recording date for other commercial electronic message records. | `marketing-email`, `sales-prospecting`, `events-and-webinars` |
| **Internet Law No. 5651** & **Collective Use Providers Regulation** (`tr-5651-logs`) | Arts. 5(3), 6(1)(b), 7(2); Reg Art. 4(1)(b) (RG 11/04/2017) | **2 years** electronic retention of internal IP distribution and MAC-address access logs by all internet collective use providers (including non-commercial workplaces and guest Wi-Fi networks); hosting providers 1–2 years (per regulation); access providers 6 months–2 years. | `employee-it-and-security-monitoring`, `security-logging-and-monitoring`, `office-cctv-and-visitor-logs` |
| **Erasure Regulation** (`tr-kvkk-erasure-reg`) | Art. 7(3) | **At least 3 years** for records of erasure, destruction and anonymisation operations. | `data-subject-request-handling` and all presets |

---

## 3. Lawful Bases & Explicit Consent

- **Structure (KVKK Art. 5):** Art. 5(1) states the baseline rule of explicit consent (*açık rıza*), and Art. 5(2) lists the non-consent legal grounds: **(a)** expressly provided for by law; **(b)** impossibility/vital interest; **(c)** directly related to establishment or performance of a contract; **(ç)** legal obligation of the controller; **(d)** made public by the data subject; **(e)** mandatory for establishment, exercise or protection of a right (notably broader and cleaner for civil/litigation preservation than GDPR's reliance on 6(1)(f)); and **(f)** legitimate interest of the controller without harming fundamental rights and freedoms.
- **No Consent Hierarchy & Anti-Bundling (`tr-kvkk-misconceptions-2`):** The KVKK Authority's *Doğru Bilinen Yanlışlar -II-* (KVKK Yayınları No: 66, March 2026) confirms that explicit consent has **no priority** over Art. 5(2) conditions — asking for explicit consent when another Art. 5(2) ground applies is misleading and unlawful (Q3); blanket consent covering multiple unrelated purposes is invalid (Q4); withdrawal cannot be harder than giving consent (Q7); and opt-out or pre-ticked pop-ups are not valid explicit consent (Q8, Q10).
- **Mandatory Separation (`tr-kvkk-inform-communique`):** Under Art. 5(f) of the 2018 Obligation to Inform Communiqué, where processing relies on explicit consent, the **obligation to inform** and the **explicit consent request** must be fulfilled **strictly separately** (reaffirmed by **Principle Decision No. 2026/347** of 18/02/2026, `tr-kvkk-2026-347`, prohibiting combined notice/consent texts or requesting consent to acknowledge a privacy notice).

---

## 4. Special Categories of Personal Data & Adequate Measures

- **Wider Catalogue (KVKK Art. 6(1)):** In addition to GDPR Art. 9 categories (race, ethnicity, political opinion, philosophical belief, religion/sect, health, sexual life, genetic and biometric data, union/association/foundation membership), KVKK Art. 6(1) **explicitly includes criminal convictions and security measures** (which sit in separate Art. 10 under GDPR) and **appearance and dress** (*kılık ve kıyafet*).
- **2024 Law No. 7499 Reform (Art. 6(3)):** Effective 1 June 2024, Law 7499 aligned Art. 6(3) much more closely with GDPR Art. 9(2), expanding non-consent grounds for all special-category data (including health and sexual life) to cover statutory provisions, impossibility/vital interest, data made public by the data subject, **establishment/exercise/protection of a right**, employment/OHS/social security legal obligations (Art. 6(3)(f)), and preventive medicine/healthcare under confidentiality — resolving the pre-2024 bottleneck where employers struggled to process employee health data without explicit consent.
- **Mandatory Board Adequate Measures (`tr-kvkk-2018-10`):** Unlike GDPR (which leaves Art. 32 measures risk-based), KVKK Art. 6(4) requires implementing the **specific technical and organisational checklist** set by **Board Decision No. 2018/10** (31/01/2018, RG 07/03/2018 No. 30353, OCR-verified):
  1. Separate, systematic security policy for special-category data;
  2. Regular staff training, confidentiality agreements, scoped access authorisations, periodic access reviews, and immediate revocation upon role change or departure;
  3. Cryptographic storage with keys kept in separate secure environments, transaction logging of all operations, regular security updates/tests, and **two-factor authentication (2FA)** for remote access;
  4. Physical security against fire/flood/theft and restricted entry/exit for physical media;
  5. Encrypted corporate email/KEP, VPN/sFTP, encrypted media with keys sent via separate channel, or confidential-classified courier for transfers.
- **Biometric Attendance Ban (`tr-kvkk-2026-921`):** Under **Principle Decision No. 2026/921** (29/04/2026, RG 02/06/2026; verified via `kvkk.gov.tr` public announcement), converting fingerprints or palm scans into mathematical templates does **not** remove biometric status. Using biometrics for routine employee attendance tracking lacks a KVKK Art. 6 basis and violates Art. 4 proportionality **even if explicit consent is collected**. Narrow exceptions exist only for genuine high-security / critical-infrastructure access control where less intrusive alternatives are insufficient.

---

## 5. Cross-Border Data Transfers (2024 Law No. 7499 Regime)

Effective **1 June 2024** (transitional consent window expired 1 September 2024), amended **KVKK Art. 9**, the **Cross-Border Transfer Regulation** (RG 10/07/2024 No. 32598, `tr-kvkk-transfer-reg`), and the **KVKK Cross-Border Transfer Guide** (KVKK Yayınları No: 48, January 2025, `tr-kvkk-transfer-guide`) establish a **three-tier framework** binding **both controllers and processors**:

1. **Tier 1 — Adequacy Decision (Art. 9(1)–(3)):** Transfer to a country, sector or international organisation granted an adequacy decision by the Board (re-evaluated at least every 4 years). *(Verified directly on `kvkk.gov.tr/Icerik/2053/Yurtdisina-Aktarim` [`tr-kvkk-adequacy-status`] on `2026-12-05`: the Authority explicitly states "Bu konuda Kurul tarafından henüz bir belirleme yapılmamıştır" — **zero adequacy decisions** have been issued by the Board as of 5 December 2026. Turkey is also not on the EU adequacy list, so EU-to-Turkey flows require EU SCCs or Art. 49 derogations.)*
2. **Tier 2 — Appropriate Safeguards (Art. 9(4)):** Where no adequacy decision exists, an Art. 5/6 condition applies, and the data subject can exercise rights and remedies in the destination country, transfer relies on one of four safeguards:
   - Non-international-treaty agreement between public bodies (with Board permission);
   - **Binding Corporate Rules (BCRs)** approved by the Board (forms adopted by Board Decision `2024/959` of 04/06/2024);
   - **Standard Contractual Clauses (Standard Contracts)** published by the Board (4 modules mirroring EU SCCs: C2C, C2P, P2P, P2C, adopted by Decision `2024/959`). **Critical operational difference from EU GDPR:** the Turkish standard contract must be signed **verbatim/unchanged** and **notified to the KVKK Authority within 5 business days of last signature** (Art. 9(5), Reg Art. 14 — failure triggers an administrative fine under Art. 18(1)(d)! EU SCCs require no regulator filing);
   - Written undertaking with adequate protection provisions plus Board permission.
3. **Tier 3 — Incidental Derogations Only (Art. 9(6), Reg Art. 16):** Explicit consent (informed of possible risks), contract necessity, overriding public interest, legal claims, vital interest, or public-register extracts may be used **strictly for incidental** (*arızi* — non-continuous, irregular, one-off or few-times) transfers. Regular SaaS hosting, cloud analytics, HRIS, payroll, support desks or foreign AI APIs **cannot** rely on explicit consent under Art. 9(6) and require Standard Contracts (notified within 5 business days) or approved BCRs.

---

## 6. Notices, Data Subject Requests & Breach Notification

| Requirement | GDPR | KVKK |
|---|---|---|
| **Privacy Notices** | Arts. 13 & 14 (tiered items; Art. 14 max 1 month / first communication / first disclosure). | **Art. 10 & 2018 Inform Communiqué** (`tr-kvkk-inform-communique`): state controller identity, purpose, recipients & transfer purpose, collection method & **specific Art. 5/6 legal reason**, and Art. 11 rights; strictly separate from explicit consent; consistent with VERBİS; Art. 6 third-party timing matches Art. 14(3) logic (reasonable time, first contact, or first transfer). |
| **Data Subject Requests (DSRs)** | Arts. 12, 15–22: 1 month (extendable by 2 months); direct complaint to supervisory authority allowed without applying to controller first. | **Arts. 11, 13, 14 & 2018 Application Communiqué** (`tr-kvkk-app-communique`): **30-day** response limit (no general 2-month extension); data subject **must apply to the controller first** before lodging a complaint with the Board (Art. 14); accepted channels include writing, KEP, secure e-signature, mobile signature, or previously notified email. |
| **Personal Data Breach Notification** | Arts. 33–34: notify supervisory authority within **72 hours** unless unlikely to result in a risk; notify data subjects only when likely to result in **high risk**. | **Art. 12(5) & Board Decision No. 2019/10** (`tr-kvkk-breach-72h`, directly verified on `kvkk.gov.tr`): notify the Board without delay and **within 72 hours** of becoming aware (with reasons if late); notify affected individuals in the **shortest reasonable time** once identified (**no GDPR Art. 34 "high risk" carve-out**); processor notifies controller without delay; foreign controllers affecting residents in Turkey are covered; maintain breach logs and a periodic **Breach Response Plan**. |
| **DPIA & DPO** | Mandatory DPIA for likely high-risk processing (Art. 35) and mandatory DPO in Art. 37 cases. | **No statutory DPIA or DPO requirement** under Law No. 6698 (however, Art. 12 security duties, Decision 2018/10 measures, and proportionality assessments under Art. 4 apply). |

---

## 7. Cookies & Commercial Electronic Marketing

- **Cookies (`tr-kvkk-cookie-guide`):** Turkey has no ePrivacy Directive transposition; the **KVKK Cookie Applications Guide** (KVKK Yayınları No: 69, July 2025) classifies cookies using ePrivacy-inspired **Criterion A** (transmission) and **Criterion B** (strictly necessary for an explicitly requested service — including security, authentication, CMP state, and privacy-preserving first-party analytics meeting s. 5.9 conditions) as non-consent cookies under Art. 5(2), whereas advertising, marketing and cross-site tracking cookies require active opt-in **explicit consent** under Art. 5(1) plus a dedicated layered cookie notice.
- **Commercial Electronic Messages & İYS (`tr-6563`, `tr-iys-reg-2020`):** Under **Law No. 6563** (as verified directly from `mevzuat.gov.tr`):
  - **B2C:** Prior opt-in consent required (Art. 6(1)); service/operational messages relating to supplied goods/services are exempt.
  - **B2B (Merchants & Tradespeople):** Prior consent is not required under Art. 6(2), **BUT** senders must still register B2B recipient addresses in **İYS** (*İleti Yönetim Sistemi*, established under **Art. 11(5)** — corrected from Pass-1 Art. 12(5) error) and check İYS for opt-out refusals before sending (Reg Art. 6(6)).
  - **İYS 3-Business-Day Rule:** Consents collected outside İYS must be uploaded to İYS within **3 business days** or are legally invalid (Reg Art. 6(11)–(12)); recipient refusals must stop messages within **3 business days** (Law 6563 Art. 8) and be synced to İYS within **3 business days** (Reg Art. 9(6)).

---

## 8. Quick KVKK Action Delta Across All 19 Presets

| # | Preset ID | Key KVKK-Specific Operational Deltas |
|---|---|---|
| 1 | `employee-administration` | Maintain personnel file (Law 4857 Art. 75) & 10-yr workplace records (Law 5510 Art. 86(2)); apply Decision 2018/10 for health/criminal records; **no biometric attendance** (Principle Decision 2026/921). |
| 2 | `payroll-and-benefits` | 10-yr workplace/SSI records (Law 5510 Art. 86(2)), 10-yr commercial books (TTK Art. 82(5)), 5-yr tax docs (VUK Art. 253); Decision 2018/10 for health/benefit data; Art. 9 Standard Contract if using foreign payroll SaaS. |
| 3 | `recruiting` | Separate Art. 10 notice from explicit consent for talent pools; avoid collecting criminal records/health data unless Art. 6(3) applies + Decision 2018/10 measures. |
| 4 | `customer-accounts` | 10-yr transaction retention if e-commerce service/intermediary provider (**Law 6563 Art. 11(3)**); Art. 9 Standard Contract (5-business-day filing) for foreign cloud/IdP vendors. |
| 5 | `customer-support` | Art. 10 notice for support channels/call recording; Art. 9 Standard Contract for foreign helpdesk/CRM vendors; Decision 2019/10 72h breach escalation. |
| 6 | `billing-and-payments` | TTK Art. 82(5) (10 yrs), VUK Art. 253 (5 yrs), Law 6563 Art. 11(3) (10 yrs e-commerce); Art. 9 Standard Contract for foreign PSPs/billing processors. |
| 7 | `marketing-email` | Law 6563 Arts. 6/8/11(5) + İYS mandatory registration & 3-business-day sync; 3-yr consent/message log retention (Reg Art. 13(2)); explicit consent separate from notice (2018 Communiqué). |
| 8 | `product-analytics` | KVKK Cookie Guide (Jul 2025): s. 5.9 first-party privacy-preserving analytics vs opt-in for cross-site/marketing tracking; Art. 9 Standard Contract for foreign analytics SaaS. |
| 9 | `security-logging-and-monitoring` | Law 5651 hosting/access/collective-use traffic logging (up to 2 yrs); Decision 2018/10 transaction logging for special-category systems; Decision 2019/10 breach log & 72h reporting. |
| 10 | `service-delivery-as-processor` | **Amended Art. 9 applies directly to processors** (P2P / P2C standard contracts filed in 5 business days); Decision 2019/10 requires processor to notify controller without delay; KVKK Art. 12(2) joint technical/admin security liability with controller. |
| 11 | `sales-prospecting` | Law 6563 Art. 6(2) allows B2B email without prior consent, **subject to mandatory İYS registration and refusal check** (Reg Art. 6(6)); Art. 6 of 2018 Communiqué third-party notice at first contact. |
| 12 | `whistleblowing-reports` | No Turkish Directive 2019/1937 equivalent; apply KVKK Art. 5/6 (Decision 2018/10 if criminal allegations/health data recorded), Art. 6 Communiqué timing for accused persons, and Art. 9 Standard Contract for foreign hotline SaaS. |
| 13 | `website-cookies-and-analytics-consent` | KVKK Cookie Guide (Jul 2025): layered cookie notice separate from explicit opt-in toggles; Kriter A/B & s. 5.9 first-party analytics vs opt-in marketing cookies; Art. 9 safeguards for foreign tag/ad vendors. |
| 14 | `data-subject-request-handling` | KVKK Arts. 11/13/14 & 2018 Application Communiqué: **30-day** deadline, mandatory KEP/written/e-sign channels, controller-first prerequisite, and **3-year** retention of destruction logs (Erasure Reg Art. 7(3)). |
| 15 | `employee-it-and-security-monitoring` | **Law 5651 Art. 7(2) & Collective Use Reg Art. 4(1)(b):** mandatory **2-year** electronic retention of internal IP/MAC workplace network logs; **Principle Decision No. 2026/2035** (16/09/2026, RG 08/10/2026, `tr-kvkk-2026-2035`): even traffic/log monitoring of corporate email/comms is personal data processing requiring prior clear Art. 10 notice, legitimate purpose, proportionality, less-intrusive alternatives, and a stricter standard for inspecting content vs. traffic metadata. |
| 16 | `ai-features-using-customer-or-user-data` | Foreign AI model APIs trigger **KVKK Art. 9** (Standard Contract filed within 5 business days — incidental consent cannot cover routine AI API calls); separate explicit consent if training models on user prompts. |
| 17 | `events-and-webinars` | Separate Art. 10 notice from marketing consent (upload to İYS within 3 business days, retain 3 yrs) and separate Art. 6(3)(a) explicit consent for dietary/health data; Art. 9 Standard Contract for foreign webinar SaaS. |
| 18 | `office-cctv-and-visitor-logs` | Layered CCTV warning signage + Art. 10 notice; **2-year** Law 5651 logs if guest Wi-Fi is offered; **no biometric attendance** under Principle Decision 2026/921. |
| 19 | `corporate-registers` | **TTK No. 6102 Art. 64(4) & Art. 82(5):** statutory **10-year** retention for share ledger (*pay defteri*), board resolution book and general assembly minutes book (KVKK Art. 5(2)(a)/(ç)). |
