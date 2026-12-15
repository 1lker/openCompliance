# Gaps and judgement calls — SOC 2 Additional Trust Services Categories (`soc2-other-tsc`)

## Unestablished / gated items

1. **Official 2017 TSC PDF (`Trust-services-criteria.pdf`) is gated:**
   - **Checked:** `https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022` and legacy `https://us.aicpa.org/content/dam/aicpa/interestareas/frc/assuranceadvisoryservices/downloadabledocuments/trust-services-criteria.pdf` (which returns `301` to the gated page).
   - **Why unverified directly from PDF:** Downloading requires signing in to an AICPA & CIMA free account; per research safety rules we did not create an account or sign in.
   - **Mitigation:** The exact 2017 TSC identifier list (33 CC + 28 additional = 61 criteria) was cross-verified against the publicly accessible NIST Privacy Framework Resource Repository crosswalk workbook referencing the 2017 TSC (With Revised Points of Focus — 2022).

2. **Exact proposed criterion counts and category-by-category changes in the Proposed 2027 SOC 2 TSC Exposure Draft:**
   - **Checked:** `https://www.aicpa-cima.com/resources/download/aicpa-exposure-drafts-proposed-2027-soc-2-trust-services-criteria-and-description-criteria` (Nov 16, 2026), `https://www.aicpa-cima.com/news/article/aicpa-proposes-update-of-soc-2-r-trust-services-criteria-to-enhance-the-relevance-usability-and-value-of-cpas-reports` (Oct 28, 2026), `https://www.aicpa-cima.com/news/article/aicpa-seeks-feedback-on-proposed-updates-to-soc-2-r-description-criteria` (Nov 17, 2026), and `https://www.journalofaccountancy.com/news/2026/oct/aicpa-proposes-improvements-to-soc-2-trust-services-criteria/`.
   - **Why unverified:** All four exposure draft PDFs sit behind AICPA's free-account login gate. Secondary compliance blogs report that the draft reduces total criteria from 61 to 50 (Common Criteria from 33 to 20) and decouples from COSO, but because those claims could not be verified directly in the gated exposure draft PDF or AICPA's public news releases, they are omitted as unverified facts here. Only details explicitly stated in AICPA's own Oct 28 and Nov 17, 2026 news releases (comment deadline Jan 15, 2027; proposed effective date Dec 31, 2027 with early adoption; criteria restructuring; AI Points of Focus) are asserted as fact.

3. **Official AICPA crosswalk file contents and whether updated ISO/IEC 27001:2022 or NIST CSF 2.0 AICPA mappings exist inside the member portal:**
   - **Checked:** `https://www.aicpa-cima.com/resources/article/get-mappings-relevant-to-the-soc-suite-of-services` (member-gated) and the four individual mapping download pages for ISO 27001, NIST CSF, NIST 800-53, and GDPR.
   - **Why unverified:** The hub page and ISO 27001 mapping require paid AICPA & CIMA membership; the NIST CSF, NIST 800-53, and GDPR mappings require a free AICPA account login. Public search of `aicpa-cima.com` did not surface dedicated 2017 TSC mappings to ISO/IEC 27001:2022 or NIST CSF 2.0, though newer mappings could exist behind the member-only portal.

4. **Official NIST OLIR / CSRC mapping for AICPA TSC:**
   - **Checked:** `site:csrc.nist.gov` searches for AICPA / Trust Services Criteria / OLIR.
   - **Result:** No official NIST-published OLIR catalog mapping for AICPA TSC was found.

## Judgement calls

1. **Recommendation of `codes_only` rather than `do_not_ship`:**
   - AICPA's IP licensing page explicitly offers paid licenses to software companies building SOC 2 preparation products covering both the TSC text and the `SOC 2®` trademark. We recommended `codes_only` (identifiers + project-written short titles, no AICPA prose) to stay consistent with Open Compliance's already-shipped `aicpa-soc2-security-2017.json` pack, while flagging legal review of `SOC 2®` nominative trademark use as a prerequisite before release. A conservative legal reviewer could choose `do_not_ship` unless an AICPA trademark/IP license or legal opinion is obtained.
2. **Starter library coverage judgement (19–21 of 28 criteria):**
   - Coverage figures against `context/product/library.json` are editorial judgements based on comparing Open Compliance's 66 starter controls to the scope of `A1`, `C1`, `PI1`, and `P1`–`P8`. Notably, GDPR starter controls map strongly to AICPA Privacy criteria (`P1`–`P6`), except individualized disclosure logs (`P6.2`/`P6.7`), explicit accuracy reviews (`P7.1`), and formal privacy dispute tracking (`P8.1`).
3. **Pack packaging choice:**
   - Left as an architectural choice for the product owner whether to ship Availability, Confidentiality, Processing Integrity, and Privacy as four separate modular optional packs extending `aicpa-soc2-security-2017` (mirroring how SOC 2 reports scope individual categories) or as one combined additional-categories pack. Modular packs per category better match customer audit scope.
