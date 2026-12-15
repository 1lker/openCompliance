# Gaps and judgement calls — PCI DSS v4.0.1 (`pci-dss-4`)

## Unestablished / gated items

1. **Full PCI DSS v4.0.1 PDF, Standards License Agreement clickwrap text, and exact leaf sub-requirement count (`gated`):**
   - **Checked:** `https://www.pcisecuritystandards.org/document_library/?category=pcidss` and `https://www.pcisecuritystandards.org/wp-content/client-mu-plugins/pci-ssc-core/public/js/pci-ssc-core-public.js`.
   - **Why unverified:** All PCI SSC Document Library files (including PCI DSS v4.0.1, Summary of Changes v4.0 to v4.0.1, ROC Template, SAQs, and the July 2026 NIST CSF 2.0 full mapping) sit behind a mandatory clickwrap Standards License Agreement (`awaiting_agreement`). Per safety rules we did not accept gated terms or download gated files.
   - **Impact:** While 12 Principal Requirements, Appendices A1–A3, and 64 new v4.x requirements (13 immediate, 51 effective 31 March 2025) are directly verified from PCI SSC's ungated `PCI-DSS-v3-2-1-to-v4-0-Summary-of-Changes-r1.pdf` and June 11, 2024 blog post, the exact total count of leaf sub-requirements across the entire v4.0.1 document (commonly estimated at ~280–300+ in secondary sources) could not be independently tallied from the primary v4.0.1 text.

2. **NIST OLIR Informative Reference #183 metadata & licence (`csrc.nist.gov`):**
   - **Checked:** `https://csrc.nist.gov/projects/olir/informative-reference-catalog/details?referenceId=183` and its Angular bundle (`main.js`).
   - **Why unverified:** The OLIR details page is a client-rendered Angular SPA whose backing REST endpoints returned HTTP 404 on direct path probes. Therefore the exact submitter identity, date, and licence statement of Reference #183 could not be inspected statically; because PCI DSS content remains subject to PCI SSC copyright and OLIR third-party submissions are not automatically public domain, Reference #183 was marked `canReuse: false` and no `crosswalk-*.json` was created.

3. **Exact timeline and scope of PCI DSS's post-v4.0.1 next iteration:**
   - **Checked:** `https://blog.pcisecuritystandards.org/request-for-comments-pci-data-security-standard-pci-dss-v4.0.1` (3 June 2026), `https://blog.pcisecuritystandards.org/topic/pci-dss` (through 10 Nov 2026), and `PCI-SSC-2025-Annual-Report-Final-1.pdf` (Jan 2026).
   - **Result:** PCI SSC ran an initial stakeholder RFC on v4.0.1 from 3 June to 20 July 2026 (behind NDA on the PCI SSC Portal) to plan the next iteration of PCI DSS, but has not publicly announced a version number (e.g., v4.1 or v5.0) or target publication date as of 5 December 2026.

## Judgement calls

1. **Recommendation of `codes_only` rather than `do_not_ship`:**
   - PCI SSC's Terms and Conditions and Materials License Agreement Request page strongly restrict copying or non-personal use of PCI SSC Content. We recommended `codes_only` (factual requirement identifiers + project-written short paraphrases, with zero PCI SSC text) consistent with Open Compliance's existing ISO 27001 and SOC 2 packs, while explicitly flagging legal review of `PCI DSS` nominative trademark use and PCI SSC's MLA stance before shipping. A conservative legal reviewer could choose `do_not_ship` unless PCI SSC grants an MLA or counsel confirms codes-only packs are outside MLA scope.
2. **SAQ scoping complexity:**
   - Many Open Compliance users will not undergo a full ROC or SAQ D — e-commerce SaaS companies using hosted payment fields (Stripe Elements/Checkout) often only need SAQ A or SAQ A-EP. If Open Compliance builds a `codes_only` PCI DSS v4.0.1 pack, adding optional scope/SAQ profile tags (or grouping by Principal Requirement + Appendix A1–A3) will significantly improve usability, though each SAQ subset must be verified without copying PCI SSC's copyrighted SAQ questionnaire text.
3. **Starter library coverage judgement (~50%–60%):**
   - Estimated against the 66 starter controls in `context/product/library.json`. Payment-specific technical controls (PAN/SAD handling, split-knowledge key management, e-skimming script/header protection `6.4.3`/`11.6.1`, ASV scans, CDE segmentation testing, POI inspections, TRAs) represent a larger net-new control engineering effort than SOC 2 Availability/Confidentiality.
