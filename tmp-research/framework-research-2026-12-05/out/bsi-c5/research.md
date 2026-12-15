# Framework research — BSI Cloud Computing Compliance Criteria Catalogue (C5:2026)

Date of research: `2026-12-05`  
Issue: `IAN-180 (missing)`

## Who needs it

Cloud service providers (IaaS, PaaS, and SaaS) serving German and European enterprise, public-sector, and healthcare markets. In Germany, **§ 393 SGB V** (Digital-Gesetz, in force since `2024-07-01`) legally requires a C5 attestation (or equivalent certificate) for cloud services used in the German healthcare sector, and German federal authorities require C5 as a baseline for cloud procurement. Independent public accountants issue C5 Type 1 (point-in-time design) and Type 2 (operating effectiveness over a period) attestation reports under ISAE 3000 / IDW PS 860, scoped to specific cloud services and geographic regions.

## Issuer and edition

- **Issuer:** Federal Office for Information Security (**BSI** — *Bundesamt für Sicherheit in der Informationstechnik*), Bonn, Germany.
- **Edition in force (`2026-12-05`):** **C5:2026 (Version `1.0.2`, published `2026-11-04`)** — initially published as `1.0.0` on **`2026-04-07`** after the 2025 community draft ("C5:2025").
- **Relationship to C5:2020:** **C5:2020** (published `2020-01-21`, 121 criteria) remains valid during the official transition window through **`2027-05-31`**, after which **C5:2026** (168 criteria) becomes mandatory for new audit periods.
- **Key C5:2026 enhancements (verified on `bsi.bund.de`):** Aligned with ENISA/CEN-CENELEC EUCS (Substantial), ISO/IEC 27001:2022, ISO/IEC 27002:2022, CSA CCM 4.0.12, and the NIS2 Directive (and Implementing Regulation `C(2024)7151`); introduces explicit sub-criteria (`Basic`, `Additional (Sharpening)`, `Additional (Complementing)`), official machine-readable YAML files, and expanded technical coverage for container management (`OPS-34`/`OPS-35`), confidential computing (`OPS-32`/`OPS-33`), post-quantum cryptography (`CRY`), supply-chain/product security (`SSO`, `PSS`), and multi-tenant isolation/sovereignty.

## Dates still to come

1. **`2027-02-28` — Transition disclosure checkpoint (C5:2026 Section 3.5):** For C5:2020 Type 2 engagements whose specified period ends on or after **28 February 2027**, the cloud service provider must disclose planned control adjustments toward C5:2026 (criterion ID/title, nature of change, implementation status, and target date) in its System Description.
2. **`2027-06-01` — Mandatory C5:2026 application date (C5:2026 Section 3.5):** C5:2026 applies to Type 1 engagements with specified dates **as of or after 1 June 2027** and to Type 2 engagements with specified periods **beginning on or after 1 June 2027**. Earlier adoption is permitted; Type 2 engagements starting before 1 June 2027 and ending after that date should use C5:2020 exclusively (no mixing of C5:2020 and C5:2026 in one report).
3. **TBD — C5:2026 international cross-reference table:** BSI's C5 FAQ states that the cross-reference table mapping C5:2026 to international standards is *"scheduled for publication in the near future."*

## Licence verdict

- **Verdict:** `restricted_no_derivatives` — **No `requirements.json` and no `crosswalk-*.json` written.**
- **Primary licence for C5:2026 (and C5:2020) catalogues:** **Creative Commons Attribution-NoDerivatives 4.0 International (CC BY-ND 4.0)** (`https://creativecommons.org/licenses/by-nd/4.0/`), verified directly on `2026-12-05` in:
  - `C5_2026.pdf` page 2 imprint (`© Federal Office for Information Security 2026`),
  - `C5_2026_editable.xlsx` (`C5_Version and License_en` sheet),
  - `C5_machine_readable.zip` (`version_and_license.yml`), and
  - all four official C5:2026 download landing pages (`C5_2026.html`, `C5_2026_editable.html`, `C5_machine_readable.html`, `C5_2026_changelog.html`) plus `C5_2020.html`.
- **Short quotes:**
  - From `https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/CloudComputing/ComplianceControlsCatalogue/2026/C5_machine_readable.html` and `version_and_license.yml` (read `2026-12-05`): `"Creative Commons Attribution-NoDerivatives 4.0 International"`.
  - From CC BY-ND 4.0 deed (`https://creativecommons.org/licenses/by-nd/4.0/deed.en`, read `2026-12-05`): allows sharing `"for any purpose, even commercially"`, but `"you may not distribute the modified material"`.
  - From BSI general Terms and Conditions of Use (`https://www.bsi.bund.de/EN/Service/Nutzungsbedingungen/nutzungsbedingungen_node.html`, read `2026-12-05`): `"only be used for non-commercial purposes"` (governs downloads without an explicit CC licence, including BSI's C5:2020 cross-reference tables!).
- **Important ambiguity logged:** Both the English and German BSI C5 FAQ pages (`kriterienkatalog-c5-faq_node.html`) erroneously write `"CC BY 4.0"` in text while linking directly to `https://creativecommons.org/licenses/by-nd/4.0/`. Because every authoritative C5:2026 deliverable itself embeds **CC BY-ND 4.0**, Open Compliance must treat CC BY-ND 4.0 (NoDerivatives) as binding.
- **Why no `requirements.json` is written:** CC BY-ND 4.0 prohibits distributing modified, abridged, paraphrased, or structurally transformed derivatives (`Adapted Material`) and is incompatible with OSI open-source licensing for editable framework pack JSON files. Therefore, per project rules, no `requirements.json` or `crosswalk-*.json` file is generated.

## Requirement structure and count

Verified directly from BSI's official `C5_2026_editable.xlsx` (`v1.0.2`, `2026-11-04`) and `C5_machine_readable.zip`:

- **6 General Conditions (Surrounding Parameters):** `GC-01` through `GC-06` (applicable law/jurisdiction/regions, regular-operation availability & incident SLAs, emergency recovery parameters, availability approach, government investigation request handling, existing certifications/attestations).
- **17 Security Domains -> 168 Criteria -> 623 Sub-criteria:**
  - Sub-criterion types: **462 Basic**, **29 Additional (Sharpening)** (replacing the linked Basic sub-criterion when elected), and **132 Additional (Complementing)** (supplementing Basic criteria).
  - Domain breakdown:
    1. Organisation of Information Security (`OIS`): 10 criteria (41 sub-criteria)
    2. Security Policies and Procedures (`SP`): 3 criteria (14 sub-criteria)
    3. Personnel (`HR`): 8 criteria (35 sub-criteria)
    4. Asset Management (`AM`): 12 criteria (37 sub-criteria)
    5. Physical Security (`PS`): 8 criteria (40 sub-criteria)
    6. Operations (`OPS`): 35 criteria (126 sub-criteria)
    7. Identity and Access Management (`IAM`): 9 criteria (69 sub-criteria)
    8. Cryptography and Key Management (`CRY`): 19 criteria (38 sub-criteria)
    9. Communication Security (`COS`): 8 criteria (24 sub-criteria)
    10. Portability and Interoperability (`PI`): 3 criteria (11 sub-criteria)
    11. Procurement, Development and Modification of Information Systems (`DEV`): 15 criteria (42 sub-criteria)
    12. Control and Monitoring of Service Providers and Suppliers (`SSO`): 8 criteria (28 sub-criteria)
    13. Security Incident Management (`SIM`): 6 criteria (27 sub-criteria)
    14. Business Continuity Management (`BCM`): 4 criteria (14 sub-criteria)
    15. Compliance (`COM`): 4 criteria (15 sub-criteria)
    16. Dealing with Investigation Requests from Government Agencies (`INQ`): 4 criteria (10 sub-criteria)
    17. Product Safety and Security (`PSS`): 12 criteria (52 sub-criteria)

## Machine-readable source

- **Available:** Yes — for the first time in C5's history, BSI publishes **`C5_machine_readable.zip`** (18 YAML files: `GC.yml` + 17 domain `.yml` files + `version_and_license.yml`, 119 KB) alongside **`C5_2026_editable.xlsx`** (160 KB) and **`C5_2026_changelog.xlsx`** (119 KB) at `https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/CloudComputing/ComplianceControlsCatalogue/2026/C5_machine_readable.html`.
- **Licence:** CC BY-ND 4.0 (allows verbatim commercial/non-commercial sharing with attribution, but forbids distributing modified/adapted derivatives).

## Crosswalks

- **C5:2026 crosswalks:** Not yet published as of `2026-12-05`; BSI's C5 FAQ states the cross-reference table of C5:2026 to international standards is scheduled for future publication.
- **C5:2020 crosswalks (cannot reuse commercially):** BSI publishes `Cross-reference table C5 to ISO/IEC 27001:2022` (`2023-06-21`, Excel) and `Cross-reference table C5 to International Standards` (`2016-07-28`, Excel) on the C5:2020 page. Neither download page carries a Creative Commons notice; both therefore fall under BSI's general Terms and Conditions of Use (`non-commercial purposes` only, unchanged) and are marked `allowsReuse: false`.

## Starter-control fit (judgement)

*Judgement based on reviewing all 73 entries in `context/product/library.json` (version 8) against C5:2026's 17 domains (168 criteria) and 6 General Conditions.*

- **Estimated coverage:** **~55–65% conceptual coverage** across **60** existing starter controls (nearly all non-GDPR security, governance, HR, asset, physical, ops, IAM, crypto, network, SDLC, supplier, incident, BCM, and compliance controls), with **~35–45% strict audit pass-readiness** because C5:2026 adds deep cloud-service-provider, sovereignty, and emerging-technology controls.

## New controls needed

1. **Cloud General Conditions & System Description disclosures (`GC-01`–`GC-06`):** Legal jurisdiction, processing/backup partitions/regions/zones, regular-operation SLAs, emergency recovery parameters, government-request handling, and existing certifications.
2. **Government investigation requests (`INQ-01`–`INQ-04`):** Legal review, customer notification, disclosure minimisation, and documented technical disclosure procedures.
3. **Portability and interoperability (`PI-01`–`PI-03`):** Open interfaces, documented exit/migration procedures, and verifiable post-exit data deletion.
4. **Confidential computing & container orchestration (`OPS-32`–`OPS-35`):** Confidential-computing policies, remote attestation, and container lifecycle/isolation controls.
5. **Post-quantum cryptography readiness & HSM key lifecycle (`CRY-01`–`CRY-19`):** Crypto-agility, PQC transition planning, and tenant key management.
6. **Cloud product safety & hardened VM/container images (`PSS-01`–`PSS-12`):** Secure cloud-product design, customer-configurable security features, and vetted VM/container base images.
7. **Multi-tenant isolation & CUEC (Complementary Customer Criteria) register:** Explicit shared-responsibility documentation for cloud customers.

## Recommendation

- **Recommendation:** `codes_only` (targeting **C5:2026** ahead of the `2027-06-01` mandate).
- **Reason:**
  1. **Legal boundary under CC BY-ND 4.0:** Because CC BY-ND 4.0 prohibits distributing adapted/transformed derivatives (and clashes with OSI open-source licensing for modifiable pack files), Open Compliance should **not** ship a rewritten/condensed full-text pack or redistribute BSI's non-commercial C5:2020 crosswalk tables.
  2. **Clean `codes_only` + optional verbatim user-import architecture:** Following Open Compliance's established `iso-iec-27001-2022.json` pattern, shipping factual criterion codes (`GC-01`–`GC-06` and `OIS-01`–`PSS-12`) with independently written short project titles avoids distributing Adapted Material under CC BY-ND 4.0 while serving high DACH/EU cloud demand (4/8 surveyed tools, § 393 SGB V healthcare mandate). As an optional enhancement, Open Compliance can provide a **self-hosted runtime importer** that downloads BSI's verbatim unmodified `C5_machine_readable.zip` YAML bundle directly from `bsi.bund.de` into the user's instance (or obtain legal counsel review before bundling the verbatim unmodified ZIP strictly as a separate, clearly segregated CC BY-ND 4.0 third-party asset).
