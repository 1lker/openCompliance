# Framework packs

A framework pack is a versioned list of requirements. An operator activates a pack in a workspace, maps controls to its requirements, and the Frameworks view shows each requirement with its mapped controls or a plain `No control` state. The view shows counts per state. The one percentage is each active framework's readiness, always beside its count (see Readiness); there is no score across frameworks.

## Shipped packs

The packs in [`apps/api/framework-packs/`](../apps/api/framework-packs) are data, validated when the API loads them:

| File | Framework | Edition | Content |
| --- | --- | --- | --- |
| `aicpa-soc2-security-2017.json` | SOC 2 Security (Common Criteria) | 2017 | Sections CC1 to CC9 and criteria CC1.1 to CC9.2 |
| `iso-iec-27001-2022.json` | ISO/IEC 27001 | 2022 | Clauses 4 to 10 and the 93 Annex A controls A.5.1 to A.8.34 |
| `eu-gdpr-2016-679.json` | GDPR | 2016-679 | Articles on principles, data subject rights, controller and processor duties, and transfers, grouped into project sections |
| `tr-kvkk-6698-2024.json` | KVKK (Law No. 6698) | 6698-2024 | The operative articles of the law and of its binding regulations, communiqués and Board decisions, in eight sections: principles, lawful basis and special categories; retention, erasure and destruction; domestic and cross-border transfers; the notice duty; data subject rights; security and breach notification; VERBİS registration; and the Authority's powers |
| `tr-big-rehberi-1.1-2026-03.json` | Bilgi ve İletişim Güvenliği Rehberi (the Information and Communication Security Guide of Türkiye) | 1.1-2026-03 | The guide's 661 numbered measures in 80 chapters, domains and sub-domains, each with its criticality level (`criticalityLevel`: `1`, `2`, `3`, or `1,2,3` for the one measure that applies at every level) |
| `au-essential-eight-2023-11-ism-2026.09.4.json` | Essential Eight (ASD) | 2023-11-ism-2026.09.4 | The 126 Information Security Manual controls the Essential Eight baselines list, under the eight mitigation strategies and one cross-cutting section, each with the maturity levels it is listed for (`maturityLevels`) |
| `eu-nis2-2022-2555-2024-2690.json` | NIS2 Directive and Implementing Regulation | 2022-2555-2024-2690 | The obligations of Directive (EU) 2022/2555 that fall on operating entities, and the Implementing Regulation's articles and Annex sections 1 to 13 with their sub-points |
| `eu-dora-2022-2554-l2-2024-2025.json` | DORA and Level 2 technical standards | 2022-2554-l2-2024-2025 | Regulation (EU) 2022/2554 and the operational delegated and implementing regulations published by December 2026 |
| `eu-ai-act-2024-1689-2026-07-27.json` | EU AI Act | 2024-1689-2026-07-27 | Regulation (EU) 2024/1689 as amended by Regulation (EU) 2026/1744: the obligations, the annexes and the dates each applies from |
| `eu-cra-2024-2847.json` | Cyber Resilience Act | 2024-2847 | Regulation (EU) 2024/2847: the obligations of manufacturers, importers, distributors and stewards, reporting, and Annexes I to VIII |
| `uk-gdpr-2016-679-uk-2026-09-30.json` | UK GDPR | 2016-679-uk-2026-09-30 | The Articles and Annexes of the retained regulation as amended to 30 September 2026, and section 164A of the Data Protection Act 2018 |
| `uk-cyber-essentials-v3.3.json` | UK Cyber Essentials with Plus | v3.3 | The scoping rules and five control themes of the NCSC requirements and the Cyber Essentials Plus test cases, with identifiers assigned by this project |

Packs carry identifiers and headings (the publishers' official headings where published, and short titles where the source's full wording is not reproduced). They do not reproduce requirement text, criteria wording or control descriptions, which belong to their publishers. Every pack says so in its source note; consult the official source for the wording. A pack's licence note carries the attribution its source's licence asks for. `sourceEdition` gives the edition as the source names it where `edition` is a shorter key for it.

Each pack's licence note matches the legal terms of its source:

- **SOC 2 and ISO/IEC 27001:** copyrighted by AICPA and ISO/IEC.
- **EU legislation (GDPR, NIS2, DORA, EU AI Act and Cyber Resilience Act):** published in the Official Journal and on EUR-Lex, reusable under Commission Decision 2011/833/EU (© European Union, source acknowledged, meaning not distorted, EU non-liability). Because EUR-Lex consolidated texts are licensed under Creative Commons Attribution 4.0 International, the EU AI Act and Cyber Resilience Act licence notes also carry the CC BY 4.0 link and a notice of changes covering the selection of operative provisions, grouping into sections, structured metadata fields and statutory clause extracts where split paragraphs or annex points have no separate headings.
- **Turkish guide and Essential Eight:** adaptations of material under Creative Commons Attribution 4.0 International — Bilgi ve İletişim Güvenliği Rehberi (Siber Güvenlik Başkanlığı) and Essential Eight (ASD, © Commonwealth of Australia). Each licence note carries the credit, the licence link, the source link and the notice of changes the licence asks for: the Turkish guide translates measure names into English and restates them as short titles, while Essential Eight combines ASD's ML1–ML3 ISM baselines with `maturityLevels` metadata under the eight mitigation strategies plus a cross-cutting section and shortens the 32 ISM statements that exceed 160 characters to fit the title field.
- **KVKK:** Turkish legislation, free to reuse under Article 31 of Law No. 5846; its pack holds nothing from the Authority's explanatory guides.
- **UK GDPR and UK Cyber Essentials:** public sector information licensed under the Open Government Licence v3.0. UK GDPR also credits EUR-Lex under Commission Decision 2011/833/EU for the base text of the retained regulation; UK Cyber Essentials credits the NCSC (UK Crown copyright), notes that logos and trade marks are excluded, and states that it is not endorsed by the NCSC or IASME.

The framework identifier of a shipped pack is the one its mark is filed under (`tr-kvkk`, `tr-big-rehberi`, `au-essential-eight`), so its rows show the same tile as everywhere else. The guide's identifier and name follow its own title, Bilgi ve İletişim Güvenliği Rehberi (BİG Rehberi); BGYS names an ISO/IEC 27001 management system, not this guide.

A framework's page shows one line under its title: what the pack is adapted from, its edition and its licence, with a `Licence note` link that opens the pack's full licence and source notes. An imported pack shows the link alone.

## File format

A pack file states its `formatVersion`, a whole number: `1` or `2`. Version 1 holds identifiers, titles and parents; version 2 adds the source's own edition, what the source says about each requirement, and the mark that tells a parent requirement from a section. A file may use only the fields of the version it states. The SOC 2, ISO/IEC 27001 and GDPR packs are version 1 files; the packs added since are version 2 files, for the edition the source names and for what the source says about each requirement.

```json
{
  "formatVersion": 2,
  "framework": "internal-ops",
  "name": "Internal operations",
  "edition": "2026",
  "sourceEdition": "2026 (approved by the board, March 2026)",
  "sourceNote": "Where the identifiers come from.",
  "licenceNote": "Who owns the source and what this pack contains.",
  "legacyFramework": "iso27001",
  "requirements": [
    { "identifier": "OPS", "title": "Operations" },
    { "identifier": "OPS-1", "title": "Backups are tested", "parent": "OPS", "section": false, "appliesFrom": "2026-07-01" },
    { "identifier": "OPS-1(a)", "title": "Restores are timed", "parent": "OPS-1", "description": "Optional, guidance-free." }
  ]
}
```

- `framework` and `edition`: lowercase letters, digits and `.` `_` `-`; at most 64 and 32 characters. Together with the origin (shipped or custom) they identify the pack in a workspace and appear in its URLs.
- `sourceEdition` (version 2): the edition as the source names it, such as `2022-2555+2024-2690` or `2.0 (NIST CSWP 29, February 26, 2024)`, when `edition` is a shorter key for it. At most 2,000 characters.
- `name`: at most 160 characters. `sourceNote` and `licenceNote`: required, at most 2,000 characters.
- `legacyFramework` (shipped packs only): the free-text citation framework (`soc2` or `iso27001`) whose citations the pack resolves. Imports drop it.
- `requirements`: at least one.
  - `identifier`: the source's own identifier, unique in the pack, at most 64 characters: parts joined by `.`, `_` or `-`, each made of letters, digits, `(`, `)` and `&`, with single spaces between words, so `AC-2(1)`, `164.308(a)(1)(i)`, `GOVERN 1.1` and `ART-79(2)&(4)` are identifiers.
  - `title`: not empty, at most 160 characters. `parent`: the identifier of another requirement. `description`: optional, at most 2,000 characters.
  - `section` (version 2): `true` for an item that only groups requirements, `false` for an item that is itself a requirement although others sit under it. Without it, an item is a section exactly when it is the parent of another, as in version 1.
- What the source says about a requirement (version 2, each optional). Values are kept as the source writes them: a text that lists several values stays one text, and no field merges into another.

  | Field | Value | Example |
  | --- | --- | --- |
  | `appliesFrom` | Date the requirement starts to apply | `2024-10-18` |
  | `appliesFromAnnexI` | Date it starts to apply to the products of the source's Annex I | `2028-08-02` |
  | `effectiveMandatoryFrom` | Date it becomes mandatory, where the source gives one apart from `appliesFrom` | `2027-12-02` |
  | `amendedBy` | The act that amended it | `32026R1744` |
  | `amendedFrom` | Date the amended text applies from | `2026-07-27` |
  | `role` | Who it applies to | `provider,deployer` |
  | `entityScope` | Which entities it applies to | `essential_and_important` |
  | `riskClass` | Risk or obligation class | `important_class_i,important_class_ii` |
  | `kind` | The source's kind of item | `control_enhancement` |
  | `level` | The source's level | `L2` |
  | `criticalityLevel` | The source's criticality level | `1,2,3` |
  | `maturityLevels` | List of maturity levels | `["ML1", "ML2"]` |
  | `baselines` | List of baselines; empty for none | `["moderate", "high"]` |
  | `specificationType` | Required or addressable | `required` |
  | `oscalId` | The source's machine-readable identifier | `ac-2.1` |

  Dates are `YYYY-MM-DD`, with a four-digit year from 0001 to 9999; texts and list items are not empty and at most 160 characters. The gap view returns them as the requirement's `details`, and a requirement's detail panel shows its `criticalityLevel` and `maturityLevels` as the source gives them.

Validation rejects the whole pack and names each problem: the rule (`code`), the `field` it is in, the requirement's `identifier`, and its position (`line`): the 1-based requirement position for JSON, the file line for CSV. A field that an object of the file names twice is refused first (`duplicate_field`), never read as one of its values. Then the version: a missing `formatVersion` is `missing_field`, one that is not a whole number is `invalid_field`, and a version the format does not have is `unsupported_format_version`. Then the fields: a field the format does not name (`unknown_field`), a field of a later version than the file states (`field_not_in_format_version`), a missing field (`missing_field`) and a value of the wrong shape (`invalid_field`). Once every field is right, the rules on the content follow: a duplicate identifier, a missing parent, a parent cycle, an empty or too long title, and the rest. A shipped pack with any problem stops the API at startup, with an error that names the pack's file and each problem; a unit test fails on it too.

A section groups requirements, is not counted and cannot be mapped; every other requirement is either `No control` or `Mapped`. The framework list and the framework header show the same requirement count. Mapping a control to a section answers `409 requirement_is_section`.

## Custom packs

An operator imports a pack file or a CSV from the Frameworks view. A CSV has the columns `identifier,title,parent` (a header row is optional, `parent` may be empty, fields may be quoted); the framework identifier, name, edition and notes are entered beside it.

- `Check file` validates without storing and lists the problems by line. Nothing is imported while any problem remains.
- Importing records the pack and activates it. Importing the same content again changes nothing. Different content under the same framework and edition is refused; updates between editions are not supported yet.
- Custom packs are labelled `Custom` in the list, the gap view and the API (`origin: custom`) and are never presented as an official edition.
- A control list imported from Starter controls as CSV gives each control's requirement codes in its last column, separated by semicolons. Each code is trimmed, and a space inside it is part of the code, so `GOVERN 1.1; GOVERN 1.2` names two requirements.

## Activation and mappings

- Activation is recorded per workspace with who and when; the newest entry is the current state. Shipped packs are copied into the workspace on first activation.
- A mapping links a control to a requirement and records the control revision current at the time, who mapped it and when. Mapping the same control again returns the existing mapping.
- Deactivating a pack keeps its mappings and history; reactivating shows them again.
- Existing free-text framework citations on controls are left as recorded. The gap view lists citations not yet mapped to the pack as `Unmapped citations`, with the matching requirement when there is one.

## Required policies

- A shipped pack file may carry a `requiredPolicies` list: the policies that framework asks for, each with its `need`, the pack requirements it answers and the `starterControl` (a starter library entry) a policy is linked through. The list is shipped data, taken from the audited research of 4 and 5 December 2026; it does not change a pack's content digest. An imported pack lists no required policies: importing a shipped pack file ignores its list, as it ignores `legacyFramework`. A shipped list with any problem refuses its whole pack, which stops the API at startup and fails the catalogue's unit test. A `null` list is no list. Each problem names the policy's position in the list, the policy or the requirement it names, and its field (`requiredPolicies.need` and so on): an unknown `need` (`unknown_policy_need`), a missing or extra field, an empty or too long `policy` (64 characters) or `title` (160 characters) (`invalid_field`), an empty requirement list, a requirement the pack does not hold (`unknown_policy_requirement`) or a section (`policy_names_section`), a starter control the library does not hold (`unknown_starter_control`), or a policy or starter control named twice (`duplicate_policy`). A policy may answer a parent the pack marks as a requirement with `"section": false`.

  | Framework | Policies | Need |
  | --- | --- | --- |
  | ISO/IEC 27001:2022 | Information security; risk management | `required`: the standard demands them |
  | ISO/IEC 27001:2022 | Acceptable use; access control; backup; incident response | `required_when_applicable`: required while the Annex A control is applicable |
  | SOC 2 | Information security; risk management; access control; change management; logging and monitoring; business continuity; incident response; supplier security | `expected_by_auditors`: the criteria name no policy; at least two audit firms' public guidance lists it |
  | GDPR | Data protection | `required_when_proportionate`: Art. 24(2) |
  | KVKK | none yet | KVKK asks for a personal data breach response plan (Board decision 2019/10), a personal data retention and destruction policy (the Erasure Regulation) and a special-category data security policy (Board decision 2018/10). No shipped template fits them: the breach and data protection templates follow GDPR, whose rules differ (GDPR lets a controller skip telling data subjects about a breach that is unlikely to put them at high risk), and the retention template lacks KVKK's destruction intervals and log. The pack lists none until KVKK templates ship |
  | Turkish guide | Access control; data classification; remote working; backup; acceptable use, clear desk and social media; supplier relationships; system rooms and data centres; incident response | `required`: the guide's measures name them |
  | Turkish guide | Business continuity and disaster recovery | `required_when_applicable` |
  | Essential Eight | none | No requirement asks for a policy document, so the pack lists none |
  | NIS2 | Information security; risk management; incident response; business continuity; backup; supplier security; change management; cryptography; access control | `required`: the Implementing Regulation's Annex demands them |
  | NIS2 | Acceptable use (asset handling and removable media) | `required_when_applicable`: the Annex asks it of the digital entities it names |
  | DORA | Information security; risk management; business continuity; backup; incident response; change management; access control; logging and monitoring | `required`: the Regulation and its technical standards demand them |
  | DORA | Supplier security (ICT third-party policy) | `required_when_applicable`: asked of entities that are not micro-enterprises, for the services that support critical or important functions |
  | EU AI Act | Risk management; logging and monitoring; incident response; supplier security; data protection | `required_when_applicable`: asked of the providers and deployers of high-risk systems |
  | Cyber Resilience Act | Incident response | `required`: Art. 14 |
  | Cyber Resilience Act | Risk management; supplier security; change management | `required_when_applicable`: asked of the manufacturers of products in scope |
  | UK GDPR | Data protection | `required_when_proportionate`: Art. 24(2) |
  | UK Cyber Essentials | None | The NCSC requirements name no policy, so the pack lists none |

- A listed policy's `policy` key is the id of the starter policy template that starts it, so two packs that ask for the same policy share one template, and the template's framework mappings name each pack's requirements for it. The policy templates file carries the pack, the need and the requirements of every listed policy; a unit test fails when one is missing.

- The Required policies list has one row for each listed policy of an active shipped pack. A policy two packs list (for example information security, in SOC 2 and ISO/IEC 27001) is one row with each pack's need. Packs that list a policy on the same starter control name the same template and title, so the row reads the same whichever pack was activated first; the catalogue's unit test refuses a pack that differs. A row shows, for each pack that still has a need on it, the requirements that pack's list gives the policy.
- A listed policy whose starter control the workspace has not adopted, or declined when it was offered, is missing; its action opens the starter controls on that entry alone, and adding it records nothing about any other starter control: the request names the entry shown (`shownEntryIds`), and only shown entries that were not selected are recorded as not adopted. A request without that list decides every entry offered for the packs, as the full flow does. Once adopted, it is linked like any other row.
- A control excluded from the Statement of Applicability drops its `required_when_applicable` needs; the row goes when no need is left. Other needs stay.
- The ISO/IEC 27001 access control and backup rows rest on a reading of the control text only: the standard's paid text has not been checked for them.
- A row counts as in force only through a policy linked to its control whose revision is in force. A link to a retired policy or an ended link does not count; deactivating a pack hides its rows and keeps the links.

## Automated tests

- A requirement has an automated test only when a shipped test maps to it directly. `apps/api/test-catalog/requirements.json` holds those mappings. For each shipped test it names the connector research test the mapping was reviewed from (research of 4 December 2026), a one-sentence `review` note saying what the test's check evidences, and the framework requirements it supports. A requirement is listed only where a pass or fail of the test is itself evidence of what the requirement asks: the check reads the very thing the requirement is about. The research's own lists were generated from the starter controls that name each test, so a code that came only because that control also covers other things is left out. A test may support no requirement at all; it then counts for none.
- Because connector research inherited GDPR ART-32 unevenly from starter controls, ART-32 is applied by one rule across all checks of the same kind (stated in the top note of `apps/api/test-catalog/requirements.json`): encryption at rest or in transit and key/data protection or recovery, multi-factor authentication, blocking public or unauthenticated access to data stores, data copies, images, keys, message channels, private documents, private repositories or service endpoints, blocking or remediating credential leakage in repositories, security audit logging, active threat or unintended external-access detection, and continuous evaluation of deployed security measures against a standard. The research names no requirement of KVKK, the Bilgi ve İletişim Güvenliği Rehberi or the Essential Eight, so their mappings were read from each requirement's own text by the same direct-evidence rule. The guide gets the measures a check reads: SPF, DKIM and DMARC against spoofed mail, MFA on administrator accounts, cloud audit logs, encryption at rest and in transit, internet exposure of hosts, databases and stored data, access control on cryptographic keys, password rules, updating user access rights when people leave, and secrets and code analysis in repositories. The Essential Eight gets MFA for users of third-party online services (`ISM-1679`) and for privileged users (`ISM-1173`), plus AWS, Google Cloud, Azure, Microsoft Entra ID and Google Workspace checks for application control and logging, Windows legacy-component and Chrome browser hardening, vulnerability scanning cadence, OS/application vulnerability patching SLAs, supported OS and cloud runtime versions, and backup plans, vault access controls, immutability locks, resilience and restore testing (41 requirements across 56 tests); no shipped test reads Microsoft Office macro settings, administrative-privilege restriction policies or cross-cutting `E8-CC` controls, so those stay manual. KVKK MADDE-12-1 follows GDPR ART-32, except for Security Hub (`aws-securityhub-enabled`), which evidences only regular evaluation of security measures against a standard under GDPR Article 32(1)(d) and has no counterpart in KVKK Article 12(1) (KVKK places internal compliance audits in Article 12(3), `MADDE-12-3`).
- The six EU and UK packs follow one stated direct-evidence rule each (recorded in the top note of `apps/api/test-catalog/requirements.json` and enforced by dedicated catalog tests in `apps/api/crates/controls/src/test_catalog/direct.rs`), read from each requirement's official text:
  - **UK GDPR:** `ART-32` mirrors EU GDPR `ART-32` across every shipped test (86 tests, including `aws-securityhub-enabled` under UK GDPR Article 32(1)(d) and the twenty-one AWS, Google Cloud, Azure and Microsoft Entra ID backup checks); no other UK GDPR article is mapped.
  - **NIS2:** maps only where a check directly evidences an operational clause of Directive (EU) 2022/2555 or Implementing Regulation (EU) 2024/2690: MFA checks carry `ART-21(2)(j)` and `CIR-11.7.1`; independent production-change approval checks carry `CIR-1.2.5`; cloud audit logs, application-control event logs and continuous threat monitoring carry `CIR-3.2.1` (and automated threat monitoring carries `CIR-3.2.2`); backup plans, vault access controls, immutability locks and separated or resilient backup storage carry `CIR-4.2.2`, and periodic restore testing carries `CIR-4.2.6`; development-time code scanning carries `CIR-6.2.2`; configuration monitoring, standard evaluation and legacy-component and browser hardening carry `CIR-6.3.1`; production-branch change controls carry `CIR-6.4.1`; network-boundary and database-endpoint restrictions plus SPF, DKIM and DMARC email authentication carry `CIR-6.7.2`; server application allow-listing carries `CIR-6.9.2`; technical vulnerability scanning and SLA remediation carry `CIR-6.10.1`; data-at-rest and in-transit encryption plus key protection and recovery carry `CIR-9.2`; access-rights restriction, least-privilege, backup vault IAM, external-access review and leaver revocation carry `CIR-11.2.2`; privileged and admin account controls carry `CIR-11.3.2`; leaver account deactivation carries `CIR-11.5.4` (not `CIR-12.5` custodial asset return); credential rules, key rotation and repository secret-leakage controls carry `CIR-11.6.2`; and resource inventory with configuration-change recording carries `CIR-12.4.1`. Policy-only clauses, patch-testing procedures (`CIR-6.6`) and cross-account snapshot/AMI copy-leakage checks carry none.
  - **DORA:** maps directly to Level 1 ICT asset inventories (`DORA-ART-8(4)-(6)`), anomalous-activity detection (`DORA-ART-10`), and backup plans, access/immutability/resilience protection and periodic restore testing (`DORA-ART-12(1)-(3)`, excluding encryption-only recovery-point checks); Delegated Regulation (EU) 2024/1774 Title II technical articles (`RTS-1774-ART-6` data encryption, `ART-7` cryptographic key protection and recovery, `ART-10` automated vulnerability scanning and remediation SLA monitoring, `ART-11` configuration-baseline verification, Windows legacy-component and managed browser hardening, authorised-software allow-listing, endpoint encryption and system/repository data-leakage prevention, `ART-12` cloud, Windows security and application-control logging, `ART-13` network security management, `ART-14` TLS and email information in transit, `ART-16` source-code static testing only, `ART-17` ICT change management, `ART-20` leaver identity lifecycle deactivation, `ART-21` access control, backup vault and backup-role access controls, password policy, leaver revocation and strong/MFA authentication, excluding periodic key rotation, `ART-23` anomalous-activity detection); and their Title III simplified counterparts (`RTS-1774-ART-33` mirroring `ART-21`, `ART-34` mirroring `ART-10`/`ART-12`/`ART-23` plus supported vendor OS, browser/extension and cloud-runtime lifecycle checks under Article 34(e), `ART-35` mirroring Title II's data, system, key and network articles `ART-6`, `ART-7`, `ART-11`, `ART-13` and `ART-14`, and `ART-38` mirroring `ART-17`). Broad umbrella `DORA-ART-9`, resilience-testing programmes (`DORA-ART-24`, `DORA-ART-25`) and HR policy (`RTS-1774-ART-19`) carry none.
  - **UK Cyber Essentials with Plus:** maps strictly to the six directly tested NCSC v3.3 technical controls — removing unnecessary legacy Windows components (`CE-2.3`), blocking anonymous or unauthenticated public access to cloud stores, message channels, repositories and service endpoints (`CE-2.5`, excluding cross-account AWS sharing on snapshots, AMIs and SSM documents), verifying supported vendor OS, browser, extension and cloud runtime versions (`CE-3.2`, not `CE-3.1` licensing and not `CE-3.4` 14-day patching because internal-server vulnerability checks allow 30 days for non-critical high-severity flaws), disabling leavers' user accounts (`CE-4.3`), cloud/SaaS/IdP MFA (`CE-4.4`), and server application allow-listing (`CE-5.3`). Firewall default-deny and device rules (`CE-1`), password quality (`CE-4.8`, because `aws-iam-password-policy` passes at length 8 without a common-password deny list), endpoint anti-malware (`CE-5.1`, `CE-5.2`), and Cyber Essentials Plus assessor verification test cases (`CEP-PRE`, `CEP-TC1` to `CEP-TC5`) carry none.
  - **EU AI Act and Cyber Resilience Act:** carry **0** shipped tests (`No automated test yet`), enforced by catalog unit tests. Every EU AI Act obligation governs an AI system, a general-purpose AI model, its datasets, an AI quality management system or an AI regulatory sandbox; every Cyber Resilience Act obligation governs products with digital elements placed on the Union market, their built-in Annex I properties, SBOMs and post-market security updates. None of the shipped operational cloud, identity, collaboration, endpoint, DNS or repository checks identifies or verifies those product-level obligations.
- Mappings belong to the test, not to one version of it: results of an older version read the same mappings. Google Workspace administrator 2-Step Verification is reviewed from its current research test, which reads every account holding an admin role against the confirmed roster, and its version 1 results read the same list.
- A test never supports a requirement through a control. A starter control that names the test, or a control mapped to the requirement, does not make the test count for it.
- The API reads the file at startup and does not start when it names a test the catalog does not hold, a pack or requirement the shipped packs do not hold, a section, the same pack or requirement twice, an empty requirement list, a mapping without its research source or its review note, or a format or version it does not read. A shipped test the file does not list supports no requirement. Each test's requirements are shown in shipped pack order (SOC 2, ISO/IEC 27001, GDPR, KVKK, the Bilgi ve İletişim Güvenliği Rehberi, the Essential Eight, then NIS2, DORA, the EU AI Act, the Cyber Resilience Act, UK GDPR and UK Cyber Essentials) and, within a pack, in the pack's own order.
- Connector coverage keeps two numbers for each active framework. **With an automated test** counts the requirements a shipped test maps to directly. **With a complete test run** counts those whose test belongs to a connected connector and whose latest run read its whole scope, so it is 0 while no connector is connected. A framework that no test maps to shows **No automated test yet**, as does a requirement with none.
- Under **Supports**, **Tests** lists only a test's direct mappings. A requirement's detail lists its automated tests, then, under **Tests of mapped controls**, the tests of the controls mapped to it that do not map to it directly. Those check a control, not the requirement, and count in neither number. Whoever may open the requirement detail (program management) sees both sections, so Connector coverage is readable with workspace administration or program management.
- Why the figures dropped: a test used to count for every requirement that a starter control naming it maps to, so a starter control with broad mappings made every one of its tests count for each of them. For example, the email domain DNS checks counted for ISO/IEC 27001 A.8.19 (software installation on production systems) and SOC 2 CC6.8 (preventing unauthorised software) because the configuration management starter control names them. Now a test counts only for what its check evidences. Under direct mappings, **With an automated test** stands at 8 for SOC 2 (down from 15 under control-based counting), 20 for ISO/IEC 27001 (down from 36), 1 for GDPR (86 shipped tests map to `ART-32`; 1 under control-based counting), 1 for KVKK (85 shipped tests map to `MADDE-12-1`, down from 5), 22 for the Turkish guide (58 tests, down from 330), 41 for the Essential Eight (56 tests, down from 70), 19 for NIS2 (144 tests, down from 121), 19 for DORA (157 tests, down from 62), 0 for the EU AI Act (down from 14), 0 for the Cyber Resilience Act (down from 14), 1 for UK GDPR (86 shipped tests map to `ART-32`; 1 under control-based counting), and 6 for UK Cyber Essentials with Plus (38 tests, down from 31). A starter control that maps to more requirements no longer raises either number.

## Readiness

Each active framework has one readiness figure, computed by the API and shown the same on the frameworks list, the framework page and Home. It is judged today (UTC) from records the workspace already keeps; it adds no threshold of its own.

- Every requirement that is not a section counts. It is **not applicable** when controls are mapped to it and every one is excluded from the Statement of Applicability; it then leaves the denominator.
- A requirement is **met** when at least one applicable control is mapped to it and every applicable mapped control has current evidence, no check pinned to its current revision failed or lacked evidence, and every policy the requirement needs is in force.
- A control has **current evidence** when its evidence schedule says current or due soon and none of its active required evidence documents is missing or stale. Evidence that is stale, never provided, or a required document missing or stale, keeps it from current evidence, whatever other records it holds.
- The **policies a requirement needs** are, first, the framework's required policies that list it (shipped packs only). Each is judged as the Policies screen judges it: by the policies linked to the starter control that carries it, in force when one of them has a revision in force. A required policy whose starter control is not adopted, or that has no linked policy, is not in force. All four needs count (`required`, `required_when_applicable`, `expected_by_auditors`, `required_when_proportionate`); a `required_when_applicable` policy drops out only while the control that carries it is excluded in the Statement of Applicability. Second, every policy linked to any other applicable mapped control must have a revision in force.
- It is **due soon** when it is met and some of its evidence, or a required document, is due soon (a document is due soon when it is due again within the deployment's due-soon window, `OPEN_COMPLIANCE_DUE_SOON_DAYS`). A due soon requirement counts as met and is also counted on its own (`77% ready · 24 of 31 requirements met · 5 due soon`).
- It is **not met** otherwise: no control, evidence never provided or stale, a required document missing or stale, a pinned check failed or lacked evidence, or a policy it needs not in force.
- The figure is `met of applicable`, and the percentage is that fraction rounded down. With no applicable requirement there is no percentage.
- The parts count the same records: applicable mapped controls with current evidence, pinned checks passing, policies in force (the framework's required policies and each policy linked to another applicable mapped control, each once) and required evidence documents collected. Each part lists what it is missing with the requirements it holds back.

`GET /api/framework-packs/{origin}/{framework}/{edition}/readiness` returns the figure, its parts and what each part is missing for an active pack (`409 pack_inactive` otherwise). The pack list carries the figure on each active pack, and the gap view carries each requirement's readiness and each mapped control's owner and evidence. Other code reads the same figure through `framework_packs::readiness::of_pack(connection, member, origin, framework, edition, window)`, which returns the report with `figure()` and `as_of()`, the time it was judged; a surface that shows the figure states that date beside it.

## API

Every route admits internal members whose capability its registration names: program management for all of them except the requirements mapped to one control, which contribution reaching the member's own controls also reads. A signed-in member the route does not admit (a reviewer, a tester, a participant, or an internal member without that capability) gets `403 role_not_allowed`. Another workspace's pack, requirement or control answers `404 not_found`, the same answer as a missing record, so the routes do not reveal what exists.

| Method and path | Purpose |
| --- | --- |
| `GET /api/framework-packs` | Shipped and custom packs with activation state |
| `POST /api/framework-packs/imports/preview` | Validate a pack file or CSV without storing it |
| `POST /api/framework-packs/imports` | Import a custom pack (`201`), or return the identical one (`200`) |
| `POST /api/framework-packs/{origin}/{framework}/{edition}/activation` | Activate or deactivate |
| `GET /api/framework-packs/{origin}/{framework}/{edition}/requirements` | Gap view; `state` and `section` filters |
| `GET /api/framework-packs/{origin}/{framework}/{edition}/readiness` | Readiness figure, its parts and what each is missing |
| `POST /api/framework-packs/{origin}/{framework}/{edition}/mappings` | Map a control to a requirement |
| `GET /api/framework-packs/controls/{id}/requirements` | Requirements mapped to one control, for the control detail |
| `GET /api/framework-packs/{origin}/{framework}/{edition}/requirements/{identifier}/control-tests` | Tests of the controls mapped to one requirement that do not map to it directly, so do not count for it |

Writes carry `workspaceId`, `memberId` and `requestId`. Repeating a request ID with the same payload returns the original result; a different payload gets `409 request_id_reused`.
