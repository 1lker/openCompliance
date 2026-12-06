# Framework packs

A framework pack is a versioned list of requirements. An operator activates a pack in a workspace, maps controls to its requirements, and the Frameworks view shows each requirement with its mapped controls or a plain `No control` state. The view shows counts per state and never a percentage or a single score.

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

Packs carry identifiers and short titles written for this project only. They do not reproduce requirement text, criteria wording or control descriptions, which belong to their publishers. Every pack says so in its source note; consult the official source for the wording.

Two packs are adaptations of material under Creative Commons Attribution 4.0 International: the Turkish guide (Siber Güvenlik Başkanlığı) and Essential Eight (ASD, © Commonwealth of Australia). Each licence note carries the credit, the licence link, the source link and the notice of changes the licence asks for (titles are translated or paraphrased and shortened). KVKK is Turkish legislation, free to reuse under Article 31 of Law No. 5846; its pack holds nothing from the Authority's explanatory guides.

The framework identifier of a shipped pack is the one its mark is filed under (`tr-kvkk`, `tr-big-rehberi`, `au-essential-eight`), so its rows show the same tile as everywhere else. The guide's identifier and name follow its own title, Bilgi ve İletişim Güvenliği Rehberi (BİG Rehberi); BGYS names an ISO/IEC 27001 management system, not this guide.

A framework's page shows one line under its title: what the pack is adapted from, its edition and its licence, with a `Licence note` link that opens the pack's full licence and source notes. An imported pack shows the link alone.

## File format

A pack file states its `formatVersion`, a whole number: `1` or `2`. Version 1 holds identifiers, titles and parents; version 2 adds the source's own edition, what the source says about each requirement, and the mark that tells a parent requirement from a section. A file may use only the fields of the version it states. The SOC 2, ISO/IEC 27001 and GDPR packs are version 1 files; the Turkish and Australian packs are version 2 files, for the edition the source names and for the levels.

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

- A shipped pack file may carry a `requiredPolicies` list: the policies that framework asks for, each with its `need`, the pack requirements it answers and the `starterControl` (a starter library entry) a policy is linked through. The list is shipped data, taken from the audited research of 4 December 2026; it does not change a pack's content digest. An imported pack lists no required policies: importing a shipped pack file ignores its list, as it ignores `legacyFramework`. A shipped list with any problem refuses its whole pack, which stops the API at startup and fails the catalogue's unit test. A `null` list is no list. Each problem names the policy's position in the list, the policy or the requirement it names, and its field (`requiredPolicies.need` and so on): an unknown `need` (`unknown_policy_need`), a missing or extra field, an empty or too long `policy` (64 characters) or `title` (160 characters) (`invalid_field`), an empty requirement list, a requirement the pack does not hold (`unknown_policy_requirement`) or a section (`policy_names_section`), a starter control the library does not hold (`unknown_starter_control`), or a policy or starter control named twice (`duplicate_policy`). A policy may answer a parent the pack marks as a requirement with `"section": false`.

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

- The Required policies list has one row for each listed policy of an active shipped pack. A policy two packs list (for example information security, in SOC 2 and ISO/IEC 27001) is one row with each pack's need. Packs that list a policy on the same starter control name the same template and title, so the row reads the same whichever pack was activated first; the catalogue's unit test refuses a pack that differs. A row shows, for each pack that still has a need on it, the requirements that pack's list gives the policy.
- A listed policy whose starter control the workspace has not adopted, or declined when it was offered, is missing; its action opens the starter controls on that entry alone, and adding it records nothing about any other starter control: the request names the entry shown (`shownEntryIds`), and only shown entries that were not selected are recorded as not adopted. A request without that list decides every entry offered for the packs, as the full flow does. Once adopted, it is linked like any other row.
- A control excluded from the Statement of Applicability drops its `required_when_applicable` needs; the row goes when no need is left. Other needs stay.
- The ISO/IEC 27001 access control and backup rows rest on a reading of the control text only: the standard's paid text has not been checked for them.
- A row counts as in force only through a policy linked to its control whose revision is in force. A link to a retired policy or an ended link does not count; deactivating a pack hides its rows and keeps the links.

## API

All routes are operator-only. Reviewers, testers, participants and other workspaces get `404 not_found`, the same answer as a missing record, so the routes do not reveal what exists.

| Method and path | Purpose |
| --- | --- |
| `GET /api/framework-packs` | Shipped and custom packs with activation state |
| `POST /api/framework-packs/imports/preview` | Validate a pack file or CSV without storing it |
| `POST /api/framework-packs/imports` | Import a custom pack (`201`), or return the identical one (`200`) |
| `POST /api/framework-packs/{origin}/{framework}/{edition}/activation` | Activate or deactivate |
| `GET /api/framework-packs/{origin}/{framework}/{edition}/requirements` | Gap view; `state` and `section` filters |
| `POST /api/framework-packs/{origin}/{framework}/{edition}/mappings` | Map a control to a requirement |
| `GET /api/framework-packs/controls/{id}/requirements` | Requirements mapped to one control, for the control detail |

Writes carry `workspaceId`, `memberId` and `requestId`. Repeating a request ID with the same payload returns the original result; a different payload gets `409 request_id_reused`.
